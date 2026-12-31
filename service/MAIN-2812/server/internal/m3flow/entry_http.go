package m3flow

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	c "ultratel.local/chat/internal/chatcore"
)

// EntryRoutes supplies trusted admission for the server environment. Admit
// verifies all proofs against the immutable body, key, origin, auth class,
// expiry, policy and installation. It binds the exact provider rows and
// durable deduplication record to the authenticated operation.
type EntryRoutes struct {
	Admit     func(context.Context, string, EntryEvidence) (EntryLease, error)
	WebOrigin string
}

// EntryLease holds exactly one of Commands and Restart until Release.
// Current serializes delivery with revocation. Read is for commands only
// and verifies the committed outcome under the same lease.
type EntryLease struct {
	Operation, Key string
	Current        func() bool
	// Deadline tightens the signed admission window and returns its
	// monotonic end. Passing zero reads the existing limit. It never
	// extends a prior grant, even after a clock adjustment.
	Deadline func(time.Time) (time.Time, bool) `json:"-"`
	Release  func()
	Commands *EntryCommands
	Restart  *EntryRestart
	Read     func(context.Context) (map[string]any, error)
	// Issuance jobs alone receive this one-use capability. Reading a
	// receipt cannot initiate delivery or repeat an ambiguous attempt.
	DispatchOTP func(context.Context) error `json:"-"`
	// An authenticated preparer may supply server-only SQL rows instead of
	// command providers and Read. The host must bind them before dispatch.
	SQL *EntrySQL `json:"-"`
}

// Bound creates a per-call context. Receipt times are signed, checked
// public milliseconds. The same narrowed window also guards Current.
func (l EntryLease) Bound(parent context.Context, reply map[string]any) (context.Context, context.CancelFunc, error) {
	if missingEntryProvider(parent) || parent.Err() != nil || l.Deadline == nil ||
		l.Current == nil || !l.Current() || parent.Err() != nil {
		return nil, nil, c.Unavailable
	}
	var until time.Time
	for _, key := range []string{"expires_at", "locked_until"} {
		if raw, ok := reply[key]; ok {
			n, ok := raw.(int64)
			if !ok || n < 1 || n > 9007199254740991 {
				return nil, nil, c.Denied
			}
			at := time.UnixMilli(n).UTC()
			if until.IsZero() || at.Before(until) {
				until = at
			}
		}
	}
	end, ok := l.Deadline(until)
	if !ok || end.IsZero() || !l.Current() || parent.Err() != nil ||
		!time.Now().Before(end) || !until.IsZero() && !time.Now().UTC().Before(until) {
		return nil, nil, c.Unavailable
	}
	if !until.IsZero() && until.Before(end.UTC()) {
		end = until
	}
	child, cancel := context.WithDeadline(parent, end)
	if child.Err() != nil {
		cancel()
		return nil, nil, c.Unavailable
	}
	return child, cancel, nil
}

func (api M2API) TryEntry(w http.ResponseWriter, r *http.Request, origin string, routes EntryRoutes) bool {
	if r == nil || r.URL == nil {
		return false
	}
	path := r.URL.Path
	method := http.MethodPost
	if path == "/v1/profile" {
		for name := range r.Header {
			if strings.EqualFold(name, "X-Flow-Proof") {
				method = http.MethodPatch
				break
			}
		}
		if method != http.MethodPatch {
			return false
		}
	}
	op, ok := map[string]string{
		"POST /v1/auth/start":              "startAuth",
		"POST /v1/auth/otp/send":           "sendOTP",
		"POST /v1/auth/otp/check":          "checkOTP",
		"POST /v1/auth/register":           "register",
		"POST /v1/auth/qr":                 "createQR",
		"POST /v1/auth/qr/approve":         "approveQR",
		"POST /v1/auth/qr/claim":           "claimQR",
		"POST /v1/auth/cancel":             "cancelAuth",
		"POST /v1/access/unlock":           "unlock",
		"POST /v1/account/restarts":        "restart",
		"POST /v1/profile/edits":           "beginEdit",
		"PATCH /v1/profile":                "changeIdentity",
		"POST /v1/access/control":          "refreshLocked",
		"POST /v1/account/restarts/commit": "restartAccount",
	}[method+" "+path]
	if !ok {
		return false
	}
	if missingEntryProvider(w) {
		return true
	}
	fail := func(err error) bool {
		status := http.StatusServiceUnavailable
		switch {
		case errors.Is(err, c.Invalid):
			status = http.StatusBadRequest
		case errors.Is(err, c.Denied):
			status = http.StatusForbidden
		case errors.Is(err, c.Stale):
			status = http.StatusConflict
		}
		privateReplyError(w, status)
		return true
	}
	if r.Method != method {
		return fail(c.Invalid)
	}
	if api.DB == nil || missingEntryProvider(api.Authority) || routes.Admit == nil {
		return fail(c.Unavailable)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	environment := api.Authority.Environment()
	if environment == "" || ctx.Err() != nil {
		return fail(c.Unavailable)
	}
	evidence, err := readEntry(r.WithContext(ctx), origin, routes.WebOrigin, op, path)
	if err != nil {
		return fail(err)
	}
	fields, err := evidence.commandFields()
	if err != nil {
		return fail(err)
	}
	if _, present := fields["flow_id"]; op == "unlock" && present != (evidence.Flow != "") {
		return fail(c.Invalid)
	}
	var expectedRevision int64
	if op == "changeIdentity" {
		revision, ok := fields["revision"].(int64)
		if !ok || revision >= 9007199254740991 {
			return fail(c.Invalid)
		}
		expectedRevision = revision + 1
	}
	if ctx.Err() != nil {
		return fail(c.Unavailable)
	}
	lease, err := routes.Admit(ctx, environment, evidence)
	if lease.Release != nil {
		defer lease.Release()
	}
	if ctx.Err() != nil {
		return fail(c.Unavailable)
	}
	if err != nil {
		return fail(err)
	}
	if lease.Release == nil || lease.Current == nil || lease.SQL != nil {
		return fail(c.Unavailable)
	}
	if lease.Operation != op || lease.Key != evidence.Key {
		return fail(c.Denied)
	}
	issuing := op == "sendOTP" || op == "beginEdit"
	if issuing != (lease.DispatchOTP != nil) {
		return fail(c.Unavailable)
	}
	restarting := op == "restart" || op == "restartAccount"
	if restarting {
		if lease.Restart == nil || lease.Commands != nil || lease.Read != nil {
			return fail(c.Unavailable)
		}
	} else if lease.Commands == nil || lease.Restart != nil || lease.Read == nil {
		return fail(c.Unavailable)
	}
	current := func() bool {
		return ctx.Err() == nil && lease.Current() && ctx.Err() == nil
	}
	if !current() {
		return fail(c.Unavailable)
	}
	bounded, stop, boundErr := lease.Bound(ctx, nil)
	if boundErr != nil {
		return fail(boundErr)
	}
	defer stop()
	ctx = bounded
	if !current() {
		return fail(c.Unavailable)
	}
	var result map[string]any
	if restarting {
		generation, ok := fields["generation"].(int64)
		if !ok {
			return fail(c.Invalid)
		}
		result, err = lease.Restart.Run(ctx, op, evidence.Key, generation)
	} else {
		err = lease.Commands.Run(ctx, api.DB, op, evidence.Key, fields)
		if !current() {
			return fail(c.Unavailable)
		}
		if err != nil {
			return fail(err)
		}
		if !current() {
			return fail(c.Unavailable)
		}
		result, err = lease.Read(ctx)
	}
	if !current() {
		return fail(c.Unavailable)
	}
	if err != nil {
		return fail(err)
	}
	out, err := projectEntry(op, result)
	if err != nil {
		return fail(err)
	}
	if op == "unlock" {
		previous, ok := fields["revision"].(int64)
		if !ok || previous >= 9007199254740991 || out["control_revision"] != previous+1 {
			return fail(c.Denied)
		}
	}
	if op == "changeIdentity" && out["revision"] != expectedRevision {
		return fail(c.Denied)
	}
	delivery, finish, boundErr := lease.Bound(ctx, out)
	if boundErr != nil {
		return fail(boundErr)
	}
	defer finish()
	ctx = delivery
	body, err := json.Marshal(out)
	defer clear(body)
	if err != nil || !current() {
		return fail(c.Unavailable)
	}
	if issuing {
		if err = lease.DispatchOTP(ctx); err != nil || !current() {
			return fail(c.Unavailable)
		}
	}
	// A custom writer can synchronously revoke the lease while preparing
	// headers. Never attempt another response or emit the body after loss.
	header := w.Header()
	if header == nil {
		return true
	}
	if !current() {
		return fail(c.Unavailable)
	}
	header.Set("Content-Type", "application/json")
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if current() {
		_, _ = w.Write(body)
	}
	return true
}
