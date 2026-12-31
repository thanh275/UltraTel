package m4flow

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/m3flow"
)

// ProtectedEvidence is the exact protected request, never a bearer login.
// ConsumeDevice must independently authenticate and consume a one-use A3
// signature over every field and return the device's current private ticket.
// SQL additionally checks and consumes its independent leg or ring reference.
type ProtectedEvidence struct {
	Environment, Method, AbsoluteURI, Operation, Key, DeviceProof, Control string
	Body                                                                   []byte
}
type ConsumeDevice func(context.Context, ProtectedEvidence) (devices.Ticket, error)

type NativeHost struct {
	rows    *NativeRows
	origin  string
	session m3flow.ConsumeSession
	device  ConsumeDevice
	hold    HoldInstalled
}

var _ CallHost = (*NativeHost)(nil)

func NewNativeHost(rows *NativeRows, origin string, session m3flow.ConsumeSession, device ConsumeDevice, hold HoldInstalled) (*NativeHost, error) {
	host, ok := strings.CutPrefix(origin, "https://")
	if rows == nil || !rows.alive(rows.life) || !ok || !validCallHost(host) || host != strings.ToLower(host) || strings.Contains(host, ":") || session == nil || device == nil || hold == nil {
		return nil, c.Unavailable
	}
	return &NativeHost{rows: rows, origin: origin, session: session, device: device, hold: hold}, nil
}

func (h *NativeHost) Authenticate(req *http.Request, op string, body []byte) (CallAccess, error) {
	if h == nil || h.rows == nil || req == nil {
		return nil, c.Denied
	}
	// Capture before any external callback, including request context and
	// the very first supervisor readiness observation. A later live ledger
	// may never stand in for the one that received this request.
	ledger := h.rows.ledger.Load()
	if ledger == nil || ledger.attachment == nil {
		return nil, c.Unavailable
	}
	initial := req.Context()
	if req.URL == nil || req.TLS == nil || !req.TLS.HandshakeComplete || initial.Done() == nil ||
		"https://"+req.Host != h.origin || req.TLS.ServerName != req.Host || h.rows.ledger.Load() != ledger ||
		!h.rows.ready(initial) || ledger.attachment.Err() != nil || h.rows.ledger.Load() != ledger {
		return nil, c.Denied
	}
	copyReq := req.Clone(initial)
	copyReq.Body = io.NopCloser(bytes.NewReader(body))
	actual, key, raw, err := callRequest(copyReq)
	if err != nil || actual != op || !bytes.Equal(raw, body) {
		return nil, c.Invalid
	}
	fields := make(map[string]string)
	for name, values := range copyReq.Header {
		name = strings.ToLower(name)
		switch name {
		case "cookie", "proxy-authorization", "x-flow-proof", "x-operation-proof", "x-admin-intent":
			return nil, c.Denied
		case "authorization", "x-device-proof", "x-call-leg", "x-ring-proof":
			if len(values) != 1 || len(values[0]) > 8192 {
				return nil, c.Denied
			}
			fields[name] = values[0]
		}
	}
	path := copyReq.URL.Path
	uri := h.origin + path
	proof := fields["x-device-proof"]
	ctx, cancel := context.WithTimeout(initial, 15*time.Second)
	handed := false
	defer func() {
		if !handed {
			cancel()
		}
	}()
	// Published before the ledger pointer. Detach cancels this exact
	// scope before attempting to stop the feed, including on blocked I/O.
	life := ledger.attachment
	if life == nil || life.Err() != nil {
		return nil, c.Unavailable
	}
	stop := context.AfterFunc(life, cancel)
	context.AfterFunc(ctx, func() { stop() })
	// Cover detachment between sampling and registering the listener.
	attached := func() bool {
		return h.rows.ledger.Load() == ledger && life.Err() == nil && ctx.Err() == nil && h.rows.ready(ctx) &&
			h.rows.ledger.Load() == ledger && life.Err() == nil && ctx.Err() == nil
	}
	if !attached() {
		stop()
		return nil, c.Unavailable
	}
	var t devices.Ticket
	var control string
	if proofKind(op) == "session" {
		_, bearer, ok := strings.Cut(fields["authorization"], " ")
		if !ok {
			return nil, c.Denied
		}
		a, err := h.session(ctx, m3flow.SessionEvidence{Environment: h.rows.env, Method: copyReq.Method, AbsoluteURI: uri, Bearer: bearer, Proof: proof, Key: key, Body: bytes.Clone(raw)})
		if err != nil || a.Authorize() != nil {
			return nil, c.Denied
		}
		t = a.Ticket
	} else {
		control = fields["x-call-leg"]
		if proofKind(op) == "ring" {
			control = fields["x-ring-proof"]
		}
		if len(control) != 64 {
			return nil, c.Denied
		}
		t, err = h.device(ctx, ProtectedEvidence{Environment: h.rows.env, Method: copyReq.Method, AbsoluteURI: uri, Operation: op, Key: key, DeviceProof: proof, Control: control, Body: bytes.Clone(raw)})
		if err != nil {
			return nil, c.Denied
		}
	}
	if !t.Scope.Valid() || t.Epoch == 0 || !callIdentifier(t.Session) || !attached() {
		return nil, c.Denied
	}
	tx, err := h.rows.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return nil, c.Unavailable
	}
	defer tx.Rollback()
	if !attached() {
		return nil, c.Denied
	}
	end, _ := ctx.Deadline()
	q := &nativeRequest{ctx: ctx, ticket: t, expires: end}
	a := &nativeAccess{host: h, ledger: ledger, q: q, people: make(map[string]c.Key)}
	q.in, err = ParseCall(path, t, key, raw, a.lookup(tx), a.page(tx))
	if err != nil || q.in.Cmd.Kind != op {
		return nil, c.Invalid
	}
	if !attached() || q.claim(ctx, tx, proof, control) != nil || !attached() {
		return nil, c.Denied
	}
	// The incoming cursor or control can expire sooner than the HTTP turn.
	// Bound SQL waits, request registration and the transport hold as well.
	if q.expires.Before(end) {
		scoped, retire := context.WithDeadline(ctx, q.expires)
		defer func() {
			if !handed {
				retire()
			}
		}()
		context.AfterFunc(scoped, cancel)
		q.ctx, ctx = scoped, scoped
	}
	// Revalidate the independent ticket inside the consumption transaction.
	if !attached() {
		return nil, c.Denied
	}
	s, err := h.rows.snapshot(ctx, tx, t, q.in, false)
	if err != nil || !attached() || q.authorize(&s) != nil || !attached() {
		return nil, c.Denied
	}
	var read c.Command
	switch op {
	case "startCall", "openCallRoom", "expandCall":
		q.fresh = nativeID()
		if q.fresh == "" {
			return nil, c.Unavailable
		}
	}
	switch op {
	case "startCall", "openCallRoom", "expandCall", "answerCall", "controlCall", "joinCallRoom", "inviteCallRoom", "manageCallRoom", "changeRoomMode":
		id := q.in.Call
		if q.fresh != "" {
			id = q.fresh
		}
		b, err := json.Marshal(map[string]string{"call": id})
		if err != nil {
			return nil, c.Invalid
		}
		in, err := ParseCall("/v1/calls/state", t, "", b, nil, nil)
		if err != nil {
			return nil, c.Invalid
		}
		read = in.Cmd
	}
	if !attached() || !q.live() || !a.sample(ctx, tx, time.Time{}, q.expires) || !attached() || !q.live() || !a.timely() ||
		tx.Commit() != nil || !attached() || !q.live() || !a.timely() {
		return nil, c.Unavailable
	}
	if err = h.rows.requests.register(q, read); err != nil {
		return nil, err
	}
	if !a.live() {
		return nil, c.Unavailable
	}
	handed = true
	return a, nil
}
