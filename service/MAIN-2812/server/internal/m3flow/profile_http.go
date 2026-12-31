package m3flow

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"unicode"

	c "ultratel.local/chat/internal/chatcore"
	p "ultratel.local/chat/internal/profile"
)

func parseProfilePatch(body []byte) (uint64, p.Patch, error) {
	fields, err := parseFields(body)
	if err != nil || !validEntryEscapes(body) {
		return 0, p.Patch{}, c.Invalid
	}
	raw := string(fields["revision"])
	version, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || version > 9007199254740990 || strconv.FormatUint(version, 10) != raw {
		return 0, p.Patch{}, c.Invalid
	}
	delete(fields, "revision")
	var patch p.Patch
	if value, ok := fields["clear_bio"]; ok {
		if _, hasBio := fields["bio"]; hasBio || string(value) != "true" {
			return 0, p.Patch{}, c.Invalid
		}
		patch.ClearBio = true
		delete(fields, "clear_bio")
	}
	targets := map[string]*string{
		"name":     &patch.Name,
		"username": &patch.Username,
		"bio":      &patch.Bio,
		"avatar":   &patch.Avatar,
	}
	for name, value := range fields {
		target := targets[name]
		if target == nil || json.Unmarshal(value, target) != nil {
			return 0, p.Patch{}, c.Invalid
		}
		visible := false
		for _, ch := range *target {
			if unicode.IsControl(ch) {
				return 0, p.Patch{}, c.Invalid
			}
			if unicode.IsGraphic(ch) && !unicode.IsSpace(ch) {
				visible = true
			}
		}
		if !visible {
			return 0, p.Patch{}, c.Invalid
		}
	}
	if patch.Name == "" || patch.Username == "" {
		return 0, p.Patch{}, c.Invalid
	}
	return version, patch, nil
}

func (api M2API) ServeProfilePatch(w http.ResponseWriter, r *http.Request, load EditProfileLoad, save EditProfileSave) {
	if nilObjectDependency(w) {
		return
	}
	if r == nil || r.URL == nil || r.Method != http.MethodPatch || r.URL.Path != "/v1/profile" || r.URL.RawPath != "" {
		privateRouteMiss(w)
		return
	}
	if nilObjectDependency(api.Authority) || api.DB == nil || load == nil || save == nil || r.Context().Err() != nil {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	if nilObjectDependency(r.Body) {
		privateReply(w, r, nil, c.Invalid)
		return
	}
	for name := range r.Header {
		name = strings.ToLower(name)
		if name == "x-call-leg" || name == "x-admin-intent" || name == "proxy-authorization" ||
			(strings.HasSuffix(name, "-proof") && name != "x-device-proof") {
			privateReply(w, r, nil, c.Invalid)
			return
		}
	}
	ticket, key, body, err := api.verifyPrivate(r, http.MethodPatch, "/v1/profile", true)
	if err != nil {
		privateReply(w, r, nil, err)
		return
	}
	version, patch, err := parseProfilePatch(body)
	if err != nil {
		privateReply(w, r, nil, c.Invalid)
		return
	}
	ctx := r.Context()
	if ctx.Err() != nil {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	receipt, err := api.patchProfile(ctx, ticket, key, version, patch, load, save)
	if ctx.Err() != nil {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	if err != nil {
		privateReply(w, r, nil, err)
		return
	}
	if receipt.Subject != ticket.Scope.Account || receipt.Revision != version+1 {
		privateReply(w, r, nil, c.Stale)
		return
	}
	out, err := privateReceipt(receipt)
	privateReply(w, r, out, err)
}
