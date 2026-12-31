package m3flow

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	p "ultratel.local/chat/internal/profile"
)

// ProfileLookup resolves only permanent, immutable opaque references scoped to
// the current session and account generation. It must reject raw account IDs,
// never parse client claims and perform no external I/O, including under lock.
type ProfileLookup func(context.Context, devices.Ticket, string) (c.Key, error)

type ProfileReadRows struct {
	Resolve  ProfileLookup
	Snapshot ProfileSnapshot
	Settings SettingsLoad
	Save     SettingsSave
}

var preferenceRef = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

func preferenceSettings(body []byte) (p.Settings, error) {
	fields, err := parseFields(body)
	if err != nil {
		return p.Settings{}, c.Invalid
	}
	var value p.Settings
	wallpaper, hasWallpaper := fields["wallpaper"]
	if hasWallpaper {
		if json.Unmarshal(wallpaper, &value.Wallpaper) != nil || value.Wallpaper == "" {
			return p.Settings{}, c.Invalid
		}
		delete(fields, "wallpaper")
	}
	if len(fields) != 4 || json.Unmarshal(fields["theme"], &value.Theme) != nil ||
		json.Unmarshal(fields["locale"], &value.Locale) != nil ||
		json.Unmarshal(fields["size"], &value.Size) != nil ||
		json.Unmarshal(fields["revision"], &value.Revision) != nil || value.Revision > 9007199254740990 ||
		(value.Theme != "system" && value.Theme != "light" && value.Theme != "dark") ||
		(value.Locale != "system" && value.Locale != "vi" && value.Locale != "en") ||
		value.Size < 1 || value.Size > 5 {
		return p.Settings{}, c.Invalid
	}
	return value, nil
}

func (api M2API) ServePreferences(w http.ResponseWriter, r *http.Request, rows ProfileReadRows) {
	if r == nil || r.URL == nil || r.TLS == nil {
		privateReply(w, r, nil, c.Invalid)
		return
	}
	const prefix = "/v1/profile/"
	ref, matched := strings.CutPrefix(r.URL.Path, prefix)
	read := r.Method == http.MethodGet && matched && preferenceRef.MatchString(ref) &&
		ref != "settings" && ref != "privacy" && ref != "edits"
	write := r.Method == http.MethodPut && r.URL.Path == prefix+"settings"
	if !read && !write {
		privateRouteMiss(w)
		return
	}
	if nilObjectDependency(api.Authority) {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	ticket, key, body, err := api.verifyPrivate(r, r.Method, prefix+ref, write)
	if err != nil {
		privateReply(w, r, nil, err)
		return
	}
	ctx := r.Context()
	if write {
		value, err := preferenceSettings(body)
		if err != nil {
			privateReply(w, r, nil, err)
			return
		}
		receipt, err := api.EditSettings(ctx, ticket, key, value.Revision, value, rows.Settings, rows.Save)
		if err != nil {
			privateReply(w, r, nil, err)
			return
		}
		out, err := privateReceipt(receipt)
		privateReply(w, r, out, err)
		return
	}
	if rows.Resolve == nil || rows.Snapshot == nil {
		privateReply(w, r, nil, c.Unavailable)
		return
	}
	if ref == ticket.Scope.Account {
		privateReply(w, r, nil, c.Denied)
		return
	}
	target, err := rows.Resolve(ctx, ticket, ref)
	if err != nil {
		privateReply(w, r, nil, searchWindowError(err))
		return
	}
	if !target.Valid() || ref == target.ID {
		privateReply(w, r, nil, c.Denied)
		return
	}
	load := func(ctx context.Context, tx *sql.Tx, actor c.Actor, requested c.Key) (p.Directory, error) {
		if actor.Ticket != ticket || requested != target {
			return p.Directory{}, c.Denied
		}
		directory, err := rows.Snapshot(ctx, tx, actor, requested)
		if err != nil {
			return p.Directory{}, err
		}
		if ctx.Err() != nil {
			return p.Directory{}, c.Unavailable
		}
		current, err := rows.Resolve(ctx, ticket, ref)
		if err != nil {
			return p.Directory{}, err
		}
		if current != target {
			return p.Directory{}, c.Denied
		}
		return directory, nil
	}
	out, err := api.ReadProfile(ctx, ticket, target, load)
	if err == nil && out != nil {
		out["profile_ref"] = ref
	}
	privateReply(w, r, out, err)
}
