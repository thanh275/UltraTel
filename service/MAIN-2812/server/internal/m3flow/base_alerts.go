package m3flow

import (
	"context"
	"database/sql"
	"maps"
	"reflect"

	n "ultratel.local/chat/internal/alerts"
	c "ultratel.local/chat/internal/chatcore"
)

// The notice path uses this same row with its PIN-preserving NoticeActor.
// The most recent patch room is sealed to support access checks on replay.
type baseSettings struct {
	Value n.Prefs
	Room  string
}

func (v *SQLBase) settings(ctx context.Context, tx *sql.Tx, k c.Key) (baseSettings, error) {
	var none, out baseSettings
	if !v.active(ctx) || tx == nil || !roomKeyValid(k) {
		return none, c.Unavailable
	}
	if err := v.rooms.authorize(ctx, tx, k, ""); err != nil {
		return none, err
	}
	var revision uint64
	var sealed []byte
	err := tx.QueryRowContext(ctx, `SELECT revision,sealed FROM authority.alert_preferences
 WHERE environment=$1 AND owner_id=$2 AND generation=$3 FOR UPDATE`, v.rooms.Environment, k.ID, k.Generation).Scan(&revision, &sealed)
	if err != nil && err != sql.ErrNoRows {
		return none, c.Unavailable
	}
	// A missing or rolled-back row must never restore defaults over an
	// already committed mute. No settings writes occur on this read path.
	var recorded uint64
	if tx.QueryRowContext(ctx, `SELECT COALESCE(max(ch.revision),0) FROM m2.changes ch JOIN m2.operations op ON op.event_id=ch.source_event
 WHERE ch.owner_id=$1 AND ch.generation=$2 AND ch.kind='settings.changed' AND op.owner_id=$1 AND op.generation=$2
 AND op.kind IN ('alertSettings','setFlags')`, k.ID, k.Generation).Scan(&recorded) != nil || !v.active(ctx) {
		return none, c.Unavailable
	}
	if recorded != revision || revision > roomLimit {
		return none, c.Stale
	}
	if err == sql.ErrNoRows {
		out.Value = v.defaults
		out.Value.Owner = k
		return out, nil
	}
	if revision == 0 {
		return none, c.Stale
	}
	if err = v.vault.reveal(ctx, v.aad("preferences", []any{k, revision}), sealed, &out); err != nil {
		return none, err
	}
	prefs := out.Value
	if prefs.Owner != k || prefs.Revision != revision || !v.tones[prefs.Tone] || !v.tones[prefs.Ring] ||
		out.Room != "" && !privateRouteID.MatchString(out.Room) {
		return none, c.Denied
	}
	for id, mute := range prefs.ByRoom {
		if !privateRouteID.MatchString(id) || mute.Forever != mute.Until.IsZero() {
			return none, c.Stale
		}
	}
	if !v.active(ctx) {
		return none, c.Unavailable
	}
	return out, nil
}

func (v *SQLBase) NoticePreferences(ctx context.Context, tx *sql.Tx, k c.Key) (n.Prefs, error) {
	out, err := v.settings(ctx, tx, k)
	return out.Value, err
}

func (b *baseTx) Preferences(a c.Actor) (n.Prefs, map[string]bool, error) {
	if err := b.begin(a, "preferences"); err != nil {
		return n.Prefs{}, nil, err
	}
	old, err := b.service.NoticePreferences(b.ctx, b.tx, a.Key())
	if err != nil {
		return n.Prefs{}, nil, err
	}
	if err = b.terminal(); err != nil {
		return n.Prefs{}, nil, err
	}
	b.prefs = old
	old.ByRoom = maps.Clone(old.ByRoom)
	return old, maps.Clone(b.service.tones), nil
}

func preferenceInput(out n.Prefs, id string) n.PreferencesInput {
	input := n.PreferencesInput{Sound: out.Sound, Vibrate: out.Vibrate, Badge: out.Badge, Tone: out.Tone, Ring: out.Ring,
		Mentions: out.AllowMutedMentions, Replies: out.AllowMutedReplies}
	for name, on := range map[string]bool{"direct": out.Direct, "group": out.Group, "call": out.Calls, "joined": out.Contacts,
		"reply": out.Replies, "reaction": out.Reactions, "mention": out.Mentions} {
		if on {
			input.Kinds = append(input.Kinds, name)
		}
	}
	if id != "" {
		input.Mode = "off"
		if mute, ok := out.ByRoom[id]; ok {
			input.Mode = "timed"
			if mute.Forever {
				input.Mode = "forever"
			}
			input.Until, input.Mentions, input.Replies = mute.Until, mute.Mentions, mute.Replies
		}
	}
	return input
}

func (b *baseTx) WritePreferences(a c.Actor, next n.Prefs) error {
	if err := b.take(a, "preferences"); err != nil {
		return err
	}
	old := b.prefs
	k := a.Key()
	if old.Owner != k || next.Owner != k || next.Revision != old.Revision+1 || next.Revision > roomLimit {
		return c.Stale
	}
	var room *c.Room
	if b.patch != "" {
		current, err := b.Room(a, b.patch)
		if err != nil {
			return err
		}
		if current.Version != b.roomVersion {
			return c.Stale
		}
		room = &current
	}
	next.ByRoom = maps.Clone(next.ByRoom)
	input := preferenceInput(next, b.patch)
	expected, err := n.SavePreferences(a, old, old.Revision, input, b.service.tones, room)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(expected, next) {
		return c.Denied
	}
	if err = b.savePreferences(old, next, b.patch); err != nil {
		return err
	}
	return b.terminal(input.Until)
}

func (b *baseTx) savePreferences(old, next n.Prefs, patch string) error {
	k := b.actor.Key()
	if old.Owner != k || next.Owner != k || next.Revision != old.Revision+1 || next.Revision > roomLimit {
		return c.Stale
	}
	sealed, err := b.service.vault.protect(b.ctx, b.service.aad("preferences", []any{k, next.Revision}), baseSettings{next, patch})
	if err != nil {
		return err
	}
	args := []any{b.service.rooms.Environment, k.ID, k.Generation, next.Revision, sealed}
	query := `INSERT INTO authority.alert_preferences(environment,owner_id,generation,revision,sealed) VALUES($1,$2,$3,$4,$5)
 ON CONFLICT DO NOTHING`
	if old.Revision != 0 {
		query = `UPDATE authority.alert_preferences SET revision=$4,sealed=$5 WHERE environment=$1 AND owner_id=$2 AND generation=$3 AND revision=$6`
		args = append(args, old.Revision)
	}
	if err = roomExec(b.ctx, b.tx, query, args...); err != nil {
		return err
	}
	return b.terminal()
}
