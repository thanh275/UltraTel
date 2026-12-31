package admin

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

// SeedControl is only for the trusted fresh-database bootstrap service, never HTTP.
// The caller must verify the new database and schema, independently authorize the
// exact bytes and check revocation, audit the operation, and supply its own exclusive
// serializable one-shot transaction. It must roll back on any failure.
func (s Service) SeedControl(ctx context.Context, tx *sql.Tx, raw []byte, approvedSHA256 string) error {
	if ctx == nil || ctx.Err() != nil || s.DB == nil || tx == nil || s.Trust == nil {
		return missing
	}
	u, err := url.Parse(s.Origin)
	if !token.MatchString(s.Environment) || err != nil || !clean(s.Origin) || !utf8.ValidString(s.Origin) || u.Hostname() == "" || u.Host != u.Hostname() || s.Origin != "https://"+strings.ToLower(u.Host) {
		return invalid
	}
	if len(raw) == 0 || len(raw) > 256<<10 {
		return invalid
	}
	raw = bytes.Clone(raw)
	if !utf8.Valid(raw) || digest(raw) != approvedSHA256 {
		return invalid
	}
	var settings Settings
	if json.Unmarshal(raw, &settings) != nil {
		return invalid
	}
	validate := func(v config) error {
		encoded, err := json.Marshal(v.Settings)
		if err != nil || !bytes.Equal(encoded, raw) || !validModes(v.Modes) || !clientModes(v.Modes) || len(v.Releases) != 7 {
			return invalid
		}
		if v.Quota == nil || *v.Quota < 0 || *v.Quota > maxSafe || len(v.TTL) != 6 || v.EveryHours < 1 || v.EveryHours > 8760 || v.KeepDays < 1 || v.KeepDays > 36500 {
			return invalid
		}
		now := time.Now()
		for _, kind := range []string{"message", "image", "video", "file", "voice", "call"} {
			period, ok := v.TTL[kind]
			if !ok {
				return invalid
			}
			if _, err := period.End(now); err != nil {
				return invalid
			}
		}
		return s.checkProjection(ctx, v, Command{Action: "registration.set"})
	}
	if err := validate(config{Revision: 1, Settings: settings}); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return missing
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO d1.control(singleton,environment,revision,settings) VALUES(true,$1,1,$2::jsonb)`, s.Environment, string(raw))
	if err != nil || result == nil || ctx.Err() != nil {
		return missing
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 || ctx.Err() != nil {
		return missing
	}
	// The newly inserted row is private to the caller's serializable transaction.
	// FOR UPDATE would require an unnecessary additional privilege.
	stored, err := s.load(ctx, tx, false)
	if err != nil || stored.Revision != 1 || ctx.Err() != nil {
		return missing
	}
	return validate(stored)
}
