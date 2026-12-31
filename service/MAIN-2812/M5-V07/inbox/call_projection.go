package inbox

import (
	"context"
	"database/sql"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/m4flow"
)

// NewProjectedCallAuthority is the serving constructor. The legacy
// constructor remains for isolated owners of the separate projections.
// Never fall back to those tables if canonical rights are lost.
func NewProjectedCallAuthority(life context.Context, db *sql.DB, env string, key []byte, hold m4flow.HoldCallControl, current func() bool, base *m3flow.SQLBase) (*CallAuthority, error) {
	if current == nil || !current() {
		return nil, c.Unavailable
	}
	projection, err := base.CallProjection(life, db, env)
	if err != nil {
		return nil, err
	}
	pinned := func() (ok bool) {
		defer func() {
			if recover() != nil {
				ok = false
			}
		}()
		return current() && projection.Live(life) && current()
	}
	authority, err := NewCallAuthority(life, db, env, key, hold, pinned)
	if err != nil {
		return nil, err
	}
	authority.projection = projection
	if !pinned() {
		return nil, c.Unavailable
	}
	return authority, nil
}

// UsesCallBase pins the dispatch reader to the writer's exact installation.
func (a *CallAuthority) UsesCallBase(base *m3flow.SQLBase) bool {
	return a != nil && a.projection.Matches(base) && a.current != nil && a.current() && a.projection.Matches(base)
}
