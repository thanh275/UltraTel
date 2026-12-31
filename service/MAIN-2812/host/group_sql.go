package host

import (
	"context"
	"database/sql"
	"strings"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/profile"
	inbox "ultratel.local/chat/m5inbox"
)

// RoomSQL is provisioned once per signed staging run. Index callbacks and
// creation IDs must come from the independently approved local keyed indexes.
// PrepareEpoch must use the authenticated room key authority in the same tx.
type RoomSQL struct {
	Profile, Room, Group, Object *RowCipher
	PhoneIndex, QRIndex          func(context.Context, string) (string, error)
	PairIndex                    func(context.Context, string, c.Key, c.Key) (string, error)
	CreateID                     func(c.Key, string) (string, error)
	PrepareEpoch                 m3flow.PrepareEpoch
	Zone                         string
}

func (v RoomSQL) configured() bool {
	return v.Profile != nil && v.Profile.purpose == "profile" && v.Room != nil && v.Room.purpose == "room" &&
		v.Group != nil && v.Group.purpose == "group" && v.Object != nil && v.Object.purpose == "object" &&
		v.PhoneIndex != nil && v.QRIndex != nil && v.PairIndex != nil && v.CreateID != nil && v.PrepareEpoch != nil &&
		v.Zone != "" && strings.TrimSpace(v.Zone) == v.Zone
}

// Rows is also the source for contacts.PersonStore, DirectRooms and the
// protected value issuers. It pins one primary per host role, never a pool
// supplied by a request.
func (v RoomSQL) Rows(ctx context.Context, db *sql.DB, environment string) (m3flow.RoomRows, error) {
	if !v.configured() || db == nil || environment != "staging" || !chatContextLive(ctx) ||
		!v.Profile.live(ctx) || !v.Room.live(ctx) || !v.Group.live(ctx) || !v.Object.live(ctx) {
		return m3flow.RoomRows{}, errChatUnavailable
	}
	directory := profile.DirectoryVault{Environment: environment, Seal: v.Profile.Seal, Open: v.Profile.Open,
		PhoneIndex: v.PhoneIndex, QRIndex: v.QRIndex}
	rows := m3flow.RoomRows{DB: db, Environment: environment, Directory: directory, Current: inbox.CurrentActor(environment),
		Seal: v.Room.Seal, Open: v.Room.Open, SealGroup: v.Group.Seal, OpenGroup: v.Group.Open, PairIndex: v.PairIndex}
	if !rows.Configured() || !chatContextLive(ctx) {
		return m3flow.RoomRows{}, errChatUnavailable
	}
	return rows, nil
}

func (v RoomSQL) bindGroups(ctx context.Context, db *sql.DB, env string, routes *m3flow.PrivateRoutes) error {
	rows, err := v.Rows(ctx, db, env)
	if err != nil {
		return errChatUnavailable
	}
	if routes == nil || routes.Groups.CreateID != nil || routes.Groups.Open != nil || routes.Preview != nil {
		return errChatUnavailable
	}
	provider := m3flow.GroupRows{Rooms: rows, CreateID: v.CreateID, PrepareEpoch: v.PrepareEpoch}
	ports, err := provider.Ports()
	if err != nil || !v.Profile.live(ctx) || !v.Room.live(ctx) || !v.Group.live(ctx) || !v.Object.live(ctx) || !chatContextLive(ctx) {
		return errChatUnavailable
	}
	routes.Groups = ports
	routes.Preview = rows.GroupSnapshot
	return nil
}
