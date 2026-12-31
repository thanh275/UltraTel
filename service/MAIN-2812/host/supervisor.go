package host

import (
	"context"
	"database/sql"
	"os"
	"os/signal"
	"syscall"
	"time"

	r "ultratel.local/chat/m5runtime"
)

// ChatStores supplies distinct roles on one private primary. Prepare borrows
// the policy, chat and rooms pools in order. It must honor cancellation and
// return Close even on partial failure to stop and join all non-database work
// and release its resources. Close must never close the borrowed pools.
type ChatStores struct {
	Policy, Chat, Rooms Postgres
	Prepare             func(context.Context, *r.CatalogTrust, *sql.DB, *sql.DB, *sql.DB) (ChatPorts, error)
}

// RunProvisionedChat runs one signed catalog under a single revocable lifetime.
func RunProvisionedChat(ctx context.Context, p ChatProcess, stores ChatStores) error {
	if !chatContextLive(ctx) || p.Revoked == nil || p.Bind != nil || stores.Prepare == nil {
		return errChatUnavailable
	}
	primary := stores.Policy
	configs := [...]Postgres{primary, stores.Chat, stores.Rooms}
	for _, cfg := range configs {
		if cfg.Environment != p.Environment || cfg.Address != primary.Address ||
			cfg.Port != primary.Port || cfg.ServerName != primary.ServerName ||
			cfg.Database != primary.Database || !postgresIdentifier.MatchString(cfg.Role) {
			return errChatUnavailable
		}
	}
	if primary.Role == stores.Chat.Role || primary.Role == stores.Rooms.Role ||
		stores.Chat.Role == stores.Rooms.Role {
		return errChatUnavailable
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	var pools [3]*sql.DB
	defer func() {
		for i := len(pools) - 1; i >= 0; i-- {
			if pools[i] != nil {
				_ = pools[i].Close()
			}
		}
	}()
	p.Bind = func(lifetime context.Context, catalog *r.CatalogTrust) (ChatPorts, error) {
		for i, cfg := range configs {
			db, err := OpenPostgres(lifetime, cfg)
			if err != nil || db == nil {
				return ChatPorts{}, errChatUnavailable
			}
			pools[i] = db
		}
		policy, chat, rooms := pools[0], pools[1], pools[2]
		check, cancel := context.WithTimeout(lifetime, 5*time.Second)
		var environment string
		var revision int64
		err := policy.QueryRowContext(check, `SELECT environment, revision FROM d1.control WHERE singleton = true`).Scan(&environment, &revision)
		valid := err == nil && check.Err() == nil && environment == p.Environment && revision > 0
		cancel()
		if !valid || !chatContextLive(lifetime) {
			return ChatPorts{}, errChatUnavailable
		}
		ports, err := stores.Prepare(lifetime, catalog, policy, chat, rooms)
		if err != nil || ports.Close == nil || !chatContextLive(lifetime) ||
			ports.Host.PolicyDB != policy || ports.Host.ChatDB != chat ||
			ports.Rooms.Rooms.Primary != rooms || ports.Enrollment.Primary != chat ||
			ports.Deliveries.Join.DB != chat {
			return ports, errChatUnavailable
		}
		return ports, nil
	}
	return RunChat(ctx, p)
}
