package inbox

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/control"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
	"ultratel.local/chat/internal/profile"
)

// Retirement is generation scoped. Do not mutate the D1 policy version
// attested by the entry witness. Changing the account epoch fences its old
// sessions while the immutable identity, attempts, receipts and peer history
// remain on the old generation.
func (t *registrationTurn) retire(ctx context.Context, tx *sql.Tx) error {
	b := t.issue.Binding
	o, w := b.Owner, b.Witness
	env := w.Environment
	if o.ID == "" || o != t.before.Registry.Owner || !t.live(ctx) {
		return c.Denied
	}
	var revision uint64
	if tx.QueryRowContext(ctx, `SELECT revision FROM authority.principal WHERE environment=$1 AND account_id=$2 AND generation=$3
 AND pin_epoch=$4 FOR UPDATE`, env, o.ID, o.Generation, o.PinEpoch).Scan(&revision) != nil || revision != o.Revision {
		return c.Stale
	}
	const terminate = `UPDATE d1.accounts SET status='terminated',version=version+1,epoch=epoch+1,devices=0,
 label='',username='',phone_index='',quota_bytes=NULL WHERE id=$1 AND generation=$2 AND epoch=$3 AND phone_index=$4 AND status='active'`
	if registrationOne(tx.ExecContext(ctx, terminate, o.ID, o.Generation, b.OwnerEpoch, b.PhoneIndex)) != nil {
		return c.Stale
	}
	if registrationOne(tx.ExecContext(ctx, `INSERT INTO authority.retired(environment,account_id,generation,policy_revision,account_epoch)
 VALUES($1,$2,$3,$4,$5)`, env, o.ID, o.Generation, w.PolicyRevision, b.OwnerEpoch+1)) != nil {
		return c.Stale
	}
	if registrationOne(tx.ExecContext(ctx, `UPDATE authority.official SET active=false,revision=revision+1
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND active`, env, o.ID, o.Generation)) != nil {
		return c.Stale
	}
	const revoke = `UPDATE authority.device SET revoked=true,unlocked=false,session_digest=NULL,device_epoch=device_epoch+1,revision=revision+1
 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND NOT revoked`
	if _, err := tx.ExecContext(ctx, revoke, env, o.ID, o.Generation); err != nil {
		return c.Unavailable
	}
	if _, err := tx.ExecContext(ctx, `UPDATE authority.lease SET revoked_at=$4 WHERE environment=$1 AND account_id=$2
 AND generation=$3 AND revoked_at IS NULL`, env, o.ID, o.Generation, w.PolicyRevision); err != nil {
		return c.Unavailable
	}
	if _, err := tx.ExecContext(ctx, `UPDATE m2.object_grants SET revoked=true WHERE owner_id=$1 AND generation=$2 AND NOT revoked`, o.ID, o.Generation); err != nil {
		return c.Unavailable
	}
	for id, m := range t.before.Registry.Machines {
		if m.Session == "" {
			continue
		}
		data, err := json.Marshal(devices.Ticket{Scope: t.before.Registry.Scope(id), Session: m.Session, Epoch: m.Epoch})
		if err != nil {
			return c.Unavailable
		}
		digest := sha256.Sum256(data)
		clear(data)
		if _, err := tx.ExecContext(ctx, `UPDATE m2.alert_targets SET handle='',revision=revision+1
 WHERE environment=$1 AND ticket_digest=$2 AND handle<>''`, env, digest[:]); err != nil {
			return c.Unavailable
		}
	}
	const check = `SELECT NOT EXISTS(SELECT FROM authority.device WHERE environment=$1 AND account_id=$2 AND generation=$3
 AND (NOT revoked OR unlocked OR session_digest IS NOT NULL))
 AND NOT EXISTS(SELECT FROM authority.lease WHERE environment=$1 AND account_id=$2 AND generation=$3 AND revoked_at IS NULL)
 AND NOT EXISTS(SELECT FROM m2.object_grants WHERE owner_id=$2 AND generation=$3 AND NOT revoked)`
	var clean bool
	if tx.QueryRowContext(ctx, check, env, o.ID, o.Generation).Scan(&clean) != nil || !clean || !t.live(ctx) {
		return c.Stale
	}
	return nil
}

// Brand new opaque selectors. Neither is derived from a phone or prior ID.
func freshRegistrationRef() (string, error) {
	var data [32]byte
	if _, err := rand.Read(data[:]); err != nil {
		return "", c.Unavailable
	}
	return base64.RawURLEncoding.EncodeToString(data[:]), nil
}

func (t *registrationTurn) publish(ctx context.Context, tx *sql.Tx, p control.RegistrationPlan) (string, error) {
	b := t.issue.Binding
	// This extra cutoff belongs only to the first activation. Reading an
	// immutable historical receipt must never try to renew that session.
	t.sessionUntil = t.who.SessionUntil
	w, o := b.Witness, p.Intent.New
	want := identity.Owner{ID: b.RegisterID, PhoneRef: b.Request.PhoneRef, MailRef: t.mail, Generation: 1, PinEpoch: 1, Revision: 1}
	m := p.Registry.Machines[w.Device]
	info := t.issue.Info
	info.LoginAt, info.LastSeen = m.Info.LoginAt, m.Info.LastSeen
	if o != want || p.Intent.Profile != t.bound.profile || p.Registry.Owner != want ||
		p.Intent.FlowID != b.Request.FlowID || p.Intent.Supersedes != b.Owner.ID || p.Intent.RevokeOld != (b.Owner.ID != "") ||
		p.First.Session != t.issue.Session || m.Info != info || t.sessionUntil.IsZero() || !t.sample(ctx, tx) {
		return "", c.Stale
	}
	if p.Intent.RevokeOld {
		if err := t.retire(ctx, tx); err != nil {
			return "", err
		}
	}
	room, err := freshRegistrationRef()
	if err != nil {
		return "", err
	}
	qr, err := freshRegistrationRef()
	if err != nil || room == qr {
		return "", c.Unavailable
	}
	person := profile.Person{Key: c.Key{ID: o.ID, Generation: 1}, Active: true, Version: 1, Name: t.who.DisplayName,
		Username: t.who.Username, Phone: t.who.Phone, QR: qr}
	const insert = `INSERT INTO d1.accounts(id,generation,version,epoch,status,label,username,phone_index,registered,last_seen,devices)
 VALUES($1,1,1,1,'active',$2,$3,$4,clock_timestamp(),clock_timestamp(),1)`
	if registrationOne(tx.ExecContext(ctx, insert, o.ID, person.Name, person.Username, b.PhoneIndex)) != nil {
		return "", c.Stale
	}
	if t.ledger.rooms.Directory.StorePerson(ctx, tx, person, 0) != nil || !t.live(ctx) {
		return "", c.Unavailable
	}
	if control.StageRegisteredDevice(ctx, tx, t.issue.Registry, w, p) != nil || t.fence(ctx, tx, t.grant) != nil {
		return "", c.Unavailable
	}
	if t.issue.Activate(ctx, tx, o, t.who.PairRef, t.sessionUntil) != nil || t.fence(ctx, tx, t.grant) != nil {
		return "", c.Denied
	}
	return room, nil
}
