package contacts

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"math"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

// PermissionSubject identifies the exact installation and authorized session.
// Only the A1 session digest is persisted. A replacement device or PIN cannot
// inherit the OS permission of an earlier session.
type PermissionSubject struct {
	Owner                              c.Key
	Device                             string
	Session                            [32]byte
	PinEpoch, DeviceEpoch, IssuedEpoch uint64
	// Grant is the first serial in a continuous OS grant. A denial or lapse
	// requires a new grant and a new successful sync before matching resumes.
	Grant uint64
}

type PermissionProof struct {
	Environment                 string
	Subject                     PermissionSubject
	Serial                      uint64
	Allowed                     bool
	IssuedMicros, ExpiresMicros int64
}

func (s PermissionSubject) valid() bool {
	return validContactKey(s.Owner) && contactID.MatchString(s.Device) && s.Session != [32]byte{} &&
		s.PinEpoch > 0 && s.DeviceEpoch > 0 && s.IssuedEpoch > 0 &&
		s.PinEpoch <= math.MaxInt64 && s.DeviceEpoch <= math.MaxInt64 && s.IssuedEpoch <= math.MaxInt64 &&
		s.Grant > 0 && s.Grant <= math.MaxInt64
}

// PermissionBytes is the canonical offline statement signed by the trusted OS
// permission issuer. The signer and its key never belong to a chat request.
func PermissionBytes(p PermissionProof) ([]byte, error) {
	if !p.Subject.valid() || !contactID.MatchString(p.Environment) || p.Serial < p.Subject.Grant ||
		!p.Allowed && p.Subject.Grant != p.Serial || p.Serial > math.MaxInt64 ||
		p.IssuedMicros <= 0 || p.ExpiresMicros <= p.IssuedMicros {
		return nil, c.Invalid
	}
	return json.Marshal(struct {
		Purpose string
		Proof   PermissionProof
	}{"m2.contacts.os.v1", p})
}

func (r *Repository) verifyPermission(ctx context.Context, tx *sql.Tx, p PermissionProof, sig []byte) error {
	if !r.live(ctx, tx) {
		return c.Unavailable
	}
	raw, err := PermissionBytes(p)
	if err != nil || p.Environment != r.auth.Environment || p.ExpiresMicros-p.IssuedMicros > r.auth.PermissionTTL.Microseconds() ||
		!ed25519.Verify(r.auth.PermissionPin[:], raw, sig) {
		return c.Denied
	}
	s := p.Subject
	var deadline time.Time
	var blocked sql.NullTime
	// A signed revocation remains acceptable during a device lock. It can
	// only remove permission with a strictly newer device serial.
	if p.Allowed {
		const active = `SELECT d.valid_until,d.blocked_until FROM authority.device d
 JOIN authority.principal u ON (u.environment,u.account_id,u.generation,u.pin_epoch)=(d.environment,d.account_id,d.generation,d.pin_epoch)
 JOIN d1.accounts a ON (a.id,a.generation,a.epoch)=(d.account_id,d.generation,d.issued_epoch)
 WHERE d.environment=$1 AND d.account_id=$2 AND d.generation=$3 AND d.device_id=$4
 AND d.session_digest=$5 AND d.pin_epoch=$6 AND d.device_epoch=$7 AND d.issued_epoch=$8
 AND a.status='active' AND d.unlocked AND NOT d.revoked AND NOT d.remote_locked AND d.valid_until>clock_timestamp()
 AND (d.blocked_until IS NULL OR d.blocked_until<=clock_timestamp())
 AND NOT EXISTS(SELECT 1 FROM authority.retired x WHERE (x.environment,x.account_id,x.generation)=(d.environment,d.account_id,d.generation))
 FOR SHARE OF a,u,d`
		err = tx.QueryRowContext(ctx, active, p.Environment, s.Owner.ID, s.Owner.Generation, s.Device,
			s.Session[:], s.PinEpoch, s.DeviceEpoch, s.IssuedEpoch).Scan(&deadline, &blocked)
		if err == sql.ErrNoRows {
			return c.Denied
		}
		if err != nil || !r.live(ctx, tx) {
			return c.Unavailable
		}
	}
	var at time.Time
	if tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&at) != nil || !r.live(ctx, tx) {
		return c.Unavailable
	}
	if p.Allowed && (!at.Before(deadline) || blocked.Valid && at.Before(blocked.Time)) {
		return c.Denied
	}
	if at.UnixMicro() < p.IssuedMicros || at.UnixMicro() >= p.ExpiresMicros {
		return c.Denied
	}
	return nil
}

// RecordPermission is a private ingestion method, only for the authenticated
// OS issuer. It also persists denials, so an earlier signed allow cannot be
// replayed. Serial is strictly increasing per owner generation and device.
func (r *Repository) RecordPermission(ctx context.Context, tx *sql.Tx, p PermissionProof, sig []byte) error {
	if err := r.lock(ctx, tx); err != nil {
		return err
	}
	if len(sig) != ed25519.SignatureSize {
		return c.Denied
	}
	sig = bytes.Clone(sig)
	if err := r.verifyPermission(ctx, tx, p, sig); err != nil {
		return err
	}
	s := p.Subject
	var previous PermissionProof
	var original []byte
	if s.Grant != p.Serial {
		previous = PermissionProof{Environment: p.Environment, Subject: s}
		const predecessor = `SELECT serial,allowed,issued_us,expires_us,signature
 FROM m2.contact_permissions WHERE environment=$1 AND owner_id=$2 AND generation=$3 AND device_id=$4
 AND session_digest=$5 AND pin_epoch=$6 AND device_epoch=$7 AND issued_epoch=$8 AND grant_serial=$9 FOR UPDATE`
		err := tx.QueryRowContext(ctx, predecessor, p.Environment, s.Owner.ID, s.Owner.Generation, s.Device, s.Session[:], s.PinEpoch, s.DeviceEpoch, s.IssuedEpoch, s.Grant).Scan(&previous.Serial, &previous.Allowed, &previous.IssuedMicros, &previous.ExpiresMicros, &original)
		if err == sql.ErrNoRows {
			return c.Denied
		}
		if err != nil {
			return c.Unavailable
		}
		if !p.Allowed || !previous.Allowed || previous.Serial >= p.Serial || previous.IssuedMicros > p.IssuedMicros || previous.ExpiresMicros <= p.IssuedMicros {
			return c.Denied
		}
		if err = r.verifyPermission(ctx, tx, previous, original); err != nil {
			return err
		}
	}
	const record = `INSERT INTO m2.contact_permissions AS old
 (environment,owner_id,generation,device_id,serial,session_digest,pin_epoch,device_epoch,issued_epoch,allowed,issued_us,expires_us,signature,grant_serial)
 SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14
 WHERE $14::bigint=$5::bigint OR EXISTS (
 SELECT FROM m2.contact_permissions p WHERE p.environment=$1 AND p.owner_id=$2
 AND p.generation=$3 AND p.device_id=$4 AND p.allowed AND p.grant_serial=$14
 AND p.serial<$5 AND p.session_digest=$6 AND p.pin_epoch=$7 AND p.device_epoch=$8
 AND p.issued_epoch=$9 AND p.issued_us<=$11 AND p.expires_us>=$11)
 ON CONFLICT(environment,owner_id,generation,device_id) DO UPDATE
 SET serial=EXCLUDED.serial,grant_serial=EXCLUDED.grant_serial,session_digest=EXCLUDED.session_digest,pin_epoch=EXCLUDED.pin_epoch,
 device_epoch=EXCLUDED.device_epoch,issued_epoch=EXCLUDED.issued_epoch,allowed=EXCLUDED.allowed,
 issued_us=EXCLUDED.issued_us,expires_us=EXCLUDED.expires_us,signature=EXCLUDED.signature
 WHERE old.serial<EXCLUDED.serial AND old.issued_us<=EXCLUDED.issued_us
 AND (EXCLUDED.grant_serial=EXCLUDED.serial OR
 (old.allowed AND EXCLUDED.allowed AND old.grant_serial=EXCLUDED.grant_serial
 AND old.expires_us>=EXCLUDED.issued_us AND old.session_digest=EXCLUDED.session_digest
 AND old.pin_epoch=EXCLUDED.pin_epoch AND old.device_epoch=EXCLUDED.device_epoch
 AND old.issued_epoch=EXCLUDED.issued_epoch))`
	if err := oneContact(tx.ExecContext(ctx, record, p.Environment, s.Owner.ID, s.Owner.Generation, s.Device,
		p.Serial, s.Session[:], s.PinEpoch, s.DeviceEpoch, s.IssuedEpoch,
		p.Allowed, p.IssuedMicros, p.ExpiresMicros, sig, s.Grant)); err != nil {
		return err
	}
	// A successful update cannot bridge a wait that outlives either proof.
	// Recheck the earlier expiry last. Caller rolls back on any error.
	if s.Grant != p.Serial {
		if previous.ExpiresMicros < p.ExpiresMicros {
			if err := r.verifyPermission(ctx, tx, p, sig); err != nil {
				return err
			}
			return r.verifyPermission(ctx, tx, previous, original)
		}
		if err := r.verifyPermission(ctx, tx, previous, original); err != nil {
			return err
		}
	}
	return r.verifyPermission(ctx, tx, p, sig)
}

func (r *Repository) permission(ctx context.Context, tx *sql.Tx, s PermissionSubject) (PermissionSubject, error) {
	var zero PermissionSubject
	if !r.live(ctx, tx) {
		return zero, c.Unavailable
	}
	if !validContactKey(s.Owner) || !contactID.MatchString(s.Device) || s.Session == [32]byte{} {
		return zero, c.Denied
	}
	q := PermissionProof{Environment: r.auth.Environment, Subject: s}
	var sig []byte
	const permission = `SELECT serial,issued_epoch,allowed,issued_us,expires_us,signature,grant_serial
 FROM m2.contact_permissions WHERE environment=$1 AND owner_id=$2 AND generation=$3
 AND device_id=$4 AND session_digest=$5 AND pin_epoch=$6 AND device_epoch=$7 FOR SHARE`
	err := tx.QueryRowContext(ctx, permission, q.Environment, s.Owner.ID, s.Owner.Generation, s.Device,
		s.Session[:], s.PinEpoch, s.DeviceEpoch).Scan(&q.Serial, &q.Subject.IssuedEpoch,
		&q.Allowed, &q.IssuedMicros, &q.ExpiresMicros, &sig, &q.Subject.Grant)
	if err == sql.ErrNoRows {
		return zero, c.Denied
	}
	if err != nil {
		return zero, c.Unavailable
	}
	if err = r.verifyPermission(ctx, tx, q, sig); err != nil {
		return zero, err
	}
	if !q.Allowed || s.IssuedEpoch != 0 && q.Subject != s {
		return zero, c.Denied
	}
	return q.Subject, nil
}

func permissionTicket(t devices.Ticket) PermissionSubject {
	return PermissionSubject{Owner: c.Key{ID: t.Scope.Account, Generation: t.Scope.Generation},
		Device: t.Scope.Device, Session: sha256.Sum256([]byte(t.Session)),
		PinEpoch: t.Scope.PinEpoch, DeviceEpoch: t.Epoch}
}
