package inbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"time"
	"ultratel.local/chat/internal/admin"
	c "ultratel.local/chat/internal/chatcore"
	d "ultratel.local/chat/m5delivery"
	r "ultratel.local/chat/m5runtime"
)

// Authority for finals is separate from the user device and the queue writer.
// Require a canonical UTC timestamp so a stored final can be re-verified exactly.
func validFinal(p r.ReceiptPins, z Stage, f r.Final, sig []byte) bool {
	if !token.MatchString(p.Environment) || p.Environment != z.Event.Environment || f.Event != z.Event || f.Domain != "UltraTel/D1/final/v1" || f.PayloadSHA256 != z.Digest || (f.Outcome != "delivered" && f.Outcome != "failed") || f.At.Location() != time.UTC || f.At.Before(z.At) || f.At.After(time.Now()) {
		return false
	}
	for _, k := range []ed25519.PublicKey{p.Notice, p.Mac, p.Control} {
		if len(k) != ed25519.PublicKeySize || bytes.Equal(k, make([]byte, ed25519.PublicKeySize)) {
			return false
		}
	}
	if bytes.Equal(p.Notice, p.Control) || bytes.Equal(p.Notice, p.Mac) || bytes.Equal(p.Mac, p.Control) {
		return false
	}
	raw, err := json.Marshal(f)
	return err == nil && ed25519.Verify(p.Notice, raw, sig)
}

// A conflicting proof never replaces the one already recorded. No signing here.
func saveFinal(ctx context.Context, tx *sql.Tx, f r.Final, sig []byte) error {
	e := f.Event
	k := e.Recipient
	result, err := tx.ExecContext(ctx, `INSERT INTO n1.final_notice(environment,id,recipient,generation,outcome,signed_at,signature)
 VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(environment,id,recipient,generation) DO NOTHING`, e.Environment, e.ID, k.ID, k.Generation, f.Outcome, f.At.Format(time.RFC3339Nano), sig)
	if err != nil {
		return c.Unavailable
	}
	n, err := result.RowsAffected()
	if err != nil || n < 0 || n > 1 {
		return c.Stale
	}
	return nil
}

func loadFinal(ctx context.Context, tx *sql.Tx, z Stage) (r.Final, []byte, error) {
	e := z.Event
	k := e.Recipient
	f := r.Final{Event: e, Domain: "UltraTel/D1/final/v1", PayloadSHA256: z.Digest}
	var ts string
	var sig []byte
	err := tx.QueryRowContext(ctx, `SELECT outcome,signed_at,signature FROM n1.final_notice
 WHERE environment=$1 AND id=$2 AND recipient=$3 AND generation=$4`, e.Environment, e.ID, k.ID, k.Generation).Scan(&f.Outcome, &ts, &sig)
	if err != nil {
		return r.Final{}, nil, c.Unavailable
	}
	f.At, err = time.Parse(time.RFC3339Nano, ts)
	if err != nil || f.At.Format(time.RFC3339Nano) != ts {
		return r.Final{}, nil, c.Stale
	}
	return f, sig, nil
}

// Private trusted worker only. Ingest an independent terminal proof or replay
// the stored one. Never contact a remote receiver while holding a DB lock.
// A failed or ambiguous Settle leaves the exact proof available for RetryNotice.
func finish(ctx context.Context, s admin.Service, p r.ReceiptPins, id string, k c.Key, incoming *r.Final, signature []byte) error {
	if ctx.Err() != nil || s.DB == nil || s.Trust == nil || s.Environment != p.Environment || !token.MatchString(p.Environment) || !actionID.MatchString(id) || !k.Valid() || !token.MatchString(k.ID) {
		return c.Denied
	}
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return c.Unavailable
	}
	defer tx.Rollback()
	z, err := readStage(ctx, tx, p.Environment, id, k)
	if err != nil {
		return c.Unavailable
	}
	if incoming != nil {
		if !validFinal(p, z, *incoming, signature) {
			return c.Denied
		}
		if err = saveFinal(ctx, tx, *incoming, signature); err != nil {
			return err
		}
	}
	f, sig, err := loadFinal(ctx, tx, z)
	if err != nil {
		return err
	}
	if incoming != nil && (*incoming != f || !bytes.Equal(sig, signature)) {
		return c.Stale
	}
	if !validFinal(p, z, f, sig) {
		return c.Denied
	}
	if ctx.Err() != nil || tx.Commit() != nil {
		return c.Unavailable
	}
	return r.Settle(ctx, s, p, f, sig, nil)
}

func AcceptNotice(ctx context.Context, s admin.Service, p r.ReceiptPins, f r.Final, signature []byte) error {
	return finish(ctx, s, p, f.Event.ID, f.Event.Recipient, &f, bytes.Clone(signature))
}
func RetryNotice(ctx context.Context, s admin.Service, p r.ReceiptPins, id string, k c.Key) error {
	return finish(ctx, s, p, id, k, nil, nil)
}

// The control receiver MUST deduplicate and apply authority changes in its own
// durable store before returning the original signed result. This method cannot
// create a final or treat a transport acceptance as proof of revocation.
type ControlReceiver interface {
	Resolve(context.Context, admin.Event) (r.Final, []byte, error)
}
type Batch struct {
	Next                                 d.Page
	Selected, Delivered, Failed, Pending int
}

func DrainRestrictions(ctx context.Context, s admin.Service, p r.ReceiptPins, receiver ControlReceiver, after d.Page, limit int) (Batch, error) {
	var b Batch
	if receiver == nil || s.Trust == nil || s.Environment != p.Environment || limit < 1 || limit > 64 || r.CheckDB(ctx, s, true) != nil {
		return b, c.Denied
	}
	rows, next, err := d.PendingRestrictions(ctx, s.DB, p.Environment, after, limit)
	if err != nil {
		return b, err
	}
	// In-memory accounting of this restriction page only. Keep the delivery
	// calls, DB decisions and durable retry authority in Settle. Neither this
	// tally nor a successful Settle is an independent audit receipt.
	type identity struct {
		env, id string
		recipient c.Key
	}
	type observation struct {
		first int
		count int
		final r.Final
		signature []byte
		pending bool
	}
	groups := make(map[identity]*observation, len(rows))
	group := make([]*observation, len(rows))
	for i, e := range rows {
		k := identity{e.Environment, e.ID, e.Recipient}
		g := groups[k]
		if g == nil {
			g = &observation{first: i}
			groups[k] = g
		} else if rows[g.first] != e {
			g.pending = true
		}
		g.count++
		group[i] = g
	}
	b.Next = next
	b.Selected = len(groups)
	b.Pending = b.Selected
	for i, e := range rows {
		if ctx.Err() != nil {
			return b, ctx.Err()
		}
		one, cancel := context.WithTimeout(ctx, 10*time.Second)
		f, sig, err := receiver.Resolve(one, e)
		var proof []byte
		settled := false
		if err == nil && f.Event == e && f.PayloadSHA256 == "" && (f.Outcome == "delivered" || f.Outcome == "failed") {
			proof = bytes.Clone(sig)
			settled = r.Settle(one, s, p, f, proof, nil) == nil && one.Err() == nil
		}
		cancel()
		g := group[i]
		g.count--
		if !settled || ctx.Err() != nil || e.Environment != p.Environment ||
			f.Domain != "UltraTel/D1/final/v1" || f.At.Before(e.Created) {
			g.pending = true
		} else if i == g.first {
			g.final, g.signature = f, proof
		} else if f != g.final || !bytes.Equal(proof, g.signature) {
			g.pending = true
		}
		if g.pending || g.count != 0 {
			continue
		}
		b.Pending--
		if g.final.Outcome == "delivered" {
			b.Delivered++
		} else {
			b.Failed++
		}
	}
	if b.Pending != 0 || b.Failed != 0 {
		return b, c.Unavailable
	}
	return b, nil
}
