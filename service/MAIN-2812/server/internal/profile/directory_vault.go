package profile

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"math"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	c "ultratel.local/chat/internal/chatcore"
)

// These are local authenticated row protection and domain-separated keyed
// indexes. PhoneIndex is the very same A1/D1 index. Never index raw selectors.
type DirectoryVault struct {
	Environment         string
	Seal, Open          func(context.Context, []byte, []byte) ([]byte, error)
	PhoneIndex, QRIndex func(context.Context, string) (string, error)
}

var directoryID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,96}$`)
var directoryIndex = regexp.MustCompile(`^[0-9a-f]{64}$`)

type storedRule struct {
	Audience    string
	Allow, Deny []c.Key
}
type storedPerson struct {
	Key                                    c.Key
	Version                                uint64
	Name, Username, Phone, Avatar, Bio, QR string
	Online                                 bool
	Last                                   time.Time
	Settings                               Settings
	Rules                                  map[Field]storedRule
	Blocks, Contacts                       []c.Key
}

func directoryKey(k c.Key) bool {
	return directoryID.MatchString(k.ID) && k.Generation > 0 && k.Generation <= math.MaxInt64
}

func personSet(owner c.Key, keys map[c.Key]bool) ([]c.Key, error) {
	var out []c.Key
	for k, on := range keys {
		if !on || !directoryKey(k) || owner == k {
			return nil, c.Invalid
		}
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID == out[j].ID {
			return out[i].Generation < out[j].Generation
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func decodeSet(keys []c.Key) map[c.Key]bool {
	out := make(map[c.Key]bool, len(keys))
	for _, k := range keys {
		out[k] = true
	}
	return out
}

func personBytes(p Person) ([]byte, error) {
	if !directoryKey(p.Key) || !p.Active || p.Version == 0 || p.Version > math.MaxInt64 || strings.TrimSpace(p.Name) == "" ||
		!validName.MatchString(p.Username) || p.Phone == "" || p.QR == "" {
		return nil, c.Invalid
	}
	for _, s := range []string{p.Name, p.Phone, p.QR, p.Avatar, p.Bio, p.Settings.Theme, p.Settings.Locale, p.Settings.Wallpaper} {
		if !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
			return nil, c.Invalid
		}
	}
	x := storedPerson{Key: p.Key, Version: p.Version, Name: p.Name, Username: p.Username, Phone: p.Phone, Avatar: p.Avatar,
		Bio: p.Bio, QR: p.QR, Online: p.Online, Last: p.Last.UTC(), Settings: p.Settings, Rules: map[Field]storedRule{}}
	var err error
	if x.Blocks, err = personSet(p.Key, p.Blocks); err != nil {
		return nil, err
	}
	if x.Contacts, err = personSet(p.Key, p.Contacts); err != nil {
		return nil, err
	}
	for f, r := range p.Rules {
		if !known(f) || !validAudience(r.Audience) {
			return nil, c.Invalid
		}
		y := storedRule{Audience: r.Audience}
		if y.Allow, err = personSet(p.Key, r.Allow); err != nil {
			return nil, err
		}
		if y.Deny, err = personSet(p.Key, r.Deny); err != nil {
			return nil, err
		}
		for _, k := range y.Allow {
			if r.Deny[k] {
				return nil, c.Invalid
			}
		}
		x.Rules[f] = y
	}
	data, err := json.Marshal(x)
	if err != nil || len(data) > 4<<20 {
		clear(data)
		return nil, c.Invalid
	}
	return data, nil
}

func openPerson(data []byte) (Person, error) {
	var x storedPerson
	if len(data) == 0 || len(data) > 4<<20 || json.Unmarshal(data, &x) != nil {
		return Person{}, c.Stale
	}
	p := Person{Key: x.Key, Version: x.Version, Active: true, Name: x.Name, Username: x.Username, Phone: x.Phone,
		Avatar: x.Avatar, Bio: x.Bio, QR: x.QR, Online: x.Online, Last: x.Last, Settings: x.Settings,
		Rules: map[Field]Rule{}, Blocks: decodeSet(x.Blocks), Contacts: decodeSet(x.Contacts)}
	for f, r := range x.Rules {
		p.Rules[f] = Rule{Audience: r.Audience, Allow: decodeSet(r.Allow), Deny: decodeSet(r.Deny)}
	}
	canonical, err := personBytes(p)
	defer clear(canonical)
	if err != nil || !bytes.Equal(data, canonical) {
		return Person{}, c.Stale
	}
	return p, nil
}

func (d DirectoryVault) aad(k c.Key, revision uint64) []byte {
	data, _ := json.Marshal([]any{"authority.person.v1", d.Environment, k, revision})
	return data
}

func (d DirectoryVault) control(ctx context.Context, tx *sql.Tx) error {
	value := reflect.ValueOf(ctx)
	if !value.IsValid() {
		return c.Unavailable
	}
	switch value.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		if value.IsNil() {
			return c.Unavailable
		}
	}
	if ctx.Err() != nil || tx == nil || d.Seal == nil || d.Open == nil || d.PhoneIndex == nil || d.QRIndex == nil || !directoryID.MatchString(d.Environment) {
		return c.Unavailable
	}
	var rev uint64
	if tx.QueryRowContext(ctx, `SELECT revision FROM d1.control WHERE singleton AND environment=$1
 AND current_setting('transaction_isolation')='serializable' FOR SHARE`, d.Environment).Scan(&rev) != nil || rev == 0 {
		return c.Unavailable
	}
	return nil
}

type personHead struct{ label, username, phone string }

// Enrollment can read the staged D1/profile pair before principal creation.
// All other readers must also require the live principal.
func (d DirectoryVault) head(ctx context.Context, tx *sql.Tx, k c.Key, requirePrincipal bool) (personHead, bool, error) {
	var h personHead
	if err := d.control(ctx, tx); err != nil {
		return h, false, err
	}
	if !directoryKey(k) {
		return h, false, c.Invalid
	}
	const q = `SELECT label,username,phone_index FROM d1.accounts a
 WHERE id=$2 AND generation=$3 AND status='active' AND epoch>0
 AND NOT EXISTS(SELECT FROM authority.retired r WHERE r.environment=$1 AND r.account_id=a.id AND r.generation=a.generation)
 FOR SHARE OF a`
	err := tx.QueryRowContext(ctx, q, d.Environment, k.ID, k.Generation).Scan(&h.label, &h.username, &h.phone)
	if err == sql.ErrNoRows {
		return h, false, nil
	}
	if err != nil || !directoryIndex.MatchString(h.phone) {
		return h, false, c.Unavailable
	}
	if requirePrincipal {
		var rev uint64
		if tx.QueryRowContext(ctx, `SELECT revision FROM authority.principal WHERE environment=$1 AND account_id=$2 AND generation=$3 AND pin_epoch>0 FOR SHARE`, d.Environment, k.ID, k.Generation).Scan(&rev) != nil || rev == 0 {
			return h, false, c.Denied
		}
	}
	return h, true, nil
}

func (d DirectoryVault) indexes(ctx context.Context, p Person, h personHead) (string, error) {
	if h.label != p.Name || h.username != p.Username {
		return "", c.Stale
	}
	phone, err := d.PhoneIndex(ctx, p.Phone)
	if err != nil || !directoryIndex.MatchString(phone) || phone != h.phone || ctx.Err() != nil {
		return "", c.Denied
	}
	qr, err := d.QRIndex(ctx, p.QR)
	if err != nil || !directoryIndex.MatchString(qr) || ctx.Err() != nil {
		return "", c.Unavailable
	}
	return qr, nil
}

func (d DirectoryVault) read(ctx context.Context, tx *sql.Tx, k c.Key, h personHead) (Person, uint64, error) {
	var rev uint64
	var qr string
	var sealed []byte
	if tx.QueryRowContext(ctx, `SELECT revision,qr_index,sealed FROM authority.person WHERE environment=$1 AND account_id=$2 AND generation=$3 FOR UPDATE`,
		d.Environment, k.ID, k.Generation).Scan(&rev, &qr, &sealed) != nil || rev == 0 || len(sealed) == 0 || len(sealed) > (4<<20)+32 {
		return Person{}, 0, c.Unavailable
	}
	raw, err := d.Open(ctx, d.aad(k, rev), sealed)
	defer clear(raw)
	if err != nil || ctx.Err() != nil {
		return Person{}, 0, c.Unavailable
	}
	p, err := openPerson(raw)
	if err != nil || p.Key != k {
		return Person{}, 0, c.Stale
	}
	index, err := d.indexes(ctx, p, h)
	if err != nil || index != qr {
		return Person{}, 0, c.Stale
	}
	return p, rev, nil
}

func (d DirectoryVault) Current(ctx context.Context, tx *sql.Tx, k c.Key) (Person, bool, error) {
	h, live, err := d.head(ctx, tx, k, true)
	if err != nil || !live {
		return Person{}, false, err
	}
	p, _, err := d.read(ctx, tx, k, h)
	return p, err == nil, err
}

// LockRecord also supplies the protected CAS for the authorized profile
// writer. Settings and contacts may advance it without a profile edit.
func (d DirectoryVault) LockRecord(ctx context.Context, tx *sql.Tx, k c.Key) (Person, uint64, error) {
	h, live, err := d.head(ctx, tx, k, true)
	if err != nil {
		return Person{}, 0, err
	}
	if !live {
		return Person{}, 0, c.Denied
	}
	return d.read(ctx, tx, k, h)
}

func (d DirectoryVault) LockPerson(ctx context.Context, tx *sql.Tx, k c.Key) (Person, error) {
	p, _, err := d.LockRecord(ctx, tx, k)
	return p, err
}

func (d DirectoryVault) ConfirmCurrent(ctx context.Context, tx *sql.Tx, want Person) error {
	p, live, err := d.Current(ctx, tx, want.Key)
	if err != nil || !live {
		return c.Denied
	}
	left, err := personBytes(p)
	defer clear(left)
	if err != nil {
		return err
	}
	right, err := personBytes(want)
	defer clear(right)
	if err != nil || !bytes.Equal(left, right) {
		return c.Stale
	}
	return nil
}

// StorePerson requires the authorized enrollment or profile writer to have
// staged any matching D1 changes first. expected is the protected row CAS,
// independent of public profile and settings revisions.
func (d DirectoryVault) StorePerson(ctx context.Context, tx *sql.Tx, p Person, expected uint64) error {
	if expected >= math.MaxInt64 || expected == 0 && p.Version != 1 {
		return c.Stale
	}
	h, live, err := d.head(ctx, tx, p.Key, expected != 0)
	if err != nil {
		return err
	}
	if !live {
		return c.Denied
	}
	raw, err := personBytes(p)
	if err != nil {
		return err
	}
	defer clear(raw)
	qr, err := d.indexes(ctx, p, h)
	if err != nil {
		return err
	}
	input := bytes.Clone(raw)
	defer clear(input)
	sealed, err := d.Seal(ctx, d.aad(p.Key, expected+1), input)
	if err != nil || bytes.Equal(raw, sealed) || len(sealed) == 0 || len(sealed) > (4<<20)+32 || ctx.Err() != nil {
		return c.Unavailable
	}
	const insert = `INSERT INTO authority.person(environment,account_id,generation,revision,qr_index,sealed) VALUES($1,$2,$3,$4,$5,$6)`
	const update = `UPDATE authority.person SET revision=$4,qr_index=$5,sealed=$6 WHERE environment=$1 AND account_id=$2 AND generation=$3 AND revision=$7`
	args := []any{d.Environment, p.Key.ID, p.Key.Generation, expected + 1, qr, sealed}
	q := insert
	if expected != 0 {
		q = update
		args = append(args, expected)
	}
	result, err := tx.ExecContext(ctx, q, args...)
	if err != nil {
		return c.Unavailable
	}
	if n, e := result.RowsAffected(); e != nil || n != 1 {
		return c.Stale
	}
	got, revision, err := d.read(ctx, tx, p.Key, h)
	if err != nil || revision != expected+1 {
		return c.Stale
	}
	check, err := personBytes(got)
	defer clear(check)
	if err != nil || !bytes.Equal(check, raw) || ctx.Err() != nil {
		return c.Stale
	}
	return nil
}

func (d DirectoryVault) PublishContacts(ctx context.Context, tx *sql.Tx, k c.Key, version uint64, keys map[c.Key]bool) error {
	h, live, err := d.head(ctx, tx, k, true)
	if err != nil {
		return err
	}
	if !live {
		return c.Denied
	}
	p, revision, err := d.read(ctx, tx, k, h)
	if err != nil {
		return err
	}
	if p.Version != version {
		return c.Stale
	}
	p.Contacts = keys
	return d.StorePerson(ctx, tx, p, revision)
}

// ResolveExact rejects ambiguous matches. The generation always comes from
// locked D1. A digest hit alone never establishes the selector.
func (d DirectoryVault) ResolveExact(ctx context.Context, tx *sql.Tx, channel, value string) (c.Key, error) {
	var empty c.Key
	if err := d.control(ctx, tx); err != nil {
		return empty, err
	}
	if value == "" || !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return empty, c.Invalid
	}
	var q string
	var args []any
	switch channel {
	case "qr":
		tag, err := d.QRIndex(ctx, value)
		if err != nil || !directoryIndex.MatchString(tag) {
			return empty, c.Unavailable
		}
		q = `SELECT a.id,a.generation FROM d1.accounts a JOIN authority.person p ON p.account_id=a.id AND p.generation=a.generation
 WHERE a.status='active' AND p.environment=$1 AND p.qr_index=$2 LIMIT 2 FOR SHARE OF a`
		args = []any{d.Environment, tag}
	case "username":
		if !validName.MatchString(value) {
			return empty, c.Invalid
		}
		q = `SELECT id,generation FROM d1.accounts WHERE status='active' AND lower(username COLLATE "C")=$1 LIMIT 2 FOR SHARE`
		args = []any{strings.ToLower(value)}
	case "phone":
		tag, err := d.PhoneIndex(ctx, value)
		if err != nil || !directoryIndex.MatchString(tag) {
			return empty, c.Unavailable
		}
		q = `SELECT id,generation FROM d1.accounts WHERE status='active' AND phone_index=$1 LIMIT 2 FOR SHARE`
		args = []any{tag}
	default:
		return empty, c.Invalid
	}
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return empty, c.Unavailable
	}
	var k c.Key
	found := rows.Next() && rows.Scan(&k.ID, &k.Generation) == nil && !rows.Next()
	if rows.Close() != nil || rows.Err() != nil || ctx.Err() != nil {
		return empty, c.Unavailable
	}
	if !found {
		return empty, c.Denied
	}
	p, live, err := d.Current(ctx, tx, k)
	if err != nil {
		return empty, err
	}
	if !live || channel == "qr" && p.QR != value || channel == "phone" && p.Phone != value || channel == "username" && !strings.EqualFold(p.Username, value) {
		return empty, c.Denied
	}
	return k, nil
}

func (d DirectoryVault) QR(ctx context.Context, tx *sql.Tx, value string) (c.Key, error) {
	return d.ResolveExact(ctx, tx, "qr", value)
}
