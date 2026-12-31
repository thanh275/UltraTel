package snapshot

import (
	"errors"
	"math"
	"sort"
	"time"
)

// @H3a H3b
var Err = errors.New("snapshot unavailable or requires review")

type Item struct {
	Kind, ID, Digest string
	Bytes            int64
}
type Manifest struct {
	ID, Environment, Build, Migration string
	At                                time.Time
	Ledger, DBSeq                     uint64
	Bytes                             int64
	Items                             []Item
}
type Receipt struct {
	Snapshot, Environment string
	At                    time.Time
	Watermark             uint64
	Items                 int
	Bytes                 int64
}

func (m Manifest) Validate(zone string) error {
	if zone == "" || m.Environment != zone || m.Build == "" || m.Migration == "" || m.ID == "" || m.At.IsZero() || m.DBSeq == 0 || m.Ledger > m.DBSeq {
		return Err
	}
	var total int64
	seen := map[string]bool{}
	count := map[string]int{}
	for _, x := range m.Items {
		if x.ID == "" || x.Digest == "" || x.Bytes <= 0 || seen[x.ID] || total > math.MaxInt64-x.Bytes {
			return Err
		}
		switch x.Kind {
		case "db", "config", "ledger", "object":
		default:
			return Err
		}
		seen[x.ID] = true
		total += x.Bytes
		count[x.Kind]++
	}
	if total != m.Bytes || count["db"] != 1 || count["config"] != 1 || count["ledger"] != 1 {
		return Err
	}
	return nil
}
func (m Manifest) Match(actual []Item) error {
	if len(actual) != len(m.Items) {
		return Err
	}
	index := map[string]Item{}
	for _, x := range m.Items {
		index[x.ID] = x
	}
	for _, x := range actual {
		if v, ok := index[x.ID]; !ok || v != x {
			return Err
		}
		delete(index, x.ID)
	}
	if len(index) != 0 {
		return Err
	}
	return nil
}

// @H3b
// One row per holder and independent reference; never key visibility by object alone.
type Row struct {
	ID, Account, Room, Reference, Object, Kind string
	Generation, Seq                            uint64
	Expires                                    time.Time
	Revoked                                    bool
}
type Tomb struct {
	Offset                         uint64
	Kind, Account, Room, Reference string
	Generation, Through            uint64
}
type Ledger struct {
	Environment, Snapshot         string
	From, Latest                  uint64
	Independent, Verified, AtHead bool
	Entries                       []Tomb
}
type Plan struct {
	Snapshot       string
	Ledger         uint64
	Remove, Retain []string
	Quarantined    bool
}

func (p *Plan) Order() { sort.Strings(p.Remove); sort.Strings(p.Retain) }
