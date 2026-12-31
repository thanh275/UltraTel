package host

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	s "ultratel.local/chat/snapshot"
)

const archiveMetadataLimit = 16 << 20

type ArchiveRecord struct {
	Manifest s.Manifest
	Receipt  s.Receipt
}

type ArchiveCatalog struct {
	Zone    string
	Now     func() time.Time
	Current func() bool
	Seal    func([]byte) ([]byte, error)
	Open    func([]byte) ([]byte, error)
}

func archiveText(v string) bool {
	return len(v) > 0 && len(v) <= 1024 && utf8.ValidString(v) &&
		strings.TrimSpace(v) == v && strings.IndexFunc(v, unicode.IsControl) < 0
}

func (a ArchiveCatalog) name(id string) (string, error) {
	if !archiveText(a.Zone) || !archiveText(id) {
		return "", s.Err
	}
	sum := sha256.Sum256([]byte(a.Zone + "\x00" + id))
	return "record-" + hex.EncodeToString(sum[:]), nil
}

func (a ArchiveCatalog) validManifest(m s.Manifest, now time.Time) bool {
	if !archiveText(a.Zone) || m.Environment != a.Zone || !archiveText(m.ID) ||
		!archiveText(m.Build) || !archiveText(m.Migration) || m.At.Location() != time.UTC ||
		m.At.IsZero() || m.At.After(now) || len(m.Items) > archiveMetadataLimit/(2*sha256.Size) {
		return false
	}
	remaining := archiveMetadataLimit
	for _, item := range m.Items {
		if !archiveText(item.ID) || !archiveText(item.Kind) || len(item.Digest) != 2*sha256.Size {
			return false
		}
		for _, c := range item.Digest {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
		remaining -= len(item.ID) + len(item.Kind) + len(item.Digest)
		if remaining < 0 {
			return false
		}
	}
	return m.Validate(a.Zone) == nil
}

func archiveReceipt(m s.Manifest, at time.Time) s.Receipt {
	return s.Receipt{
		Snapshot: m.ID, Environment: m.Environment, At: at,
		Watermark: m.Ledger, Items: len(m.Items), Bytes: m.Bytes,
	}
}

func (a ArchiveCatalog) clock() (time.Time, bool) {
	if a.Current == nil || a.Now == nil || !a.Current() {
		return time.Time{}, false
	}
	now := a.Now().UTC()
	return now, !now.IsZero()
}

func (a ArchiveCatalog) encode(m s.Manifest) (string, []byte, s.Receipt, error) {
	name, err := a.name(m.ID)
	if err != nil || a.Seal == nil {
		return "", nil, s.Receipt{}, s.Err
	}
	now, ok := a.clock()
	if !ok || !a.validManifest(m, now) {
		return "", nil, s.Receipt{}, s.Err
	}
	// The D1 completion is persisted at PostgreSQL microsecond precision.
	// Never alter the signed capture time or move the receipt into the future.
	observed := now.Truncate(time.Microsecond)
	if m.At.Nanosecond()%1000 != 0 || observed.Before(m.At) {
		return "", nil, s.Receipt{}, s.Err
	}
	r := archiveReceipt(m, observed)
	plain, err := json.Marshal(ArchiveRecord{Manifest: m, Receipt: r})
	if err != nil || len(plain) > archiveMetadataLimit {
		return "", nil, s.Receipt{}, s.Err
	}
	sealed, err := a.Seal(bytes.Clone(plain))
	if err != nil || len(sealed) == 0 || len(sealed) > archiveMetadataLimit || bytes.Equal(sealed, plain) {
		return "", nil, s.Receipt{}, s.Err
	}
	data := bytes.Clone(sealed)
	end, ok := a.clock()
	if !ok || end.Before(now) {
		return "", nil, s.Receipt{}, s.Err
	}
	return name, data, r, nil
}

func (a ArchiveCatalog) decode(id string, data []byte) (ArchiveRecord, error) {
	if !archiveText(a.Zone) || !archiveText(id) || a.Open == nil || len(data) == 0 || len(data) > archiveMetadataLimit {
		return ArchiveRecord{}, s.Err
	}
	now, ok := a.clock()
	if !ok {
		return ArchiveRecord{}, s.Err
	}
	plain, err := a.Open(bytes.Clone(data))
	if err != nil || len(plain) == 0 || len(plain) > archiveMetadataLimit || bytes.Equal(plain, data) {
		return ArchiveRecord{}, s.Err
	}
	var record ArchiveRecord
	if json.Unmarshal(plain, &record) != nil {
		return ArchiveRecord{}, s.Err
	}
	m, r := record.Manifest, record.Receipt
	if m.ID != id || !a.validManifest(m, now) || r.At.Location() != time.UTC ||
		r.At.IsZero() || r.At.Before(m.At) || r.At.After(now) || r != archiveReceipt(m, r.At) {
		return ArchiveRecord{}, s.Err
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(canonical, plain) {
		return ArchiveRecord{}, s.Err
	}
	end, ok := a.clock()
	if !ok || end.Before(now) {
		return ArchiveRecord{}, s.Err
	}
	return record, nil
}
