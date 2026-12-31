package host

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"reflect"
	"slices"
	"sync"

	s "ultratel.local/chat/snapshot"
	mac "ultratel.local/mac/mac"
)

type vaultPhase uint8

const (
	vaultNew vaultPhase = iota
	vaultLocked
	vaultStaged
	vaultMissing
	vaultMeasured
	vaultDone
)

type archiveVault struct {
	ctx     context.Context
	catalog ArchiveCatalog
	disk    archiveDisk
	source  func(context.Context, string, string, s.Item) (io.ReadCloser, error)
	lock    func(context.Context, string) (func(), error)

	mu      sync.Mutex
	busy    bool
	stopped bool
	phase   vaultPhase
	pinned  s.Manifest
	next    int
	release func()
	cancel  func() bool
}

// NewArchiveVault binds one capture to the supervisor's private volume.
// The caller owns root and must reconcile uncertain publication outcomes.
func NewArchiveVault(ctx context.Context, root *os.Root, catalog ArchiveCatalog, source func(context.Context, string, string, s.Item) (io.ReadCloser, error), lock func(context.Context, string) (func(), error)) (mac.Vault, error) {
	if !archiveLive(ctx) || root == nil || !archiveText(catalog.Zone) || catalog.Now == nil ||
		catalog.Current == nil || catalog.Seal == nil || catalog.Open == nil || source == nil || lock == nil {
		return nil, s.Err
	}
	v := &archiveVault{ctx: ctx, catalog: catalog, source: source, lock: lock}
	v.disk = archiveDisk{root: root, live: v.live}
	if !v.live() {
		return nil, s.Err
	}
	return v, nil
}

func (v *archiveVault) running() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return !v.stopped
}

func (v *archiveVault) live() bool {
	return v.running() && archiveLive(v.ctx) && v.catalog.Current() && archiveLive(v.ctx) && v.running()
}

// Only the active operation touches capture state. Abort and cancellation
// mark it stopped immediately and leave cleanup to that operation if busy.
func (v *archiveVault) finish(terminal bool) (ok bool) {
	v.mu.Lock()
	if terminal {
		v.stopped = true
	}
	if !v.stopped {
		v.busy = false
		v.mu.Unlock()
		return true
	}
	release, cancel := v.release, v.cancel
	v.release, v.cancel = nil, nil
	v.pinned, v.next, v.phase = s.Manifest{}, 0, vaultDone
	v.busy = false
	v.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if release != nil {
		defer func() {
			if recover() != nil {
				ok = false
			}
		}()
		release()
	}
	return terminal
}

func (v *archiveVault) Abort() {
	if v == nil {
		return
	}
	v.mu.Lock()
	if v.stopped {
		v.mu.Unlock()
		return
	}
	v.stopped = true
	busy := v.busy
	v.mu.Unlock()
	if !busy {
		v.finish(true)
	}
}

func (v *archiveVault) run(want vaultPhase, work func() error) (err error) {
	if v == nil {
		return s.Err
	}
	v.mu.Lock()
	if v.busy || v.stopped {
		v.mu.Unlock()
		return s.Err
	}
	v.busy = true
	v.mu.Unlock()
	defer func() {
		if recover() != nil {
			err = s.Err
		}
		if !v.finish(err != nil || v.phase == vaultDone) {
			err = s.Err
		}
	}()
	if v.phase != want || !v.live() || work() != nil || !v.live() {
		return s.Err
	}
	return nil
}

func (v *archiveVault) Lock(zone string) (func(), error) {
	err := v.run(vaultNew, func() error {
		if zone != v.catalog.Zone {
			return s.Err
		}
		var err error
		v.release, err = v.lock(v.ctx, zone)
		if err != nil || v.release == nil || !v.live() {
			return s.Err
		}
		v.cancel = context.AfterFunc(v.ctx, v.Abort)
		v.phase = vaultLocked
		return nil
	})
	if err != nil {
		return nil, s.Err
	}
	return v.Abort, nil
}

func (v *archiveVault) Stage(m s.Manifest) error {
	return v.run(vaultLocked, func() error {
		if len(m.Items) > archiveMetadataLimit/64 {
			return s.Err
		}
		m.Items = slices.Clone(m.Items)
		now, ok := v.catalog.clock()
		if !ok || !v.catalog.validManifest(m, now) {
			return s.Err
		}
		v.pinned = m
		v.phase = vaultStaged
		return nil
	})
}

func (v *archiveVault) expected(x s.Item) bool {
	return v.next < len(v.pinned.Items) && v.pinned.Items[v.next] == x
}

func (v *archiveVault) Reuse(x s.Item) (bool, error) {
	var found bool
	err := v.run(vaultStaged, func() error {
		if !v.expected(x) {
			return s.Err
		}
		var err error
		found, err = v.disk.verify(x)
		if err != nil {
			return s.Err
		}
		if found {
			v.next++
		} else {
			v.phase = vaultMissing
		}
		return nil
	})
	return found && err == nil, err
}

func (v *archiveVault) Fetch(x s.Item) error {
	return v.run(vaultMissing, func() (err error) {
		if !v.expected(x) {
			return s.Err
		}
		src, e := v.source(v.ctx, v.catalog.Zone, v.pinned.ID, x)
		if src == nil {
			return s.Err
		}
		value := reflect.ValueOf(src)
		switch value.Kind() {
		case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
			if value.IsNil() {
				return s.Err
			}
		}
		defer func() {
			if src.Close() != nil {
				err = s.Err
			}
		}()
		if e != nil || !v.live() || v.disk.ingest(x, src) != nil {
			return s.Err
		}
		v.next++
		v.phase = vaultStaged
		return nil
	})
}

func (v *archiveVault) verifyAll() bool {
	if v.next != len(v.pinned.Items) || !v.live() {
		return false
	}
	for _, x := range v.pinned.Items {
		if ok, err := v.disk.verify(x); err != nil || !ok {
			return false
		}
	}
	return v.live()
}

func (v *archiveVault) Measure() ([]s.Item, error) {
	var items []s.Item
	err := v.run(vaultStaged, func() error {
		if !v.verifyAll() {
			return s.Err
		}
		items = slices.Clone(v.pinned.Items)
		v.phase = vaultMeasured
		return nil
	})
	if err != nil {
		return nil, s.Err
	}
	return items, nil
}

// A failed acknowledgement may follow publication. Under the archive lock,
// authenticate the original, make its directory entry durable and confirm
// that the same private file still contains exactly those bytes.
func (v *archiveVault) original(name string) (s.Receipt, bool, error) {
	var none s.Receipt
	info, err := v.disk.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) && v.live() {
		return none, false, nil
	}
	if err != nil || !archivePrivate(info) || !v.live() {
		return none, false, s.Err
	}
	raw, err := v.disk.read(name, archiveRecordLimit)
	if err != nil || !v.live() {
		return none, false, s.Err
	}
	record, err := v.catalog.decode(v.pinned.ID, raw)
	if err != nil || !reflect.DeepEqual(record.Manifest, v.pinned) ||
		record.Receipt.At.Nanosecond()%1000 != 0 || !v.live() {
		return none, false, s.Err
	}
	dir, err := v.disk.root.Open(".")
	if err != nil {
		return none, false, s.Err
	}
	err = dir.Sync()
	if dir.Close() != nil || err != nil || !v.live() {
		return none, false, s.Err
	}
	saved, err := v.disk.read(name, int64(len(raw)))
	if err != nil || !bytes.Equal(saved, raw) {
		return none, false, s.Err
	}
	final, err := v.disk.root.Lstat(name)
	if err != nil || !archivePrivate(final) || !os.SameFile(info, final) || !v.live() {
		return none, false, s.Err
	}
	return record.Receipt, true, nil
}

func (v *archiveVault) Commit(m s.Manifest) (s.Receipt, error) {
	var receipt s.Receipt
	err := v.run(vaultMeasured, func() error {
		if !reflect.DeepEqual(m, v.pinned) || !v.verifyAll() {
			return s.Err
		}
		if v.pinned.At.Nanosecond()%1000 != 0 {
			return s.Err
		}
		name, err := v.catalog.name(v.pinned.ID)
		if err != nil || !v.live() {
			return s.Err
		}
		original, found, err := v.original(name)
		if err != nil || !v.live() {
			return s.Err
		}
		if found {
			receipt = original
			v.phase = vaultDone
			return nil
		}
		name, data, expected, err := v.catalog.encode(v.pinned)
		if err != nil || !v.live() || v.disk.put(name, data) != nil || !v.live() {
			return s.Err
		}
		stored, err := v.disk.read(name, int64(len(data)))
		if err != nil || !bytes.Equal(stored, data) || !v.live() {
			return s.Err
		}
		record, err := v.catalog.decode(v.pinned.ID, stored)
		if err != nil || !reflect.DeepEqual(record.Manifest, v.pinned) || record.Receipt != expected || !v.live() {
			return s.Err
		}
		receipt = record.Receipt
		v.phase = vaultDone
		return nil
	})
	if err != nil {
		return s.Receipt{}, s.Err
	}
	return receipt, nil
}
