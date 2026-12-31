package m5runtime

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// AuditStore publishes immutable records on a local Darwin or Linux filesystem.
// The service account must control the namespace. Provision a private directory
// on a filesystem supporting hard links and directory fsync. Do not move its
// ancestors while it is in use.
type AuditStore struct {
	dir      string
	original os.FileInfo
}

func OpenAuditStore(dir string) (*AuditStore, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, os.ErrInvalid
	}
	s := &AuditStore{dir: dir}
	d, err := s.directory()
	if err != nil {
		return nil, err
	}
	defer d.Close()
	s.original, err = d.Stat()
	if err != nil {
		return nil, err
	}
	return s, nil
}

func auditOwned(info os.FileInfo, mode os.FileMode) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode() == mode && st.Uid == uint32(os.Geteuid())
}

func (s *AuditStore) directory() (*os.File, error) {
	physical, err := filepath.EvalSymlinks(s.dir)
	if err != nil {
		return nil, err
	}
	if physical != s.dir {
		return nil, os.ErrPermission
	}
	d, err := os.OpenFile(s.dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	info, err := d.Stat()
	if err != nil {
		d.Close()
		return nil, err
	}
	if !auditOwned(info, os.ModeDir|0700) || (s.original != nil && !os.SameFile(s.original, info)) {
		d.Close()
		return nil, os.ErrPermission
	}
	return d, nil
}

func (s *AuditStore) validate(ctx context.Context, key string) error {
	if ctx == nil || s == nil || s.original == nil || len(key) != 64 {
		return os.ErrInvalid
	}
	for _, c := range key {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return os.ErrInvalid
		}
	}
	return ctx.Err()
}

// Get returns a fresh copy. A missing record satisfies errors.Is(err, os.ErrNotExist).
func (s *AuditStore) Get(ctx context.Context, key string) ([]byte, error) {
	if err := s.validate(ctx, key); err != nil {
		return nil, err
	}
	d, err := s.directory()
	if err != nil {
		return nil, err
	}
	defer d.Close()
	// A writer may have published the link and lost its response before
	// fsync. Never attest an entry until its directory is durable too.
	data, err := readAuditRecord(filepath.Join(s.dir, key))
	if err != nil {
		return nil, err
	}
	if err = d.Sync(); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	return data, nil
}

func readAuditRecord(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !auditOwned(info, 0600) || info.Size() < 1 || info.Size() > 4096 {
		return nil, os.ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != info.Size() {
		return nil, os.ErrInvalid
	}
	return data, nil
}

// Put commits exactly one value per key. A conflicting write returns os.ErrExist.
// If a sync fails after publication, retry the identical value to confirm durability.
func (s *AuditStore) Put(ctx context.Context, key string, data []byte) ([]byte, error) {
	if err := s.validate(ctx, key); err != nil {
		return nil, err
	}
	if len(data) < 1 || len(data) > 4096 {
		return nil, os.ErrInvalid
	}
	d, err := s.directory()
	if err != nil {
		return nil, err
	}
	defer d.Close()
	path := filepath.Join(s.dir, key)
	// An acknowledged retry must not require space for a second record.
	if stored, readErr := readAuditRecord(path); readErr == nil {
		if !bytes.Equal(stored, data) {
			return nil, os.ErrExist
		}
		// The original writer may have died between link and directory sync.
		if err := d.Sync(); err != nil {
			return nil, err
		}
		return stored, nil
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return nil, readErr
	}
	f, err := os.CreateTemp(s.dir, ".pending-")
	if err != nil {
		return nil, err
	}
	name := f.Name()
	defer func() {
		if name != "" {
			_ = os.Remove(name)
		}
	}()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}

	// Link creates the final directory entry only if absent, even across processes.
	if err = os.Link(name, path); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	removeErr := os.Remove(name)
	if removeErr == nil {
		name = ""
	}
	// Another writer may have published but not yet synced the directory.
	// Also complete the durability barrier for idempotent retries.
	if err = d.Sync(); err != nil {
		return nil, err
	}
	if removeErr != nil {
		return nil, removeErr
	}
	stored, err := readAuditRecord(path)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(stored, data) {
		return nil, os.ErrExist
	}
	return stored, nil
}
