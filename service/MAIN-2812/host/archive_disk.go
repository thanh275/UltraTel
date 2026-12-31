package host

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"

	s "ultratel.local/chat/snapshot"
)

const archiveRecordLimit = 16 << 20

type archiveDisk struct {
	root *os.Root
	live func() bool
}

func (d archiveDisk) active() bool {
	return d.root != nil && d.live != nil && d.live()
}

func archiveDigest(v string) bool {
	if len(v) != sha256.Size*2 {
		return false
	}
	for _, c := range v {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func archiveRecord(name string) bool {
	return strings.HasPrefix(name, "record-") && archiveDigest(name[len("record-"):])
}

func archiveOwnedStat(info os.FileInfo) *syscall.Stat_t {
	if info == nil {
		return nil
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil || uint64(stat.Uid) != uint64(os.Geteuid()) {
		return nil
	}
	return stat
}

func archivePrivateLinks(info os.FileInfo, links uint64) bool {
	stat := archiveOwnedStat(info)
	return stat != nil && (info.Mode() == 0400 || info.Mode() == 0600) && uint64(stat.Nlink) == links
}

func archivePrivate(info os.FileInfo) bool {
	return archivePrivateLinks(info, 1)
}

func (d archiveDisk) stream(dst io.Writer, src io.Reader, size int64) error {
	buf := make([]byte, 64<<10)
	defer clear(buf)
	for d.active() {
		want := min(int64(len(buf)), size)
		if want == 0 {
			want = 1
		}
		n, err := src.Read(buf[:want])
		if !d.active() || n < 0 || int64(n) > want || int64(n) > size || err != nil && err != io.EOF {
			return s.Err
		}
		if n > 0 {
			written, e := dst.Write(buf[:n])
			if e != nil || written != n || !d.active() {
				return s.Err
			}
			size -= int64(n)
		}
		if err == io.EOF {
			if size == 0 && d.active() {
				return nil
			}
			return s.Err
		}
		if n == 0 {
			return s.Err
		}
	}
	return s.Err
}

func (d archiveDisk) load(name string, info os.FileInfo, dst io.Writer) error {
	if !d.active() || !archivePrivate(info) {
		return s.Err
	}
	f, err := d.root.Open(name)
	if err != nil {
		return s.Err
	}
	opened, err := f.Stat()
	if err != nil || !archivePrivate(opened) || !os.SameFile(info, opened) || opened.Size() != info.Size() || d.stream(dst, f, info.Size()) != nil {
		f.Close()
		return s.Err
	}
	last, err := f.Stat()
	if f.Close() != nil || err != nil || !archivePrivate(last) || !os.SameFile(info, last) || last.Size() != info.Size() {
		return s.Err
	}
	current, err := d.root.Lstat(name)
	if err != nil || !archivePrivate(current) || !os.SameFile(info, current) || current.Size() != info.Size() || !d.active() {
		return s.Err
	}
	return nil
}

func (d archiveDisk) verify(x s.Item) (bool, error) {
	if !d.active() || x.Bytes <= 0 || !archiveDigest(x.Digest) {
		return false, s.Err
	}
	name := "block-" + x.Digest
	info, err := d.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) && d.active() {
		return false, nil
	}
	if err != nil || !archivePrivate(info) || info.Size() != x.Bytes {
		return false, s.Err
	}
	h := sha256.New()
	if d.load(name, info, h) != nil || hex.EncodeToString(h.Sum(nil)) != x.Digest || !d.active() {
		return false, s.Err
	}
	return true, nil
}

func (d archiveDisk) read(name string, limit int64) ([]byte, error) {
	if !d.active() || !archiveRecord(name) || limit <= 0 {
		return nil, s.Err
	}
	info, err := d.root.Lstat(name)
	if err != nil || !archivePrivate(info) || info.Size() <= 0 || info.Size() > min(limit, int64(archiveRecordLimit)) {
		return nil, s.Err
	}
	var data bytes.Buffer
	data.Grow(int(info.Size()))
	if d.load(name, info, &data) != nil || !d.active() {
		return nil, s.Err
	}
	return data.Bytes(), nil
}

func (d archiveDisk) publish(name string, src io.Reader, size int64, digest string) (result error) {
	if !d.active() || src == nil || size <= 0 || !archiveDigest(digest) || name != "block-"+digest && !archiveRecord(name) {
		return s.Err
	}
	temp := ".tmp-" + rand.Text()
	f, err := d.root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return s.Err
	}
	own, err := f.Stat()
	closed, linked := false, false
	defer func() {
		if !closed {
			f.Close()
		}
		current, e := d.root.Lstat(temp)
		if e != nil || own == nil || !os.SameFile(own, current) || d.root.Remove(temp) != nil {
			result = s.Err
		}
		if linked {
			dir, e := d.root.Open(".")
			if e != nil {
				result = s.Err
				return
			}
			e = dir.Sync()
			if dir.Close() != nil || e != nil || !d.active() {
				result = s.Err
			}
			final, e := d.root.Lstat(name)
			if e != nil || !archivePrivate(final) || !os.SameFile(own, final) || final.Size() != size || !d.active() {
				result = s.Err
			}
		}
	}()
	if err != nil || !archivePrivate(own) || own.Size() != 0 {
		return s.Err
	}
	h := sha256.New()
	if d.stream(io.MultiWriter(f, h), src, size) != nil || hex.EncodeToString(h.Sum(nil)) != digest || !d.active() || f.Sync() != nil {
		return s.Err
	}
	err = f.Close()
	closed = true
	if err != nil || !d.active() {
		return s.Err
	}
	current, err := d.root.Lstat(temp)
	if err != nil || !archivePrivate(current) || !os.SameFile(own, current) || current.Size() != size || !d.active() || d.root.Link(temp, name) != nil {
		return s.Err
	}
	linked = true
	committed, err := d.root.Lstat(name)
	if err != nil || !archivePrivateLinks(committed, 2) || !os.SameFile(own, committed) || committed.Size() != size || !d.active() {
		return s.Err
	}
	return nil
}

func (d archiveDisk) ingest(x s.Item, src io.Reader) error {
	if !d.active() || src == nil || x.Bytes <= 0 || !archiveDigest(x.Digest) {
		return s.Err
	}
	if d.publish("block-"+x.Digest, src, x.Bytes, x.Digest) != nil {
		return s.Err
	}
	ok, err := d.verify(x)
	if err != nil || !ok || !d.active() {
		return s.Err
	}
	return nil
}

func (d archiveDisk) put(name string, data []byte) error {
	if !d.active() || !archiveRecord(name) || len(data) == 0 || len(data) > archiveRecordLimit {
		return s.Err
	}
	sum := sha256.Sum256(data)
	if d.publish(name, bytes.NewReader(data), int64(len(data)), hex.EncodeToString(sum[:])) != nil {
		return s.Err
	}
	stored, err := d.read(name, int64(len(data)))
	if err != nil || !bytes.Equal(stored, data) || !d.active() {
		return s.Err
	}
	return nil
}
