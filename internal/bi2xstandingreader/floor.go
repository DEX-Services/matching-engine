//go:build linux || darwin

package bi2xstandingreader

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// No network side effects occur before this existing owner-only floor and
// separate signed-lease high-water have been verified. No CLI initializes it.
type floor struct {
	Version            int    `json:"version"`
	PolicySHA256       string `json:"policySha256"`
	LeaseGeneration    uint64 `json:"leaseGeneration"`
	LeaseExpiresUnixMS int64  `json:"leaseExpiresUnixMs"`
	MarkUnixMS         int64  `json:"markUnixMs"`
	MarkDigest         string `json:"markDigest"`
	WallUnixMS         int64  `json:"wallUnixMs"`
	Revoked            bool   `json:"revoked"`
}

const floorFile = "observer-floor.json"

type floorStore struct {
	root  *os.Root
	state floor
}

func privateOwner(i os.FileInfo, mode os.FileMode) bool {
	s, ok := i.Sys().(*syscall.Stat_t)
	return ok && int(s.Uid) == os.Geteuid() && i.Mode().Perm() == mode
}
func regularOwnedState(st os.FileInfo) bool {
	return st != nil && st.Mode().IsRegular() && privateOwner(st, 0600) &&
		st.Size() > 0 && st.Size() <= 16384 && st.Sys().(*syscall.Stat_t).Nlink == 1
}

func readOwned(root *os.Root, name string) ([]byte, error) {
	if name == "" || filepath.Base(name) != name || name == "." || name == ".." {
		return nil, errReaderScope
	}
	// os.Root limits escape from the root, but contained symlinks are
	// not a valid way to select authenticated state or fixture evidence.
	before, e := root.Lstat(name)
	if e != nil || !regularOwnedState(before) {
		return nil, errReaderScope
	}
	f, e := root.OpenFile(name, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, errReaderScope
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !regularOwnedState(st) || !os.SameFile(before, st) {
		return nil, errReaderScope
	}
	b, e := io.ReadAll(io.LimitReader(f, 16385))
	after, statErr := root.Lstat(name)
	if e != nil || int64(len(b)) != st.Size() || statErr != nil || !regularOwnedState(after) ||
		!os.SameFile(st, after) || after.Size() != st.Size() || !after.ModTime().Equal(st.ModTime()) {
		return nil, errReaderScope
	}
	return b, nil
}
func openFloor(path, sha string) (*floorStore, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errReaderScope
	}
	p, e := filepath.EvalSymlinks(path)
	if e != nil || p != path {
		return nil, errReaderScope
	}
	before, e := os.Lstat(path)
	if e != nil || !before.IsDir() || !privateOwner(before, 0700) {
		return nil, errReaderScope
	}
	r, e := os.OpenRoot(path)
	if e != nil {
		return nil, errReaderScope
	}
	st, e := r.Stat(".")
	if e != nil || !st.IsDir() || !privateOwner(st, 0700) || !os.SameFile(before, st) {
		r.Close()
		return nil, errReaderScope
	}
	b, e := readOwned(r, floorFile)
	var f floor
	if e != nil || !exactJSON(b, &f) || f.Version != 1 || f.PolicySHA256 != sha || f.MarkUnixMS < 0 || f.WallUnixMS < 0 ||
		f.MarkUnixMS > f.WallUnixMS || f.LeaseExpiresUnixMS < 0 || (f.LeaseGeneration == 0) != (f.LeaseExpiresUnixMS == 0) ||
		(f.MarkUnixMS == 0 && f.MarkDigest != "") || (f.MarkUnixMS > 0 && !validDigest(f.MarkDigest)) {
		r.Close()
		return nil, errReaderScope
	}
	return &floorStore{root: r, state: f}, nil
}
func (f *floorStore) close() {
	if f != nil {
		f.root.Close()
	}
}
func (f *floorStore) check() error {
	var disk floor
	b, e := readOwned(f.root, floorFile)
	if e != nil || !exactJSON(b, &disk) || f.state != disk {
		return errReaderScope
	}
	return nil
}
func (f *floorStore) save(next floor) error {
	if f.check() != nil {
		return errReaderScope
	}
	var random [12]byte
	if _, e := rand.Read(random[:]); e != nil {
		return errReaderScope
	}
	name := ".observed-" + hex.EncodeToString(random[:])
	w, e := f.root.OpenFile(name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if e != nil {
		return errReaderScope
	}
	defer f.root.Remove(name)
	defer w.Close()
	b, e := json.Marshal(next)
	if e != nil {
		return errReaderScope
	}
	if n, e := w.Write(b); e != nil || n != len(b) || w.Sync() != nil || w.Close() != nil || f.root.Rename(name, floorFile) != nil {
		return errReaderScope
	}
	d, e := f.root.Open(".")
	if e != nil {
		return errReaderScope
	}
	defer d.Close()
	if d.Sync() != nil {
		return errReaderScope
	}
	f.state = next
	return nil
}
