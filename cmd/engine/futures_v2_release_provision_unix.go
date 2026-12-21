//go:build darwin || linux

package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func protectedV2Directory(path string, st os.FileInfo, owner uint32) bool {
	if !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Mode()&os.ModeSymlink != 0 {
		return false
	}
	x, ok := st.Sys().(*syscall.Stat_t)
	if !ok || x.Uid != owner {
		return false
	}
	actual, e := filepath.EvalSymlinks(path)
	if e != nil {
		return false
	}
	// macOS maps /etc and /var under /private for the local native binary.
	// Ignore only those platform aliases, not a custom symlink within root.
	if actual != path && !(actual == "/private"+path && (strings.HasPrefix(path, "/etc/") || strings.HasPrefix(path, "/var/"))) {
		return false
	}
	return true
}

func readProtectedV2OperatorFile(dir, name string, owner uint32, max int64, secret bool) ([]byte, error) {
	if name != filepath.Base(name) || name == "." || name == ".." {
		return nil, errV2OperatorProvision
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return nil, errV2OperatorProvision
	}
	defer root.Close()
	// Verify the opened rooted directory rather than trusting the earlier
	// path observation. Nonblocking no-follow reads cannot get trapped by
	// a named pipe or follow a final symlink if an operator replaces a file.
	inside, e := root.Stat(".")
	if e != nil || !protectedV2Directory(dir, inside, owner) {
		return nil, errV2OperatorProvision
	}
	f, e := root.OpenFile(name, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, errV2OperatorProvision
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 ||
		(secret && st.Mode().Perm()&0007 != 0) || st.Size() <= 0 || st.Size() > max {
		return nil, errV2OperatorProvision
	}
	x, ok := st.Sys().(*syscall.Stat_t)
	if !ok || x.Uid != owner || x.Nlink != 1 {
		return nil, errV2OperatorProvision
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) != st.Size() {
		return nil, errV2OperatorProvision
	}
	return b, nil
}
