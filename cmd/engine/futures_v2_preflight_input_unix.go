//go:build darwin || linux

package main

import (
	"io"
	"os"

	"syscall"
)

func readStandardV2PreflightFile(path string, max int64) ([]byte, error) {
	// Fail closed on symlinks, pipes, unbounded files and shared writable
	// inputs. Open read-only without blocking even if a path was replaced.
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, errV2DryRunProof
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Size() <= 0 || st.Size() > max {
		return nil, errV2DryRunProof
	}
	raw, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(raw)) != st.Size() {
		return nil, errV2DryRunProof
	}
	return raw, nil
}
