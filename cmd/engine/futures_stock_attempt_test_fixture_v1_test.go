//go:build linux || darwin

package main

import (
	"bytes"
	"encoding/json"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Synthetic test-only storage provisioning; never invoked by runtime.
func engineStockAttemptFixtureV1(t *testing.T, lane, release, symbol string, epoch int64) (*wallet.StockAttemptJournalV1, wallet.StockAttemptJournalPinV1) {
	t.Helper()
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	h := wallet.StockAttemptJournalHeaderV1{Version: 1, Lane: lane, StoreRef: "synthetic-stock", ReleaseRef: release, ReleaseEpoch: epoch, Symbol: symbol}
	raw, e := json.Marshal(h)
	if e != nil {
		t.Fatal(e)
	}
	name := filepath.Join(dir, "stock-attempts.v1.jsonl")
	if e = os.WriteFile(name, append(bytes.Clone(raw), '\n'), 0600); e != nil {
		t.Fatal(e)
	}
	st, e := os.Stat(name)
	if e != nil {
		t.Fatal(e)
	}
	fs := st.Sys().(*syscall.Stat_t)
	p := wallet.StockAttemptJournalPinV1{Directory: dir, StoreRef: h.StoreRef, Lane: lane, ReleaseRef: release, ReleaseEpoch: epoch, Symbol: symbol, HeaderSHA256: standardV2PreflightDigest(raw), Device: uint64(fs.Dev), Inode: uint64(fs.Ino)}
	j, e := wallet.OpenStockAttemptJournalV1(p)
	if e != nil {
		t.Fatal(e)
	}
	return j, p
}
