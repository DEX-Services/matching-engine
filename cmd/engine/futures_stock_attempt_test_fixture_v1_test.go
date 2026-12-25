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
func engineStockAttemptFixtureV1(t *testing.T, lane string, pin wallet.NativePlanPrestatePinV1) (*wallet.StockAttemptJournalV1, wallet.StockAttemptJournalPinV1, *wallet.NativeAttemptRosterV1) {
	release, symbol, epoch := pin.ReleaseRef, pin.Symbol, pin.ReleaseEpoch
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
	head := wallet.ConditionalProtectionHeadV1{ReleaseRef: release, ReleaseEpoch: epoch, Symbol: symbol, WriterID: pin.WriterID, WriterGeneration: pin.WriterGeneration, LeaseSHA256: pin.LeaseSHA256, CheckpointRef: pin.CheckpointRef, SourceSequence: pin.SourceSequence, BookSequence: pin.BookSequence, SourceSHA256: pin.SourceSHA256, BookSHA256: pin.BookSHA256}
	h2 := wallet.NativeAttemptRosterHeaderV1{Version: 1, Partition: wallet.NativeStockAttemptPartitionV1, Lane: lane, ReleaseRef: release, ReleaseEpoch: epoch, ApprovalRef: "synthetic-stock-roster", ApprovalSHA256: standardV2PreflightDigest([]byte("synthetic independent approval"))}
	for _, sym := range []string{"ADA-BI2XUSD", "AVAX-BI2XUSD", "BTC-BI2XUSD", "DOGE-BI2XUSD", "ETH-BI2XUSD", "LINK-BI2XUSD", "SOL-BI2XUSD", "TAO-BI2XUSD", "XRP-BI2XUSD"} {
		q := head
		q.Symbol = sym
		if sym == symbol {
			h2.Stores = append(h2.Stores, wallet.NativeAttemptRosterStoreV1{Symbol: sym, Directory: p.Directory, StoreRef: p.StoreRef, HeaderSHA256: p.HeaderSHA256, Device: p.Device, Inode: p.Inode, InitialHead: q})
			continue
		}
		d, e := filepath.EvalSymlinks(t.TempDir())
		if e != nil {
			t.Fatal(e)
		}
		if e = os.Chmod(d, 0700); e != nil {
			t.Fatal(e)
		}
		ref := "synthetic-" + sym
		x, e := json.Marshal(wallet.StockAttemptJournalHeaderV1{Version: 1, Lane: lane, StoreRef: ref, ReleaseRef: release, ReleaseEpoch: epoch, Symbol: sym})
		if e != nil {
			t.Fatal(e)
		}
		f := filepath.Join(d, "stock-attempts.v1.jsonl")
		if e = os.WriteFile(f, append(bytes.Clone(x), '\n'), 0600); e != nil {
			t.Fatal(e)
		}
		st, e := os.Stat(f)
		if e != nil {
			t.Fatal(e)
		}
		id := st.Sys().(*syscall.Stat_t)
		h2.Stores = append(h2.Stores, wallet.NativeAttemptRosterStoreV1{Symbol: sym, Directory: d, StoreRef: ref, HeaderSHA256: standardV2PreflightDigest(x), Device: uint64(id.Dev), Inode: uint64(id.Ino), InitialHead: q})
	}
	rd, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(rd, 0700); e != nil {
		t.Fatal(e)
	}
	rb, e := json.Marshal(h2)
	if e != nil {
		t.Fatal(e)
	}
	rp := filepath.Join(rd, "native-attempt-roster.v1.json")
	if e = os.WriteFile(rp, rb, 0600); e != nil {
		t.Fatal(e)
	}
	rs, e := os.Stat(rp)
	if e != nil {
		t.Fatal(e)
	}
	ri := rs.Sys().(*syscall.Stat_t)
	roster, e := wallet.OpenNativeAttemptRosterV1(wallet.NativeAttemptRosterPinV1{Directory: rd, Partition: h2.Partition, Lane: lane, ReleaseRef: release, ReleaseEpoch: epoch, ApprovalRef: h2.ApprovalRef, ApprovalSHA256: h2.ApprovalSHA256, HeaderSHA256: standardV2PreflightDigest(rb), Device: uint64(ri.Dev), Inode: uint64(ri.Ino)})
	if e != nil {
		t.Fatal(e)
	}
	if e = j.BindNativeAttemptRoster(roster); e != nil {
		t.Fatal(e)
	}
	return j, p, roster
}
