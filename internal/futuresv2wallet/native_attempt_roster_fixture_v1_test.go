//go:build linux || darwin

package futuresv2wallet

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Synthetic fixture-only roster/file preprovisioning; no actual role.
func syntheticNativeAttemptRosterV1(t *testing.T, lane string, target NativeAttemptRosterStoreV1) (*NativeAttemptRosterV1, NativeAttemptRosterPinV1) {
	t.Helper()
	partition := NativeStockAttemptPartitionV1
	if lane == BI2XFeeLaneV1 {
		partition = NativeBI2XAttemptPartitionV1
	}
	head := target.InitialHead
	h := NativeAttemptRosterHeaderV1{Version: 1, Partition: partition, Lane: lane, ReleaseRef: head.ReleaseRef, ReleaseEpoch: head.ReleaseEpoch, ApprovalRef: "synthetic-roster", ApprovalSHA256: rnTestHash("synthetic independently approved complete store roster")}
	for _, sym := range nativeAttemptRosterSymbolsV1(partition, lane) {
		if sym == target.Symbol {
			h.Stores = append(h.Stores, target)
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
		raw := recoveryJSONV3(t, StockAttemptJournalHeaderV1{Version: 1, Lane: lane, StoreRef: ref, ReleaseRef: head.ReleaseRef, ReleaseEpoch: head.ReleaseEpoch, Symbol: sym})
		path := filepath.Join(d, stockAttemptJournalNameV1)
		if e = os.WriteFile(path, append(bytes.Clone(raw), '\n'), 0600); e != nil {
			t.Fatal(e)
		}
		f, e := os.Stat(path)
		if e != nil {
			t.Fatal(e)
		}
		fs := f.Sys().(*syscall.Stat_t)
		q := head
		q.Symbol = sym
		h.Stores = append(h.Stores, NativeAttemptRosterStoreV1{Symbol: sym, Directory: d, StoreRef: ref, HeaderSHA256: ownerModeDigestV3(raw), Device: uint64(fs.Dev), Inode: uint64(fs.Ino), InitialHead: q})
	}
	d, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	raw := recoveryJSONV3(t, h)
	path := filepath.Join(d, nativeAttemptRosterNameV1)
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	f, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	fs := f.Sys().(*syscall.Stat_t)
	p := NativeAttemptRosterPinV1{Directory: d, Partition: partition, Lane: lane, ReleaseRef: head.ReleaseRef, ReleaseEpoch: head.ReleaseEpoch, ApprovalRef: h.ApprovalRef, ApprovalSHA256: h.ApprovalSHA256, HeaderSHA256: ownerModeDigestV3(raw), Device: uint64(fs.Dev), Inode: uint64(fs.Ino)}
	r, e := OpenNativeAttemptRosterV1(p)
	if e != nil {
		t.Fatal("exact synthetic roster", e)
	}
	return r, p
}

func TestNativeAttemptRosterExactPartitionAndFenceV1(t *testing.T) {
	h := ConditionalProtectionHeadV1{ReleaseRef: "synthetic-release", ReleaseEpoch: 1, Symbol: "BTC-BI2XUSD", WriterID: "synthetic-writer", WriterGeneration: 1, LeaseSHA256: rnTestHash("lease"), CheckpointRef: "synthetic-checkpoint", SourceSequence: 1, BookSequence: 1, SourceSHA256: rnTestHash("source"), BookSHA256: rnTestHash("book")}
	j, p, roster := stockAttemptSyntheticJournalV1(t, NativeStockPlanLaneV1, h.ReleaseRef, h.Symbol, h.ReleaseEpoch, h)
	defer roster.Close()
	defer j.Close()
	if !j.Matches(p.Lane, p.ReleaseRef, p.Symbol, p.ReleaseEpoch) {
		t.Fatal("exact roster rejected")
	}
	for _, change := range []func(*NativeAttemptRosterPinV1){
		func(q *NativeAttemptRosterPinV1) { q.Lane = OwnerFeeLaneV1 },
		func(q *NativeAttemptRosterPinV1) { q.ReleaseEpoch++ },
		func(q *NativeAttemptRosterPinV1) { q.Inode++ },
		func(q *NativeAttemptRosterPinV1) { q.HeaderSHA256 = rnTestHash("different roster") },
	} {
		q := roster.pin
		change(&q)
		if r, e := OpenNativeAttemptRosterV1(q); e == nil {
			r.Close()
			t.Fatal("wrong independently retained roster admitted")
		}
	}
	other := roster.header.Stores[0]
	if other.Symbol == h.Symbol {
		t.Fatal("fixture scope")
	}
	path := filepath.Join(other.Directory, stockAttemptJournalNameV1)
	if e := os.Rename(path, path+".hold"); e != nil {
		t.Fatal(e)
	}
	defer func() {
		if e := os.Rename(path+".hold", path); e != nil {
			t.Error(e)
		}
	}()
	if r, e := OpenNativeAttemptRosterV1(roster.pin); e == nil {
		r.Close()
		t.Fatal("missing store admitted on reopen")
	}
	if _, e := ReviewNativeStockPartitionV1(roster, []*StockAttemptJournalV1{j}, nil, 1); e == nil {
		t.Fatal("incomplete partition review")
	}
	if !j.Matches(p.Lane, p.ReleaseRef, p.Symbol, p.ReleaseEpoch) {
		t.Fatal("unrelated symbol caused global hold")
	}
	changed := h
	changed.LeaseSHA256 = rnTestHash("different generation lease")
	if nativeAttemptFenceAdvanceV1(h, changed, false) {
		t.Fatal("same-generation changed lease")
	}
	changed.WriterGeneration++
	changed.SourceSHA256 = rnTestHash("rotated writer source")
	if !nativeAttemptFenceAdvanceV1(h, changed, false) || nativeAttemptFenceAdvanceV1(h, changed, true) || nativeAttemptFenceAdvanceV1(changed, h, false) {
		t.Fatal("generation/source fence")
	}
	changed.LeaseSHA256 = h.LeaseSHA256
	if nativeAttemptFenceAdvanceV1(h, changed, false) {
		t.Fatal("new generation reused old lease")
	}
	f, e := os.OpenFile(filepath.Join(roster.pin.Directory, nativeAttemptRosterNameV1), os.O_WRONLY|os.O_APPEND, 0)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.Write([]byte("\n")); e != nil {
		f.Close()
		t.Fatal(e)
	}
	if e = f.Sync(); e != nil {
		f.Close()
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	if j.Matches(p.Lane, p.ReleaseRef, p.Symbol, p.ReleaseEpoch) {
		t.Fatal("corrupt live anchor admitted")
	}
}
