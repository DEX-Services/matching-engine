//go:build linux || darwin

package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

const NativeStockAttemptPartitionV1 = "STOCK_NINE"
const NativeBI2XAttemptPartitionV1 = "BI2X_ONLY"
const nativeAttemptRosterNameV1 = "native-attempt-roster.v1.json"

// Independent operator's exact existing immutable custody partition
// roster. No trust root/path discovery, initialization, rotation, handback,
// writer activation or native authority is provided by this local reader.
type NativeAttemptRosterPinV1 struct {
	Directory, Partition, Lane, ReleaseRef, ApprovalRef, ApprovalSHA256, HeaderSHA256 string
	ReleaseEpoch                                                                      int64
	Device, Inode                                                                     uint64
}
type NativeAttemptRosterStoreV1 struct {
	Symbol, Directory, StoreRef, HeaderSHA256 string
	Device, Inode                             uint64
	InitialHead                               ConditionalProtectionHeadV1
}
type NativeAttemptRosterHeaderV1 struct {
	Version                     int
	Partition, Lane, ReleaseRef string
	ReleaseEpoch                int64
	ApprovalRef, ApprovalSHA256 string
	Stores                      []NativeAttemptRosterStoreV1
}
type NativeAttemptRosterV1 struct {
	mu                 sync.Mutex
	pin                NativeAttemptRosterPinV1
	header             NativeAttemptRosterHeaderV1
	root               *os.Root
	file               *os.File
	rootInfo, fileInfo os.FileInfo
	closed             bool
}

func nativeAttemptRosterSymbolsV1(partition, lane string) []string {
	if partition == NativeStockAttemptPartitionV1 && (lane == NativeStockPlanLaneV1 || lane == OwnerFeeLaneV1) {
		return []string{"ADA-BI2XUSD", "AVAX-BI2XUSD", "BTC-BI2XUSD", "DOGE-BI2XUSD", "ETH-BI2XUSD", "LINK-BI2XUSD", "SOL-BI2XUSD", "TAO-BI2XUSD", "XRP-BI2XUSD"}
	}
	if partition == NativeBI2XAttemptPartitionV1 && lane == BI2XFeeLaneV1 {
		return []string{bi2xAtomicSymbol}
	}
	return nil
}
func nativeAttemptRosterHeadValidV1(h ConditionalProtectionHeadV1, release, symbol string, epoch int64) bool {
	return h.ReleaseRef == release && h.ReleaseEpoch == epoch && h.Symbol == symbol && h.WriterGeneration > 0 && h.SourceSequence > 0 && h.BookSequence > 0 && ownerModeIDsV3(h.WriterID, h.CheckpointRef) && ownerModeDigestsV3(h.LeaseSHA256, h.SourceSHA256, h.BookSHA256)
}
func nativeAttemptRosterStoreHeaderV1(x NativeAttemptRosterStoreV1, lane, release string, epoch int64) bool {
	if !filepath.IsAbs(x.Directory) || filepath.Clean(x.Directory) != x.Directory || !ownerModeIDsV3(x.StoreRef) || !ownerModeDigestsV3(x.HeaderSHA256) || x.Inode == 0 {
		return false
	}
	canon, e := filepath.EvalSymlinks(x.Directory)
	d, de := os.Lstat(x.Directory)
	if e != nil || canon != x.Directory || de != nil || !stockAttemptJournalOwnerV1(d, 0700, true) {
		return false
	}
	root, e := os.OpenRoot(x.Directory)
	if e != nil {
		return false
	}
	defer root.Close()
	rd, e := root.Stat(".")
	if e != nil || !os.SameFile(d, rd) {
		return false
	}
	name := stockAttemptJournalNameV1
	if lane == BI2XFeeLaneV1 {
		name = bi2xFeeJournalNameV8
	}
	f, e := root.OpenFile(name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return false
	}
	defer f.Close()
	info, e := f.Stat()
	rf, re := root.Lstat(name)
	if e != nil || re != nil || !stockAttemptJournalOwnerV1(info, 0600, false) || !os.SameFile(info, rf) {
		return false
	}
	st := info.Sys().(*syscall.Stat_t)
	if uint64(st.Dev) != x.Device || uint64(st.Ino) != x.Inode {
		return false
	}
	b, e := io.ReadAll(io.LimitReader(f, 8193))
	if e != nil {
		return false
	}
	ix := bytes.IndexByte(b, '\n')
	if ix < 1 || ix > 8192 || ownerModeDigestV3(b[:ix]) != x.HeaderSHA256 {
		return false
	}
	// Both reviewed journals have the same exact immutable header grammar;
	// only lane/filename and independently bound inode differ.
	var h StockAttemptJournalHeaderV1
	return stockAttemptJournalCanonicalV1(b[:ix], &h) && h == (StockAttemptJournalHeaderV1{Version: 1, Lane: lane, StoreRef: x.StoreRef, ReleaseRef: release, ReleaseEpoch: epoch, Symbol: x.Symbol})
}
func OpenNativeAttemptRosterV1(p NativeAttemptRosterPinV1) (*NativeAttemptRosterV1, error) {
	symbols := nativeAttemptRosterSymbolsV1(p.Partition, p.Lane)
	if len(symbols) == 0 || p.ReleaseEpoch < 1 || !ownerModeIDsV3(p.ReleaseRef, p.ApprovalRef) || !ownerModeDigestsV3(p.ApprovalSHA256, p.HeaderSHA256) || !filepath.IsAbs(p.Directory) || filepath.Clean(p.Directory) != p.Directory || p.Inode == 0 {
		return nil, ErrAuthority
	}
	canon, e := filepath.EvalSymlinks(p.Directory)
	d, de := os.Lstat(p.Directory)
	if e != nil || canon != p.Directory || de != nil || !stockAttemptJournalOwnerV1(d, 0700, true) {
		return nil, ErrAuthority
	}
	root, e := os.OpenRoot(p.Directory)
	if e != nil {
		return nil, ErrAuthority
	}
	good := false
	defer func() {
		if !good {
			root.Close()
		}
	}()
	rd, e := root.Stat(".")
	if e != nil || !os.SameFile(d, rd) || !stockAttemptJournalOwnerV1(rd, 0700, true) {
		return nil, ErrAuthority
	}
	file, e := root.OpenFile(nativeAttemptRosterNameV1, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, ErrAuthority
	}
	defer func() {
		if !good {
			file.Close()
		}
	}()
	info, e := file.Stat()
	rf, re := root.Lstat(nativeAttemptRosterNameV1)
	if e != nil || re != nil || !stockAttemptJournalOwnerV1(info, 0600, false) || !os.SameFile(info, rf) || info.Size() < 1 || info.Size() > 64<<10 {
		return nil, ErrAuthority
	}
	st := info.Sys().(*syscall.Stat_t)
	if uint64(st.Dev) != p.Device || uint64(st.Ino) != p.Inode || syscall.Flock(int(file.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) != nil {
		return nil, ErrAuthority
	}
	raw, e := io.ReadAll(io.NewSectionReader(file, 0, info.Size()))
	var h NativeAttemptRosterHeaderV1
	if e != nil || int64(len(raw)) != info.Size() || ownerModeDigestV3(raw) != p.HeaderSHA256 || !stockAttemptJournalCanonicalV1(raw, &h) || h.Version != 1 || h.Partition != p.Partition || h.Lane != p.Lane || h.ReleaseRef != p.ReleaseRef || h.ReleaseEpoch != p.ReleaseEpoch || h.ApprovalRef != p.ApprovalRef || h.ApprovalSHA256 != p.ApprovalSHA256 || len(h.Stores) != len(symbols) {
		return nil, ErrAuthority
	}
	dirs, refs, ids := map[string]bool{p.Directory: true}, map[string]bool{}, map[[2]uint64]bool{{p.Device, p.Inode}: true}
	for i, x := range h.Stores {
		id := [2]uint64{x.Device, x.Inode}
		if x.Symbol != symbols[i] || dirs[x.Directory] || refs[x.StoreRef] || ids[id] || !nativeAttemptRosterHeadValidV1(x.InitialHead, p.ReleaseRef, x.Symbol, p.ReleaseEpoch) || !nativeAttemptRosterStoreHeaderV1(x, p.Lane, p.ReleaseRef, p.ReleaseEpoch) {
			return nil, ErrAuthority
		}
		dirs[x.Directory], refs[x.StoreRef], ids[id] = true, true, true
	}
	r := &NativeAttemptRosterV1{pin: p, header: h, root: root, file: file, rootInfo: rd, fileInfo: info}
	if !r.stillV1() {
		return nil, ErrAuthority
	}
	good = true
	return r, nil
}
func (r *NativeAttemptRosterV1) stillV1() bool {
	if r == nil || r.closed || r.root == nil || r.file == nil {
		return false
	}
	d, e := os.Lstat(r.pin.Directory)
	rd, re := r.root.Stat(".")
	f, fe := r.file.Stat()
	rf, rfe := r.root.Lstat(nativeAttemptRosterNameV1)
	if e != nil || re != nil || fe != nil || rfe != nil || !stockAttemptJournalOwnerV1(d, 0700, true) || !stockAttemptJournalOwnerV1(rd, 0700, true) || !os.SameFile(d, r.rootInfo) || !os.SameFile(rd, r.rootInfo) || !stockAttemptJournalOwnerV1(f, 0600, false) || !stockAttemptJournalOwnerV1(rf, 0600, false) || !os.SameFile(f, r.fileInfo) || !os.SameFile(rf, r.fileInfo) || f.Size() < 1 || f.Size() > 64<<10 || f.Size() != rf.Size() || !f.ModTime().Equal(rf.ModTime()) {
		return false
	}
	b, e := io.ReadAll(io.NewSectionReader(r.file, 0, f.Size()))
	a, ae := r.file.Stat()
	return e == nil && ae == nil && a.Size() == f.Size() && a.ModTime().Equal(f.ModTime()) && int64(len(b)) == f.Size() && ownerModeDigestV3(b) == r.pin.HeaderSHA256
}
func (r *NativeAttemptRosterV1) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.file != nil {
		r.file.Close()
		r.file = nil
	}
	if r.root != nil {
		r.root.Close()
		r.root = nil
	}
}
func (r *NativeAttemptRosterV1) expected(lane, release, symbol, dir, ref, header string, epoch int64, dev, ino uint64) (ConditionalProtectionHeadV1, bool) {
	var z ConditionalProtectionHeadV1
	if r == nil {
		return z, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.stillV1() || r.pin.Lane != lane || r.pin.ReleaseRef != release || r.pin.ReleaseEpoch != epoch {
		return z, false
	}
	for _, x := range r.header.Stores {
		if x.Symbol == symbol && x.Directory == dir && x.StoreRef == ref && x.HeaderSHA256 == header && x.Device == dev && x.Inode == ino {
			return x.InitialHead, true
		}
	}
	return z, false
}

// Current source can advance, never regress. Same generation keeps exact
// writer/lease; higher generation must change lease, and may change source
// hash at equal sequence since native source includes writer identity.
func nativeAttemptFenceAdvanceV1(old, current ConditionalProtectionHeadV1, strictSource bool) bool {
	if old.ReleaseRef != current.ReleaseRef || old.ReleaseEpoch != current.ReleaseEpoch || old.Symbol != current.Symbol || current.WriterGeneration < old.WriterGeneration || current.SourceSequence < old.SourceSequence || current.BookSequence < old.BookSequence || strictSource && current.SourceSequence == old.SourceSequence || current.BookSequence == old.BookSequence && current.BookSHA256 != old.BookSHA256 {
		return false
	}
	if current.WriterGeneration == old.WriterGeneration {
		return current.WriterID == old.WriterID && current.LeaseSHA256 == old.LeaseSHA256 && (current.SourceSequence != old.SourceSequence || current.SourceSHA256 == old.SourceSHA256)
	}
	return current.LeaseSHA256 != old.LeaseSHA256
}

// Digest of the entire independently retained immutable anchor pin; not a
// fresh authority and never calculated from a replacement on-disk header.
func (r *NativeAttemptRosterV1) identityV1() string {
	if r == nil {
		return ""
	}
	raw, e := json.Marshal(r.pin)
	if e != nil {
		return ""
	}
	return ownerModeDigestV3(raw)
}
func nativeAttemptHeadFromRecoveryV1(p OwnerModeRecoveryPinV3) ConditionalProtectionHeadV1 {
	return ConditionalProtectionHeadV1{p.ReleaseRef, p.ReleaseEpoch, p.Symbol, p.WriterID, p.WriterGeneration, p.LeaseSHA256, p.CurrentCheckpointRef, p.CurrentSourceSequence, p.CurrentBookSequence, p.CurrentSourceSHA256, p.CurrentBookSHA256}
}
