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
	"time"
)

const BI2XZeroAttemptJournalNameV4 = "attempts.zero-bi2x.v4.jsonl"
const bi2xZeroJournalMaxV4 = 16 << 20

// Independently preprovisioned, one-attempt conservative V4 fence. Neither
// a V8 nor stock roster/file is accepted. Whole-file digest must be
// independently retained across restart; no truncation, recreation, clear,
// alternate slot or automatically admitted follow-on. A crash or missing
// digest remains held. No writer/native/deployment registration here.
type BI2XZeroAttemptJournalHeaderV4 struct {
	Version                                                                    int
	Partition, Lane, StoreRef, ApprovalRef, ApprovalSHA256, OriginalPinsSHA256 string
	InitialHead                                                                ConditionalProtectionHeadV1
}
type BI2XZeroAttemptJournalPinV4 struct {
	Directory, HeaderSHA256, ExpectedContentsSHA256 string
	Header                                          BI2XZeroAttemptJournalHeaderV4
	Device, Inode                                   uint64
}
type bi2xZeroPendingRecordV4 struct {
	Version                                 int
	PreviousSHA256, ProofSHA256, PlanSHA256 string
	Proof                                   BI2XZeroAttemptProofV4
}

type BI2XZeroAttemptJournalV4 struct {
	mu                 sync.Mutex
	pin                BI2XZeroAttemptJournalPinV4
	originalPins       BI2XZeroAttemptPinsV4
	root               *os.Root
	file               *os.File
	rootInfo, fileInfo os.FileInfo
	contentsSHA        string
	size               int64
	pending            *bi2xZeroPendingRecordV4
	poisoned           bool
}

func zeroJournalOwnerV4(i os.FileInfo, mode os.FileMode, dir bool) bool {
	if i == nil || i.Mode().Perm() != mode || i.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || (dir && !i.IsDir()) || (!dir && !i.Mode().IsRegular()) {
		return false
	}
	st, ok := i.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && (dir || st.Nlink == 1)
}
func zeroJournalCanonicalV4(raw []byte, out any) bool {
	if len(raw) == 0 || len(raw) > bi2xZeroJournalMaxV4 || json.Unmarshal(raw, out) != nil {
		return false
	}
	b, e := json.Marshal(out)
	return e == nil && bytes.Equal(raw, b)
}
func (s *BI2XZeroAttemptJournalV4) pathStill() bool {
	if s == nil || s.poisoned || s.root == nil || s.file == nil {
		return false
	}
	d, e := os.Lstat(s.pin.Directory)
	rd, re := s.root.Stat(".")
	f, fe := s.file.Stat()
	rf, rfe := s.root.Lstat(BI2XZeroAttemptJournalNameV4)
	return e == nil && re == nil && fe == nil && rfe == nil && zeroJournalOwnerV4(d, 0700, true) && zeroJournalOwnerV4(rd, 0700, true) && os.SameFile(d, s.rootInfo) && os.SameFile(rd, s.rootInfo) &&
		zeroJournalOwnerV4(f, 0600, false) && zeroJournalOwnerV4(rf, 0600, false) && os.SameFile(f, s.fileInfo) && os.SameFile(rf, s.fileInfo) && f.Size() == rf.Size() && f.ModTime().Equal(rf.ModTime())
}
func (s *BI2XZeroAttemptJournalV4) readExact() ([]byte, bool) {
	if !s.pathStill() {
		return nil, false
	}
	f, e := s.file.Stat()
	if e != nil || f.Size() < 1 || f.Size() > bi2xZeroJournalMaxV4 {
		return nil, false
	}
	raw, e := io.ReadAll(io.NewSectionReader(s.file, 0, f.Size()))
	a, ae := s.file.Stat()
	return raw, e == nil && ae == nil && int64(len(raw)) == f.Size() && a.Size() == f.Size() && a.ModTime().Equal(f.ModTime()) && s.pathStill()
}
func (s *BI2XZeroAttemptJournalV4) unchanged() bool {
	raw, ok := s.readExact()
	return ok && int64(len(raw)) == s.size && ownerModeDigestV3(raw) == s.contentsSHA
}

func OpenBI2XZeroAttemptJournalV4(p BI2XZeroAttemptJournalPinV4, pins BI2XZeroAttemptPinsV4) (*BI2XZeroAttemptJournalV4, error) {
	fail := ErrAuthority
	pins, ok := ownBI2XZeroAttemptPinsV4(pins)
	ps, good := BI2XZeroAttemptPinsDigestV4(pins)
	hdr := p.Header
	h := hdr.InitialHead
	if !ok || !good || hdr.Version != 1 || hdr.Partition != BI2XZeroAttemptPartitionV4 || hdr.Lane != BI2XAtomicCustodyLaneV1 ||
		hdr.OriginalPinsSHA256 != ps || !ownerModeIDsV3(hdr.StoreRef, hdr.ApprovalRef) || !ownerModeDigestsV3(hdr.ApprovalSHA256, p.HeaderSHA256, p.ExpectedContentsSHA256) ||
		!nativeAttemptRosterHeadValidV1(h, pins.Prestate.ReleaseRef, pins.Prestate.Symbol, pins.Prestate.ReleaseEpoch) ||
		h != (ConditionalProtectionHeadV1{pins.Prestate.ReleaseRef, pins.Prestate.ReleaseEpoch, pins.Prestate.Symbol, pins.Prestate.WriterID, pins.Prestate.WriterGeneration, pins.Prestate.LeaseSHA256, pins.Prestate.CheckpointRef, pins.Prestate.SourceSequence, pins.Prestate.BookSequence, pins.Prestate.SourceSHA256, pins.Prestate.BookSHA256}) ||
		!filepath.IsAbs(p.Directory) || filepath.Clean(p.Directory) != p.Directory || p.Inode == 0 {
		return nil, fail
	}
	canon, e := filepath.EvalSymlinks(p.Directory)
	d, de := os.Lstat(p.Directory)
	if e != nil || canon != p.Directory || de != nil || !zeroJournalOwnerV4(d, 0700, true) {
		return nil, fail
	}
	root, e := os.OpenRoot(p.Directory)
	if e != nil {
		return nil, fail
	}
	opened := false
	defer func() {
		if !opened {
			root.Close()
		}
	}()
	rd, e := root.Stat(".")
	if e != nil || !zeroJournalOwnerV4(rd, 0700, true) || !os.SameFile(d, rd) {
		return nil, fail
	}
	before, e := root.Lstat(BI2XZeroAttemptJournalNameV4)
	if e != nil || !zeroJournalOwnerV4(before, 0600, false) {
		return nil, fail
	}
	file, e := root.OpenFile(BI2XZeroAttemptJournalNameV4, syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, fail
	}
	defer func() {
		if !opened {
			file.Close()
		}
	}()
	f, e := file.Stat()
	if e != nil || !zeroJournalOwnerV4(f, 0600, false) || !os.SameFile(before, f) {
		return nil, fail
	}
	st := f.Sys().(*syscall.Stat_t)
	if uint64(st.Dev) != p.Device || uint64(st.Ino) != p.Inode || syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return nil, fail
	}
	s := &BI2XZeroAttemptJournalV4{pin: p, originalPins: pins, root: root, file: file, rootInfo: rd, fileInfo: f}
	raw, ok := s.readExact()
	if !ok || ownerModeDigestV3(raw) != p.ExpectedContentsSHA256 || !s.parse(raw) {
		return nil, fail
	}
	s.contentsSHA, s.size = ownerModeDigestV3(raw), int64(len(raw))
	opened = true
	return s, nil
}
func (s *BI2XZeroAttemptJournalV4) parse(raw []byte) bool {
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return false
	}
	lines := bytes.Split(raw[:len(raw)-1], []byte{'\n'})
	if len(lines) < 1 || len(lines) > 2 {
		return false
	}
	var h BI2XZeroAttemptJournalHeaderV4
	if !zeroJournalCanonicalV4(lines[0], &h) || h != s.pin.Header || ownerModeDigestV3(lines[0]) != s.pin.HeaderSHA256 {
		return false
	}
	if len(lines) == 1 {
		return true
	}
	var a bi2xZeroPendingRecordV4
	if !zeroJournalCanonicalV4(lines[1], &a) || a.Version != 1 || a.PreviousSHA256 != s.pin.HeaderSHA256 || !ownerModeDigestsV3(a.PlanSHA256, a.ProofSHA256) {
		return false
	}
	v, e := VerifyRetainedBI2XZeroAttemptV4(a.Proof, s.originalPins, a.ProofSHA256)
	head, ok := v.Head()
	_, plan, valid := v.OriginalPlan()
	if e != nil || !ok || !valid || head != h.InitialHead || plan != a.PlanSHA256 {
		return false
	}
	s.pending = &a
	return true
}

// Record one fresh exact proof before any future send. The returned
// whole-file digest must be independently persisted by the storage operator.
// No sender permit is issued, and even a later exact original read cannot
// clear this first conservative fence. Now is real local time.
func (s *BI2XZeroAttemptJournalV4) RecordPending(proof BI2XZeroAttemptProofV4) (string, error) {
	return s.recordPendingAt(proof, time.Now().UTC())
}
func (s *BI2XZeroAttemptJournalV4) recordPendingAt(proof BI2XZeroAttemptProofV4, now time.Time) (string, error) {
	if s == nil {
		return "", ErrAuthority
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unchanged() {
		s.poisoned = true
		return "", ErrUnknown
	}
	if s.pending != nil {
		return "", ErrUnknown
	}
	v, e := VerifyFreshBI2XZeroAttemptV4(proof, s.originalPins, now)
	head, ok := v.Head()
	_, plan, valid := v.OriginalPlan()
	digest, proofOK := v.ProofSHA256()
	if e != nil || !ok || !valid || !proofOK || head != s.pin.Header.InitialHead {
		return "", ErrAuthority
	}
	a := bi2xZeroPendingRecordV4{1, s.pin.HeaderSHA256, digest, plan, v.proof}
	raw, e := json.Marshal(a)
	if e != nil || s.size+int64(len(raw))+1 > bi2xZeroJournalMaxV4 {
		return "", ErrAuthority
	}
	line := append(raw, '\n')
	n, e := s.file.WriteAt(line, s.size)
	if e != nil || n != len(line) || s.file.Sync() != nil {
		s.poisoned = true
		return "", ErrUnknown
	}
	after, good := s.readExact()
	if !good || int64(len(after)) != s.size+int64(len(line)) || ownerModeDigestV3(after[:s.size]) != s.contentsSHA || !bytes.Equal(after[s.size:], line) {
		s.poisoned = true
		return "", ErrUnknown
	}
	s.pending = &a
	s.size = int64(len(after))
	s.contentsSHA = ownerModeDigestV3(after)
	return s.contentsSHA, nil
}

// Exact immutable original plan for read-only recovery. On restart there
// is never a reconstructed permit; absence, timeout or positive read
// cannot truncate or release this single pending fence.
// AuthorityPins returns the independently configured, owned original roster
// only while the exact preprovisioned physical file is still intact.
// No caller-supplied plan or mutable request may replace it.
func (s *BI2XZeroAttemptJournalV4) AuthorityPins() (BI2XZeroAttemptPinsV4, string, bool) {
	if s == nil {
		return BI2XZeroAttemptPinsV4{}, "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unchanged() {
		s.poisoned = true
		return BI2XZeroAttemptPinsV4{}, "", false
	}
	p, ok := ownBI2XZeroAttemptPinsV4(s.originalPins)
	return p, s.pin.Header.OriginalPinsSHA256, ok
}

// ReadState distinguishes genuine empty from an unavailable/poisoned
// journal. Only the former may record a first attempt. An independently
// retained whole-file digest is mandatory to reopen; a stale digest is not
// normalized or advanced by this reader.
func (s *BI2XZeroAttemptJournalV4) ReadState() (plan []byte, planSHA, contentsSHA string, known bool) {
	if s == nil {
		return nil, "", "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unchanged() {
		s.poisoned = true
		return nil, "", "", false
	}
	if s.pending == nil {
		return nil, "", s.contentsSHA, true
	}
	v, e := VerifyRetainedBI2XZeroAttemptV4(s.pending.Proof, s.originalPins, s.pending.ProofSHA256)
	if e != nil {
		return nil, "", "", false
	}
	plan, planSHA, ok := v.OriginalPlan()
	if !ok {
		return nil, "", "", false
	}
	return plan, planSHA, s.contentsSHA, true
}

func (s *BI2XZeroAttemptJournalV4) PendingOriginal() ([]byte, string, bool) {
	if s == nil {
		return nil, "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil || !s.unchanged() {
		return nil, "", false
	}
	v, e := VerifyRetainedBI2XZeroAttemptV4(s.pending.Proof, s.originalPins, s.pending.ProofSHA256)
	if e != nil {
		return nil, "", false
	}
	return v.OriginalPlan()
}
func (s *BI2XZeroAttemptJournalV4) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.poisoned = true
	if s.file != nil {
		s.file.Close()
		s.file = nil
	}
	if s.root != nil {
		s.root.Close()
		s.root = nil
	}
}
