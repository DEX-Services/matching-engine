//go:build darwin || linux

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

const stockActorObservationFileV1 = "stock-actor-observation.v1.jsonl"

// Independent exact current receipt-observation approval (not the later
// receipt import admission). This scope and the preprovisioned file must
// be admitted externally; raw producer/claim bytes are not a signer.
// The receipt approval ref is reserved before observation; the separate
// native receipt admission signer authenticates actual signed result later.
type StockActorObservationScopeV1 struct {
	Version                                                                                      int `json:"version"`
	StoreObservationRef, IndependentObservationApprovalRef, IndependentObservationApprovalSHA256 string
	ClaimOriginalSHA256, PublicationApprovalRef, AttemptRef, ClaimNativeTxID, ReceiptApprovalRef string
	ClaimedUnix, ObserveExpiresUnix, ReceiptExpiresUnix                                          int64
	GrantEpoch                                                                                   int64
	GrantSHA256, Destination, ProducerRef, VerifierRef, VerifierKeySHA256, ClusterID, Topic      string
	Partition                                                                                    int
	KeySHA256, EventSHA256, HeadersSHA256                                                        string
}

func (s StockActorObservationScopeV1) valid() bool {
	return s.Version == 1 && ownerModeIDsV3(s.StoreObservationRef, s.IndependentObservationApprovalRef, s.PublicationApprovalRef, s.AttemptRef, s.ReceiptApprovalRef, s.Destination, s.ProducerRef, s.VerifierRef, s.ClusterID) && s.PublicationApprovalRef != s.ReceiptApprovalRef && s.IndependentObservationApprovalRef != s.ReceiptApprovalRef && s.IndependentObservationApprovalRef != s.PublicationApprovalRef && s.ProducerRef != s.VerifierRef && historicReviewTxV1(s.ClaimNativeTxID) && s.ClaimedUnix > 0 && s.ObserveExpiresUnix > s.ClaimedUnix && s.ReceiptExpiresUnix >= s.ObserveExpiresUnix && s.ReceiptExpiresUnix <= 999999999999 && s.GrantEpoch > 0 && s.Partition == 0 && stockActorTopicV1(s.Topic) && ownerModeDigestsV3(s.IndependentObservationApprovalSHA256, s.ClaimOriginalSHA256, s.GrantSHA256, s.VerifierKeySHA256, s.KeySHA256, s.EventSHA256, s.HeadersSHA256)
}
func (s StockActorObservationScopeV1) matchesOriginal(v StockActorNativeClaimOriginalV1) bool {
	c, ok := v.verifiedOriginal()
	a, good := v.prepared.admission.Manifest()
	k, e := DecodeStockActorPublicationKeyV1(c.KeyOriginal)
	return s.valid() && ok && good && e == nil && s.ClaimOriginalSHA256 == ownerModeDigestV3(v.original) && s.PublicationApprovalRef == c.PublicationApprovalRef && s.AttemptRef == c.AttemptRef && s.ClaimNativeTxID == c.ClaimNativeTxID && s.ClaimedUnix == c.ClaimedUnix && s.GrantEpoch == a.GrantEpoch && s.GrantSHA256 == a.GrantSHA256 && s.Destination == a.Destination && s.ProducerRef == a.ProducerRef && s.VerifierRef == a.ReceiptVerifierRef && s.VerifierKeySHA256 == a.ReceiptVerifierKeySHA256 && s.ClusterID == a.ClusterID && s.Topic == a.Topic && s.Partition == a.Partition && s.KeySHA256 == a.KeySHA256 && s.EventSHA256 == k.EventSHA256 && s.HeadersSHA256 == a.HeadersSHA256
}
func (s StockActorObservationScopeV1) matchesProof(p StockActorPublicationReadbackProofV1) bool {
	return s.valid() && p.Version == 1 && p.Role == StockActorPublicationReadbackRoleV1 && p.VerifierRef == s.VerifierRef && p.ReceiptApprovalRef == s.ReceiptApprovalRef && p.PublicationApprovalRef == s.PublicationApprovalRef && p.AttemptRef == s.AttemptRef && p.GrantEpoch == s.GrantEpoch && p.GrantSHA256 == s.GrantSHA256 && p.Destination == s.Destination && p.ProducerRef == s.ProducerRef && p.ClusterID == s.ClusterID && p.Topic == s.Topic && p.Partition == s.Partition && p.Offset >= 0 && p.Offset <= 999999999999999999 && p.ObservedUnix >= s.ClaimedUnix && p.ObservedUnix < s.ObserveExpiresUnix && p.StoreObservationRef == s.StoreObservationRef && len(p.KeyOriginal) > 0 && len(p.KeyOriginal) <= StockActorPublicationKeyMaxV1 && len(p.EventOriginal) > 0 && len(p.EventOriginal) <= 16384 && len(p.HeadersOriginal) > 0 && len(p.HeadersOriginal) <= 8192 && ownerModeDigestV3(p.KeyOriginal) == s.KeySHA256 && ownerModeDigestV3(p.EventOriginal) == s.EventSHA256 && ownerModeDigestV3(p.HeadersOriginal) == s.HeadersSHA256
}

type StockActorObservationStorePinV1 struct {
	Directory, HeaderSHA256 string
	Device, Inode           uint64
	Scope                   StockActorObservationScopeV1
}

// Concrete immutable one-observation file, exclusive owner-only inode,
// preprovisioned canonical header, fsync before signing. No creation,
// repair, truncation, rotation, fallback, or inferred deployment authority.
// External storage rollback/multi-host ownership is not proven here.
type StockActorObservationStoreV1 struct {
	state *stockActorObservationStoreStateV1
}
type stockActorObservationStoreStateV1 struct {
	mu                 sync.Mutex
	pin                StockActorObservationStorePinV1
	root               *os.Root
	file               *os.File
	rootInfo, fileInfo os.FileInfo
	size               int64
	contentsSHA        string
	proof              []byte
	poisoned           bool
}

func OpenStockActorObservationStoreV1(p StockActorObservationStorePinV1) (*StockActorObservationStoreV1, error) {
	if !p.Scope.valid() || !ownerModeDigestsV3(p.HeaderSHA256) || p.Inode == 0 || !filepath.IsAbs(p.Directory) || filepath.Clean(p.Directory) != p.Directory {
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
	if e != nil || !os.SameFile(rd, d) || !stockAttemptJournalOwnerV1(rd, 0700, true) {
		return nil, ErrAuthority
	}
	f, e := root.OpenFile(stockActorObservationFileV1, syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, ErrAuthority
	}
	defer func() {
		if !good {
			f.Close()
		}
	}()
	info, e := f.Stat()
	rf, re := root.Lstat(stockActorObservationFileV1)
	if e != nil || re != nil || !stockAttemptJournalOwnerV1(info, 0600, false) || !os.SameFile(info, rf) || info.Size() < 1 || info.Size() > StockActorPublicationReadbackProofMaxV1+8193 {
		return nil, ErrAuthority
	}
	st := info.Sys().(*syscall.Stat_t)
	if uint64(st.Dev) != p.Device || uint64(st.Ino) != p.Inode || syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return nil, ErrAuthority
	}
	raw, e := io.ReadAll(io.NewSectionReader(f, 0, info.Size()))
	if e != nil || int64(len(raw)) != info.Size() || raw[len(raw)-1] != '\n' {
		return nil, ErrAuthority
	}
	lines := bytes.Split(raw[:len(raw)-1], []byte{'\n'})
	if len(lines) < 1 || len(lines) > 2 {
		return nil, ErrAuthority
	}
	var scope StockActorObservationScopeV1
	if !ownerModeDecodeV3(lines[0], &scope, 8192) || scope != p.Scope || ownerModeDigestV3(lines[0]) != p.HeaderSHA256 {
		return nil, ErrAuthority
	}
	s := &stockActorObservationStoreStateV1{pin: p, root: root, file: f, rootInfo: rd, fileInfo: info, size: int64(len(raw)), contentsSHA: ownerModeDigestV3(raw)}
	if len(lines) == 2 {
		var proof StockActorPublicationReadbackProofV1
		if !ownerModeDecodeV3(lines[1], &proof, StockActorPublicationReadbackProofMaxV1) || !scope.matchesProof(proof) {
			return nil, ErrAuthority
		}
		s.proof = bytes.Clone(lines[1])
	}
	if !s.unchanged() {
		return nil, ErrAuthority
	}
	// A complete line may have survived a prior interruption before its fsync.
	// Re-synchronize the exact already-existing inode and recheck all bytes
	// before it can become an independently durable observation. No repair.
	if len(s.proof) > 0 && (s.file.Sync() != nil || !s.unchanged()) {
		return nil, ErrAuthority
	}
	good = true
	return &StockActorObservationStoreV1{state: s}, nil
}
func (s *stockActorObservationStoreStateV1) unchanged() bool {
	if s == nil || s.poisoned || s.file == nil || s.root == nil {
		return false
	}
	d, e := os.Lstat(s.pin.Directory)
	rd, re := s.root.Stat(".")
	f, fe := s.file.Stat()
	rf, rfe := s.root.Lstat(stockActorObservationFileV1)
	if e != nil || re != nil || fe != nil || rfe != nil || !stockAttemptJournalOwnerV1(d, 0700, true) || !stockAttemptJournalOwnerV1(rd, 0700, true) || !os.SameFile(d, s.rootInfo) || !os.SameFile(rd, s.rootInfo) || !stockAttemptJournalOwnerV1(f, 0600, false) || !stockAttemptJournalOwnerV1(rf, 0600, false) || !os.SameFile(f, s.fileInfo) || !os.SameFile(rf, s.fileInfo) || f.Size() != s.size || rf.Size() != s.size || !f.ModTime().Equal(rf.ModTime()) {
		return false
	}
	raw, e := io.ReadAll(io.NewSectionReader(s.file, 0, s.size))
	after, ae := s.file.Stat()
	return e == nil && ae == nil && after.Size() == s.size && after.ModTime().Equal(f.ModTime()) && int64(len(raw)) == s.size && ownerModeDigestV3(raw) == s.contentsSHA
}
func (v *StockActorObservationStoreV1) Close() {
	if v == nil || v.state == nil {
		return
	}
	s := v.state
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
func (v *StockActorObservationStoreV1) prior(scope StockActorObservationScopeV1) ([]byte, error) {
	if v == nil || v.state == nil {
		return nil, ErrAuthority
	}
	s := v.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pin.Scope != scope || !s.unchanged() {
		return nil, ErrAuthority
	}
	return bytes.Clone(s.proof), nil
}
func (v *StockActorObservationStoreV1) persist(scope StockActorObservationScopeV1, proof StockActorPublicationReadbackProofV1) ([]byte, error) {
	if v == nil || v.state == nil || len(proof.KeyOriginal) == 0 || len(proof.KeyOriginal) > StockActorPublicationKeyMaxV1 || len(proof.EventOriginal) == 0 || len(proof.EventOriginal) > 16384 || len(proof.HeadersOriginal) == 0 || len(proof.HeadersOriginal) > 8192 {
		return nil, ErrAuthority
	}
	s := v.state
	proof.KeyOriginal, proof.EventOriginal, proof.HeadersOriginal = bytes.Clone(proof.KeyOriginal), bytes.Clone(proof.EventOriginal), bytes.Clone(proof.HeadersOriginal)
	if !scope.matchesProof(proof) {
		return nil, ErrAuthority
	}
	raw, e := json.Marshal(proof)
	if e != nil || len(raw) > StockActorPublicationReadbackProofMaxV1 {
		return nil, ErrAuthority
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pin.Scope != scope || !s.unchanged() {
		return nil, ErrAuthority
	}
	if s.proof != nil {
		if bytes.Equal(s.proof, raw) {
			return bytes.Clone(s.proof), nil
		}
		return nil, ErrUnknown
	}
	line := append(bytes.Clone(raw), '\n')
	old, e := io.ReadAll(io.NewSectionReader(s.file, 0, s.size))
	if e != nil || ownerModeDigestV3(old) != s.contentsSHA {
		return nil, ErrUnknown
	}
	n, e := s.file.WriteAt(line, s.size)
	if e != nil || n != len(line) || s.file.Sync() != nil {
		s.poisoned = true
		return nil, ErrUnknown
	}
	after := append(old, line...)
	s.size = int64(len(after))
	s.contentsSHA = ownerModeDigestV3(after)
	if !s.unchanged() {
		s.poisoned = true
		return nil, ErrUnknown
	}
	s.proof = bytes.Clone(raw)
	return bytes.Clone(raw), nil
}
