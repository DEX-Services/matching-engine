//go:build linux || darwin

package futuresv2wallet

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

const bi2xFeeJournalNameV8 = "attempts.v8.jsonl"
const bi2xFeeJournalMaxV8 = 32 << 20
const bi2xFeeJournalLineMaxV8 = 6 << 20
const bi2xFeeJournalEventMaxV8 = 4096

// Native outcome is at most 2 MiB; canonical JSON encodes it as base64.
// The fixed event keys, version, previous/plan/outcome/manifest digests,
// null attempt and trailing newline fit well within the remaining 4096 bytes.
const bi2xFeeJournalResolutionMaxV8 = ((AtomicBI2XFeeV8OutcomeMax+2)/3)*4 + 4096

// An independently provisioned existing file and exclusive owner-private
// directory. No creation, repair, truncation, rotation or fallback here.
// The storage operator must preserve this exact inode and contents across
// restart. This is not evidence of protection against external rollback.
type BI2XFeeAttemptJournalPinV8 struct {
	Directory, StoreRef, ReleaseRef, Symbol, HeaderSHA256 string
	ReleaseEpoch                                          int64
	Device, Inode                                         uint64
}

type BI2XFeeAttemptJournalHeaderV8 struct {
	Version      int    `json:"version"`
	Lane         string `json:"lane"`
	StoreRef     string `json:"storeRef"`
	ReleaseRef   string `json:"releaseRef"`
	ReleaseEpoch int64  `json:"releaseEpoch"`
	Symbol       string `json:"symbol"`
}

type bi2xFeeJournalAttemptV8 struct {
	Kind                 string               `json:"kind"`
	OwnerID              string               `json:"ownerId"`
	SubjectRef           string               `json:"subjectRef"`
	WriterID             string               `json:"writerId"`
	WriterGeneration     int64                `json:"writerGeneration"`
	LeaseSHA256          string               `json:"leaseSha256"`
	PlanSHA256           string               `json:"planSha256"`
	ProofSHA256          string               `json:"proofSha256"`
	OriginalPinsSHA256   string               `json:"originalPinsSha256"`
	RecoverySignerRef    string               `json:"recoverySignerRef"`
	RecoverySignerSHA256 string               `json:"recoverySignerSha256"`
	AuthenticationMillis int64                `json:"authenticationMillis"`
	Plan                 []byte               `json:"plan"`
	Proof                AtomicBI2XFeeV8Proof `json:"proof"`
}
type bi2xFeeJournalEventV8 struct {
	RosterSHA256           string                       `json:"rosterSha256"`
	ResolutionHead         *ConditionalProtectionHeadV1 `json:"resolutionHead"`
	Version                int                          `json:"version"`
	PreviousSHA256         string                       `json:"previousSha256"`
	Attempt                *bi2xFeeJournalAttemptV8     `json:"attempt"`
	OriginalPlanSHA256     string                       `json:"originalPlanSha256"`
	OriginalOutcomeSHA256  string                       `json:"originalOutcomeSha256"`
	OriginalOutcome        []byte                       `json:"originalOutcome"`
	RecoveryManifestSHA256 string                       `json:"recoveryManifestSha256"`
}
type bi2xFeeJournalEntryV8 struct {
	attempt bi2xFeeJournalAttemptV8
	outcome []byte
}

type BI2XFeeAttemptJournalV8 struct {
	roster                                *NativeAttemptRosterV1
	latestHead                            ConditionalProtectionHeadV1
	rosterSHA256                          string
	mu                                    sync.Mutex
	pin                                   BI2XFeeAttemptJournalPinV8
	root                                  *os.Root
	file                                  *os.File
	rootInfo, fileInfo                    os.FileInfo
	size                                  int64
	events                                int
	contentsSHA, lastSHA, pending, permit string
	entries                               map[string]bi2xFeeJournalEntryV8
	identities                            map[string]bool
	poisoned                              bool
}

func bi2xFeeJournalOwnerV8(i os.FileInfo, mode os.FileMode, dir bool) bool {
	if i == nil || i.Mode().Perm() != mode || (dir && !i.IsDir()) || (!dir && !i.Mode().IsRegular()) {
		return false
	}
	s, ok := i.Sys().(*syscall.Stat_t)
	return ok && s.Uid == uint32(os.Geteuid()) && (dir || s.Nlink == 1)
}
func bi2xFeeJournalIdentityV8(a bi2xFeeJournalAttemptV8) string {
	category := "EXIT"
	if a.Kind == "OPEN" {
		category = "OPEN"
	}
	// Owner and subject cannot contain NUL (closed native ID grammar).
	return category + "\x00" + a.OwnerID + "\x00" + a.SubjectRef
}
func bi2xFeeJournalSubjectV8(plan []byte, kind string) (owner, subject string, ok bool) {
	if kind == "OPEN" {
		p, e := DecodeBI2XFeeOpeningPlanV1(plan)
		if e != nil {
			return "", "", false
		}
		x, e := DecodeBI2XAtomicPlanV1(p.InnerPlan)
		if e != nil {
			return "", "", false
		}
		return x.Plan.Intent.OwnerID, x.Plan.Intent.OrderID, true
	}
	p, e := DecodeBI2XFeeExitPlanV1(plan)
	if e != nil {
		return "", "", false
	}
	x, e := DecodeBI2XAtomicExitPlanV1(p.InnerExitPlan)
	if e != nil {
		return "", "", false
	}
	return x.Plan.First.OwnerID, x.Plan.ActionRef, true
}
func bi2xFeeJournalPinsSHA8(p BI2XFeeNativePinsV8) string {
	// Bounded owned pin maps supplied by the existing verifier. The journal
	// stores only their digest, never key material or a raw writer token.
	if p.Owners == nil {
		p.Owners = map[string]OwnerFeeSignerPinV1{}
	}
	if p.Clearing == nil {
		p.Clearing = map[string]OwnerFeeSignerPinV1{}
	}
	raw, e := json.Marshal(p)
	if e != nil {
		return ""
	}
	return ownerModeDigestV3(raw)
}
func bi2xFeeJournalCanonicalV8(raw []byte, v any) bool {
	if len(raw) == 0 || len(raw) > bi2xFeeJournalLineMaxV8 || json.Unmarshal(raw, v) != nil {
		return false
	}
	b, e := json.Marshal(v)
	return e == nil && bytes.Equal(b, raw)
}
func (s *BI2XFeeAttemptJournalV8) pathStillV8() bool {
	if s == nil || s.poisoned || s.root == nil || s.file == nil {
		return false
	}
	d, e := os.Lstat(s.pin.Directory)
	rd, re := s.root.Stat(".")
	f, fe := s.file.Stat()
	rf, rfe := s.root.Lstat(bi2xFeeJournalNameV8)
	return e == nil && re == nil && fe == nil && rfe == nil && bi2xFeeJournalOwnerV8(d, 0700, true) && bi2xFeeJournalOwnerV8(rd, 0700, true) && os.SameFile(d, s.rootInfo) && os.SameFile(rd, s.rootInfo) && bi2xFeeJournalOwnerV8(f, 0600, false) && bi2xFeeJournalOwnerV8(rf, 0600, false) && os.SameFile(f, s.fileInfo) && os.SameFile(rf, s.fileInfo) && f.Size() == rf.Size() && f.ModTime().Equal(rf.ModTime())
}
func (s *BI2XFeeAttemptJournalV8) readV8() ([]byte, bool) {
	if !s.pathStillV8() {
		return nil, false
	}
	f, e := s.file.Stat()
	if e != nil || f.Size() < 1 || f.Size() > bi2xFeeJournalMaxV8 {
		return nil, false
	}
	raw, e := io.ReadAll(io.NewSectionReader(s.file, 0, f.Size()))
	a, ae := s.file.Stat()
	return raw, e == nil && ae == nil && int64(len(raw)) == f.Size() && a.Size() == f.Size() && a.ModTime().Equal(f.ModTime()) && s.pathStillV8()
}
func (s *BI2XFeeAttemptJournalV8) unchangedV8() bool {
	raw, ok := s.readV8()
	return ok && int64(len(raw)) == s.size && ownerModeDigestV3(raw) == s.contentsSHA
}
func OpenBI2XFeeAttemptJournalV8(p BI2XFeeAttemptJournalPinV8) (*BI2XFeeAttemptJournalV8, error) {
	fail := ErrAuthority
	if !filepath.IsAbs(p.Directory) || filepath.Clean(p.Directory) != p.Directory || p.Symbol != bi2xAtomicSymbol || p.ReleaseEpoch < 1 || !ownerModeIDsV3(p.StoreRef, p.ReleaseRef) || !ownerModeDigestsV3(p.HeaderSHA256) || p.Inode == 0 {
		return nil, fail
	}
	canonical, e := filepath.EvalSymlinks(p.Directory)
	d, de := os.Lstat(p.Directory)
	if e != nil || canonical != p.Directory || de != nil || !bi2xFeeJournalOwnerV8(d, 0700, true) {
		return nil, fail
	}
	root, e := os.OpenRoot(p.Directory)
	if e != nil {
		return nil, fail
	}
	good := false
	defer func() {
		if !good {
			root.Close()
		}
	}()
	rd, e := root.Stat(".")
	if e != nil || !bi2xFeeJournalOwnerV8(rd, 0700, true) || !os.SameFile(d, rd) {
		return nil, fail
	}
	before, e := root.Lstat(bi2xFeeJournalNameV8)
	if e != nil || !bi2xFeeJournalOwnerV8(before, 0600, false) {
		return nil, fail
	}
	file, e := root.OpenFile(bi2xFeeJournalNameV8, syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, fail
	}
	defer func() {
		if !good {
			file.Close()
		}
	}()
	f, e := file.Stat()
	if e != nil || !bi2xFeeJournalOwnerV8(f, 0600, false) || !os.SameFile(before, f) {
		return nil, fail
	}
	st := f.Sys().(*syscall.Stat_t)
	if uint64(st.Dev) != p.Device || uint64(st.Ino) != p.Inode || syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return nil, fail
	}
	s := &BI2XFeeAttemptJournalV8{pin: p, root: root, file: file, rootInfo: rd, fileInfo: f, entries: map[string]bi2xFeeJournalEntryV8{}, identities: map[string]bool{}}
	raw, ok := s.readV8()
	if !ok || !s.parseV8(raw) {
		return nil, fail
	}
	s.size = int64(len(raw))
	s.contentsSHA = ownerModeDigestV3(raw)
	good = true
	return s, nil
}
func (s *BI2XFeeAttemptJournalV8) parseV8(raw []byte) bool {
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return false
	}
	lines := bytes.Split(raw[:len(raw)-1], []byte{'\n'})
	if len(lines) == 0 || len(lines) > bi2xFeeJournalEventMaxV8+1 {
		return false
	}
	var h BI2XFeeAttemptJournalHeaderV8
	if !bi2xFeeJournalCanonicalV8(lines[0], &h) || ownerModeDigestV3(lines[0]) != s.pin.HeaderSHA256 || h != (BI2XFeeAttemptJournalHeaderV8{Version: 1, Lane: BI2XFeeLaneV1, StoreRef: s.pin.StoreRef, ReleaseRef: s.pin.ReleaseRef, ReleaseEpoch: s.pin.ReleaseEpoch, Symbol: s.pin.Symbol}) {
		return false
	}
	s.lastSHA = s.pin.HeaderSHA256
	for _, line := range lines[1:] {
		var e bi2xFeeJournalEventV8
		if !bi2xFeeJournalCanonicalV8(line, &e) || !s.applyV8(e) {
			return false
		}
		s.lastSHA = ownerModeDigestV3(line)
		s.events++
	}
	return true
}
func (s *BI2XFeeAttemptJournalV8) applyV8(e bi2xFeeJournalEventV8) bool {
	if e.Version != 1 || e.PreviousSHA256 != s.lastSHA || !ownerModeDigestsV3(e.RosterSHA256) || s.rosterSHA256 != "" && s.rosterSHA256 != e.RosterSHA256 {
		return false
	}
	if e.Attempt != nil {
		a := *e.Attempt
		if e.ResolutionHead != nil || e.OriginalPlanSHA256 != "" || e.OriginalOutcomeSHA256 != "" || e.OriginalOutcome != nil || e.RecoveryManifestSHA256 != "" || s.pending != "" || len(a.Plan) == 0 || len(a.Plan) > feeMaxPlanBytesV1 || !ownerModeDigestsV3(a.LeaseSHA256, a.PlanSHA256, a.ProofSHA256, a.OriginalPinsSHA256, a.RecoverySignerSHA256) || !ownerModeIDsV3(a.RecoverySignerRef) || !bi2xMillisV1(a.AuthenticationMillis) || ownerModeDigestV3(a.Plan) != a.PlanSHA256 {
			return false
		}
		if a.Kind != "OPEN" && a.Kind != "CANCEL" && a.Kind != "CLOSE" {
			return false
		}
		c, _, ok := bi2xFeeRecoveryPlanContextV8(a.Plan, a.Kind)
		owner, sub, good := bi2xFeeJournalSubjectV8(a.Plan, a.Kind)
		if !ok || !good || c.release != s.pin.ReleaseRef || c.epoch != s.pin.ReleaseEpoch || c.symbol != s.pin.Symbol || c.writer != a.WriterID || c.generation != a.WriterGeneration || owner != a.OwnerID || sub != a.SubjectRef || a.AuthenticationMillis/1000 < c.observed || a.AuthenticationMillis/1000 >= c.expires {
			return false
		}
		q, ok := ownBI2XFeeRecoveryOriginalV8(a.Proof.NativeProof(), a.Kind)
		b, be := json.Marshal(q.transportProofV8())
		if !ok || be != nil || ownerModeDigestV3(b) != a.ProofSHA256 || s.identities[bi2xFeeJournalIdentityV8(a)] {
			return false
		}
		if _, ok := s.entries[a.PlanSHA256]; ok {
			return false
		}
		head := ConditionalProtectionHeadV1{c.release, c.epoch, c.symbol, c.writer, c.generation, a.LeaseSHA256, c.checkpoint, c.sourceSeq, c.bookSeq, c.sourceHash, c.bookHash}
		if s.latestHead.WriterGeneration > 0 && !nativeAttemptFenceAdvanceV1(s.latestHead, head, false) {
			return false
		}
		s.rosterSHA256 = e.RosterSHA256
		s.latestHead = head
		s.identities[bi2xFeeJournalIdentityV8(a)] = true
		s.entries[a.PlanSHA256] = bi2xFeeJournalEntryV8{attempt: a}
		s.pending = a.PlanSHA256
		return true
	}
	if e.ResolutionHead == nil || !nativeAttemptRosterHeadValidV1(*e.ResolutionHead, s.pin.ReleaseRef, s.pin.Symbol, s.pin.ReleaseEpoch) || !nativeAttemptFenceAdvanceV1(s.latestHead, *e.ResolutionHead, true) || e.OriginalPlanSHA256 == "" || e.OriginalPlanSHA256 != s.pending || len(e.OriginalOutcome) == 0 || len(e.OriginalOutcome) > AtomicBI2XFeeV8OutcomeMax || !ownerModeDigestsV3(e.OriginalOutcomeSHA256, e.RecoveryManifestSHA256) || ownerModeDigestV3(e.OriginalOutcome) != e.OriginalOutcomeSHA256 {
		return false
	}
	a, ok := s.entries[s.pending]
	if !ok {
		return false
	}
	if _, err := DecodeBI2XFeeNativeOutcomeV8(e.OriginalOutcome, a.attempt.Plan, a.attempt.Kind); err != nil {
		return false
	}
	s.latestHead = *e.ResolutionHead
	a.outcome = e.OriginalOutcome
	s.entries[s.pending] = a
	s.pending = ""
	return true
}
func (s *BI2XFeeAttemptJournalV8) appendV8(e bi2xFeeJournalEventV8) error {
	if s.events >= bi2xFeeJournalEventMaxV8 {
		return ErrUnknown
	}
	raw, err := json.Marshal(e)
	if err != nil || len(raw) > bi2xFeeJournalLineMaxV8 || s.size+int64(len(raw))+1 > bi2xFeeJournalMaxV8 {
		return ErrUnknown
	}
	// Do not durably admit a pending plan that cannot retain its largest
	// possible original result in the same no-rotation bounded journal.
	if e.Attempt != nil && s.size+int64(len(raw))+1+bi2xFeeJournalResolutionMaxV8 > bi2xFeeJournalMaxV8 {
		return ErrUnknown
	}
	if !s.unchangedV8() {
		s.poisoned = true
		return ErrUnknown
	}
	line := append(bytes.Clone(raw), '\n')
	n, err := s.file.WriteAt(line, s.size)
	if err != nil || n != len(line) || s.file.Sync() != nil {
		s.poisoned = true
		return ErrUnknown
	}
	after, ok := s.readV8()
	if !ok || int64(len(after)) != s.size+int64(len(line)) || ownerModeDigestV3(after[:s.size]) != s.contentsSHA || !bytes.Equal(after[s.size:], line) || !s.applyV8(e) {
		s.poisoned = true
		return ErrUnknown
	}
	s.size = int64(len(after))
	s.contentsSHA = ownerModeDigestV3(after)
	s.lastSHA = ownerModeDigestV3(raw)
	s.events++
	return nil
}
func (s *BI2XFeeAttemptJournalV8) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.poisoned = true
	s.permit = ""
	if s.file != nil {
		s.file.Close()
		s.file = nil
	}
	if s.root != nil {
		s.root.Close()
		s.root = nil
	}
}
func (s *BI2XFeeAttemptJournalV8) Matches(release, symbol string, epoch int64) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.poisoned && s.rosterValidV8() && s.pin.ReleaseRef == release && s.pin.Symbol == symbol && s.pin.ReleaseEpoch == epoch && s.unchangedV8()
}

// One durable immutable attempt before send. No permit is reconstructed on
// open: any pending record in an existing file is reconciliation only.
func (s *BI2XFeeAttemptJournalV8) Claim(v BI2XFeeFreshPlanV8, states [2]BI2XFeeFreshPrestateV8) error {
	if s == nil || !v.valid {
		return ErrAuthority
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := v.authority.pin
	now := time.Now().UTC().UnixMilli()
	if now < v.authMillis || now >= v.expiryMillis || s.poisoned || !s.admitHeadV8(v, states, now) || s.pending != "" || s.events+2 > bi2xFeeJournalEventMaxV8 || s.pin.ReleaseRef != p.Head.ReleaseRef || s.pin.Symbol != p.Head.Symbol || s.pin.ReleaseEpoch != p.Head.ReleaseEpoch {
		return ErrUnknown
	}
	if _, err := v.Reverify(now); err != nil {
		return ErrAuthority
	}
	plan, proof, ok := v.Submission()
	owner, subject, good := bi2xFeeJournalSubjectV8(plan, v.Kind())
	b, e := json.Marshal(proof.transportProofV8())
	if !ok || !good || e != nil {
		return ErrAuthority
	}
	a := bi2xFeeJournalAttemptV8{Kind: v.Kind(), OwnerID: owner, SubjectRef: subject, WriterID: p.Head.WriterID, WriterGeneration: p.Head.WriterGeneration, LeaseSHA256: p.Head.LeaseSHA256, PlanSHA256: v.PlanSHA256(), ProofSHA256: ownerModeDigestV3(b), OriginalPinsSHA256: bi2xFeeJournalPinsSHA8(p.NativePins), RecoverySignerRef: p.Head.RecoverySignerRef, RecoverySignerSHA256: ownerModeDigestV3(p.Head.RecoverySigner), AuthenticationMillis: v.authMillis, Plan: plan, Proof: proof.transportProofV8()}
	if s.identities[bi2xFeeJournalIdentityV8(a)] {
		return ErrUnknown
	}
	if err := s.appendV8(bi2xFeeJournalEventV8{Version: 1, PreviousSHA256: s.lastSHA, RosterSHA256: s.roster.identityV1(), Attempt: &a}); err != nil {
		return err
	}
	s.permit = a.PlanSHA256
	return nil
}

// This is process-local and consumed before transport. The immutable journal
// entry is retained even if authentication, transport or response fails.
func (s *BI2XFeeAttemptJournalV8) consume(plan []byte, proof BI2XFeeNativeProofV8, kind, leaseSHA string, pins BI2XFeeNativePinsV8) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.permit == "" || s.permit != s.pending || !s.rosterValidV8() || !s.unchangedV8() {
		s.permit = ""
		return false
	}
	id := s.permit
	s.permit = ""
	r := s.entries[id].attempt
	b, e := json.Marshal(proof.transportProofV8())
	return e == nil && r.Kind == kind && r.LeaseSHA256 == leaseSHA && bytes.Equal(r.Plan, plan) && r.ProofSHA256 == ownerModeDigestV3(b) && r.OriginalPinsSHA256 == bi2xFeeJournalPinsSHA8(pins)
}

// Clearing only the process-local send capability never clears the durable
// pending row. In particular an expiry or skipped send remains held.
func (s *BI2XFeeAttemptJournalV8) DiscardPermit(planSHA string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.permit == planSHA {
		s.permit = ""
	}
}

func (c *AtomicBI2XFeeV8Client) MatchesRetainedJournal(s *BI2XFeeAttemptJournalV8) bool {
	if c == nil || c.mode != "RECOVERY" || s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.entries[c.expectedSHA]
	if s.pending != "" && s.pending != c.expectedSHA {
		return false
	}
	if !ok || !s.rosterValidV8() || !s.unchangedV8() {
		return false
	}
	r := a.attempt
	b, e := json.Marshal(c.originalProof.transportProofV8())
	return e == nil && c.release == s.pin.ReleaseRef && c.releaseEpoch == s.pin.ReleaseEpoch && c.kind == r.Kind && c.originalAuthMillis == r.AuthenticationMillis && c.originalLeaseSHA == r.LeaseSHA256 && c.recovery.Ref == r.RecoverySignerRef && ownerModeDigestV3(c.recovery.Key) == r.RecoverySignerSHA256 && bytes.Equal(c.originalPlan, r.Plan) && ownerModeDigestV3(b) == r.ProofSHA256 && bi2xFeeJournalPinsSHA8(c.nativePins) == r.OriginalPinsSHA256
}

// Exact retained original evidence; current authority is independently
// configured, and the original signer roster cannot be repinned on restart.
func (s *BI2XFeeAttemptJournalV8) RetainedOriginal(planSHA string, pins BI2XFeeNativePinsV8) (plan []byte, proof BI2XFeeNativeProofV8, leaseSHA string, authenticationMillis int64, ok bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, exists := s.entries[planSHA]
	if !exists || !s.rosterValidV8() || !s.unchangedV8() {
		return
	}
	a := r.attempt
	owned, good := v8TransportOwnPins(pins, a.Kind)
	if !good || bi2xFeeJournalPinsSHA8(owned) != a.OriginalPinsSHA256 {
		return
	}
	q, good := ownBI2XFeeRecoveryOriginalV8(a.Proof.NativeProof(), a.Kind)
	if !good {
		return
	}
	if _, err := VerifyBI2XFeeNativeProofV8(a.Plan, q, owned, a.LeaseSHA256, a.Kind, a.AuthenticationMillis); err != nil {
		return
	}
	return bytes.Clone(a.Plan), q, a.LeaseSHA256, a.AuthenticationMillis, true
}
func (s *BI2XFeeAttemptJournalV8) matchesInputsV8(in BI2XFeeRecoveryInputsV8) bool {
	a, ok := s.entries[in.pin.OuterPlanSHA256]
	if s.pending != "" && s.pending != in.pin.OuterPlanSHA256 {
		return false
	}
	if !ok {
		return false
	}
	r := a.attempt
	b, e := json.Marshal(in.original.transportProofV8())
	p := in.pin.Current
	return e == nil && p.ReleaseRef == s.pin.ReleaseRef && p.ReleaseEpoch == s.pin.ReleaseEpoch && p.Symbol == s.pin.Symbol && p.RecoverySignerRef == r.RecoverySignerRef && ownerModeDigestV3(p.RecoverySigner) == r.RecoverySignerSHA256 && in.pin.Kind == r.Kind && in.pin.OriginalLeaseSHA256 == r.LeaseSHA256 && in.pin.OriginalAuthenticationMillis == r.AuthenticationMillis && bi2xFeeJournalPinsSHA8(in.pin.OriginalPins) == r.OriginalPinsSHA256 && bytes.Equal(in.plan, r.Plan) && ownerModeDigestV3(b) == r.ProofSHA256
}
func (s *BI2XFeeAttemptJournalV8) MatchesRecovery(in BI2XFeeRecoveryInputsV8) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rosterValidV8() && s.unchangedV8() && s.matchesInputsV8(in)
}

// The caller supplies the two exact protected native original reads, not a
// claimed digest. Reverify independently signed recovery and native complete
// original outcome under the actual current approval, then fsync the exact
// result. The stored result is never a current Book authorization.
func (s *BI2XFeeAttemptJournalV8) Resolve(ctx context.Context, in BI2XFeeRecoveryInputsV8, first, second []byte, provisionalSHA string) error {
	if s == nil || ctx == nil || ctx.Err() != nil || len(first) == 0 || len(first) > BI2XFeeNativeReadMaxV8 || len(second) != len(first) {
		return ErrUnknown
	}
	first, second = bytes.Clone(first), bytes.Clone(second)
	if !bytes.Equal(first, second) {
		return ErrUnknown
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.rosterValidV8() || !s.unchangedV8() || !s.matchesInputsV8(in) {
		return ErrUnknown
	}
	now := time.Now().UTC().Unix()
	v, e := VerifyBI2XFeeRecoveryV8(in, first, now)
	if e != nil || ctx.Err() != nil {
		return ErrUnknown
	}
	o, ok := v.OriginalOutcome()
	exp, good := v.ObservationExpiresUnix()
	if !ok || !good || (provisionalSHA != "" && (!ownerModeDigestsV3(provisionalSHA) || ownerModeDigestV3(o) != provisionalSHA)) || time.Now().UTC().Unix() >= exp {
		return ErrUnknown
	}
	id := in.pin.OuterPlanSHA256
	entry := s.entries[id]
	if entry.outcome != nil {
		if bytes.Equal(entry.outcome, o) {
			return nil
		}
		return ErrUnknown
	}
	head := nativeAttemptHeadFromRecoveryV1(in.pin.Current)
	if s.pending != id || !nativeAttemptFenceAdvanceV1(s.latestHead, head, true) {
		return ErrUnknown
	}
	if e = s.appendV8(bi2xFeeJournalEventV8{Version: 1, PreviousSHA256: s.lastSHA, RosterSHA256: s.roster.identityV1(), ResolutionHead: &head, OriginalPlanSHA256: id, OriginalOutcomeSHA256: ownerModeDigestV3(o), OriginalOutcome: o, RecoveryManifestSHA256: ownerModeDigestV3(in.manifest)}); e != nil {
		return e
	}
	s.permit = ""
	return nil
}

func (s *BI2XFeeAttemptJournalV8) BindNativeAttemptRoster(r *NativeAttemptRosterV1) error {
	if s == nil || r == nil {
		return ErrAuthority
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.roster != nil && s.roster != r || !s.unchangedV8() {
		return ErrAuthority
	}
	h, ok := r.expected(BI2XFeeLaneV1, s.pin.ReleaseRef, s.pin.Symbol, s.pin.Directory, s.pin.StoreRef, s.pin.HeaderSHA256, s.pin.ReleaseEpoch, s.pin.Device, s.pin.Inode)
	if !ok || s.rosterSHA256 != "" && s.rosterSHA256 != r.identityV1() || s.latestHead.WriterGeneration > 0 && !nativeAttemptFenceAdvanceV1(h, s.latestHead, false) {
		return ErrAuthority
	}
	for _, e := range s.entries {
		a := e.attempt
		c, _, ok := bi2xFeeRecoveryPlanContextV8(a.Plan, a.Kind)
		if !ok {
			return ErrAuthority
		}
		head := ConditionalProtectionHeadV1{c.release, c.epoch, c.symbol, c.writer, c.generation, a.LeaseSHA256, c.checkpoint, c.sourceSeq, c.bookSeq, c.sourceHash, c.bookHash}
		if !nativeAttemptFenceAdvanceV1(h, head, false) {
			return ErrAuthority
		}
	}
	s.roster = r
	return nil
}
func (s *BI2XFeeAttemptJournalV8) rosterInitialV8() (ConditionalProtectionHeadV1, bool) {
	if s == nil || s.roster == nil {
		return ConditionalProtectionHeadV1{}, false
	}
	return s.roster.expected(BI2XFeeLaneV1, s.pin.ReleaseRef, s.pin.Symbol, s.pin.Directory, s.pin.StoreRef, s.pin.HeaderSHA256, s.pin.ReleaseEpoch, s.pin.Device, s.pin.Inode)
}
func (s *BI2XFeeAttemptJournalV8) rosterValidV8() bool { _, ok := s.rosterInitialV8(); return ok }
func (s *BI2XFeeAttemptJournalV8) admitHeadV8(v BI2XFeeFreshPlanV8, states [2]BI2XFeeFreshPrestateV8, now int64) bool {
	initial, ok := s.rosterInitialV8()
	p := v.authority.pin.Head
	h := ConditionalProtectionHeadV1{p.ReleaseRef, p.ReleaseEpoch, p.Symbol, p.WriterID, p.WriterGeneration, p.LeaseSHA256, p.CurrentCheckpointRef, p.CurrentSourceSequence, p.CurrentBookSequence, p.CurrentSourceSHA256, p.CurrentBookSHA256}
	if !ok || s.pending != "" || !nativeAttemptFenceAdvanceV1(initial, h, false) || s.latestHead.WriterGeneration > 0 && !nativeAttemptFenceAdvanceV1(s.latestHead, h, false) {
		return false
	}
	for _, st := range states {
		if !st.valid || st.head != h || st.planSHA != v.PlanSHA256() || now >= st.expiryMillis {
			return false
		}
		for sha, a := range s.entries {
			if a.outcome == nil || st.outcomes[sha] != ownerModeDigestV3(a.outcome) {
				return false
			}
		}
	}
	return true
}
