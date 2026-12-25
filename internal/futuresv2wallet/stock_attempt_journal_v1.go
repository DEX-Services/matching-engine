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

const stockAttemptJournalNameV1 = "stock-attempts.v1.jsonl"
const stockAttemptOutcomeMaxV1 = 2 << 20
const stockAttemptJournalMaxV1 = 32 << 20
const stockAttemptJournalLineMaxV1 = 6 << 20
const stockAttemptJournalEventMaxV1 = 4096

// Native outcome is at most 2 MiB; canonical JSON encodes it as base64.
// The fixed event keys, version, previous/plan/outcome/manifest digests,
// null attempt and trailing newline fit well within the remaining 4096 bytes.
const stockAttemptJournalResolutionMaxV1 = ((stockAttemptOutcomeMaxV1+2)/3)*4 + 4096

// An independently provisioned existing file and exclusive owner-private
// directory. No creation, repair, truncation, rotation or fallback here.
// The storage operator must preserve this exact inode and contents across
// restart. This is not evidence of protection against external rollback.
type StockAttemptJournalPinV1 struct {
	Directory, StoreRef, Lane, ReleaseRef, Symbol, HeaderSHA256 string
	ReleaseEpoch                                                int64
	Device, Inode                                               uint64
}

type StockAttemptJournalHeaderV1 struct {
	Version      int    `json:"version"`
	Lane         string `json:"lane"`
	StoreRef     string `json:"storeRef"`
	ReleaseRef   string `json:"releaseRef"`
	ReleaseEpoch int64  `json:"releaseEpoch"`
	Symbol       string `json:"symbol"`
}

type stockAttemptJournalAttemptV1 struct {
	Proof                StockAttemptProofV1 `json:"proof"`
	PinsSHA256           string              `json:"pinsSha256"`
	Kind                 string              `json:"kind"`
	OwnerID              string              `json:"ownerId"`
	SubjectRef           string              `json:"subjectRef"`
	WriterID             string              `json:"writerId"`
	WriterGeneration     int64               `json:"writerGeneration"`
	LeaseSHA256          string              `json:"leaseSha256"`
	PlanSHA256           string              `json:"planSha256"`
	ProofSHA256          string              `json:"proofSha256"`
	AuthenticationMillis int64               `json:"authenticationMillis"`
	Plan                 []byte              `json:"plan"`
}
type stockAttemptJournalEventV1 struct {
	RosterSHA256           string                        `json:"rosterSha256"`
	ResolutionHead         *ConditionalProtectionHeadV1  `json:"resolutionHead"`
	Version                int                           `json:"version"`
	PreviousSHA256         string                        `json:"previousSha256"`
	Attempt                *stockAttemptJournalAttemptV1 `json:"attempt"`
	OriginalPlanSHA256     string                        `json:"originalPlanSha256"`
	OriginalOutcomeSHA256  string                        `json:"originalOutcomeSha256"`
	OriginalOutcome        []byte                        `json:"originalOutcome"`
	RecoveryManifestSHA256 string                        `json:"recoveryManifestSha256"`
}
type stockAttemptJournalEntryV1 struct {
	attempt stockAttemptJournalAttemptV1
	outcome []byte
}

type StockAttemptJournalV1 struct {
	roster                                *NativeAttemptRosterV1
	latestHead                            ConditionalProtectionHeadV1
	rosterSHA256                          string
	mu                                    sync.Mutex
	pin                                   StockAttemptJournalPinV1
	root                                  *os.Root
	file                                  *os.File
	rootInfo, fileInfo                    os.FileInfo
	size                                  int64
	events                                int
	contentsSHA, lastSHA, pending, permit string
	entries                               map[string]stockAttemptJournalEntryV1
	identities                            map[string]bool
	poisoned                              bool
}

func stockAttemptJournalOwnerV1(i os.FileInfo, mode os.FileMode, dir bool) bool {
	if i == nil || i.Mode().Perm() != mode || (dir && !i.IsDir()) || (!dir && !i.Mode().IsRegular()) {
		return false
	}
	s, ok := i.Sys().(*syscall.Stat_t)
	return ok && s.Uid == uint32(os.Geteuid()) && (dir || s.Nlink == 1)
}
func stockAttemptJournalIdentityV1(a stockAttemptJournalAttemptV1) string {
	category := "EXIT"
	if a.Kind == "V3_OPEN" || a.Kind == "V5_OPEN" {
		category = "OPEN"
	}
	// Owner and subject cannot contain NUL (closed native ID grammar).
	if category == "EXIT" {
		return category + "\x00" + a.SubjectRef
	}
	return category + "\x00" + a.OwnerID + "\x00" + a.SubjectRef
}
func stockAttemptJournalCanonicalV1(raw []byte, v any) bool {
	if len(raw) == 0 || len(raw) > stockAttemptJournalLineMaxV1 || json.Unmarshal(raw, v) != nil {
		return false
	}
	b, e := json.Marshal(v)
	return e == nil && bytes.Equal(b, raw)
}
func (s *StockAttemptJournalV1) pathStillV1() bool {
	if s == nil || s.poisoned || s.root == nil || s.file == nil {
		return false
	}
	d, e := os.Lstat(s.pin.Directory)
	rd, re := s.root.Stat(".")
	f, fe := s.file.Stat()
	rf, rfe := s.root.Lstat(stockAttemptJournalNameV1)
	return e == nil && re == nil && fe == nil && rfe == nil && stockAttemptJournalOwnerV1(d, 0700, true) && stockAttemptJournalOwnerV1(rd, 0700, true) && os.SameFile(d, s.rootInfo) && os.SameFile(rd, s.rootInfo) && stockAttemptJournalOwnerV1(f, 0600, false) && stockAttemptJournalOwnerV1(rf, 0600, false) && os.SameFile(f, s.fileInfo) && os.SameFile(rf, s.fileInfo) && f.Size() == rf.Size() && f.ModTime().Equal(rf.ModTime())
}
func (s *StockAttemptJournalV1) readV1() ([]byte, bool) {
	if !s.pathStillV1() {
		return nil, false
	}
	f, e := s.file.Stat()
	if e != nil || f.Size() < 1 || f.Size() > stockAttemptJournalMaxV1 {
		return nil, false
	}
	raw, e := io.ReadAll(io.NewSectionReader(s.file, 0, f.Size()))
	a, ae := s.file.Stat()
	return raw, e == nil && ae == nil && int64(len(raw)) == f.Size() && a.Size() == f.Size() && a.ModTime().Equal(f.ModTime()) && s.pathStillV1()
}
func (s *StockAttemptJournalV1) unchangedV1() bool {
	raw, ok := s.readV1()
	return ok && int64(len(raw)) == s.size && ownerModeDigestV3(raw) == s.contentsSHA
}
func OpenStockAttemptJournalV1(p StockAttemptJournalPinV1) (*StockAttemptJournalV1, error) {
	fail := ErrAuthority
	if !filepath.IsAbs(p.Directory) || filepath.Clean(p.Directory) != p.Directory || !ownerModeStockV3(p.Symbol) || (p.Lane != NativeStockPlanLaneV1 && p.Lane != OwnerFeeLaneV1) || p.ReleaseEpoch < 1 || !ownerModeIDsV3(p.StoreRef, p.ReleaseRef) || !ownerModeDigestsV3(p.HeaderSHA256) || p.Inode == 0 {
		return nil, fail
	}
	canonical, e := filepath.EvalSymlinks(p.Directory)
	d, de := os.Lstat(p.Directory)
	if e != nil || canonical != p.Directory || de != nil || !stockAttemptJournalOwnerV1(d, 0700, true) {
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
	if e != nil || !stockAttemptJournalOwnerV1(rd, 0700, true) || !os.SameFile(d, rd) {
		return nil, fail
	}
	before, e := root.Lstat(stockAttemptJournalNameV1)
	if e != nil || !stockAttemptJournalOwnerV1(before, 0600, false) {
		return nil, fail
	}
	file, e := root.OpenFile(stockAttemptJournalNameV1, syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, fail
	}
	defer func() {
		if !good {
			file.Close()
		}
	}()
	f, e := file.Stat()
	if e != nil || !stockAttemptJournalOwnerV1(f, 0600, false) || !os.SameFile(before, f) {
		return nil, fail
	}
	st := f.Sys().(*syscall.Stat_t)
	if uint64(st.Dev) != p.Device || uint64(st.Ino) != p.Inode || syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return nil, fail
	}
	s := &StockAttemptJournalV1{pin: p, root: root, file: file, rootInfo: rd, fileInfo: f, entries: map[string]stockAttemptJournalEntryV1{}, identities: map[string]bool{}}
	raw, ok := s.readV1()
	if !ok || !s.parseV1(raw) {
		return nil, fail
	}
	s.size = int64(len(raw))
	s.contentsSHA = ownerModeDigestV3(raw)
	good = true
	return s, nil
}
func (s *StockAttemptJournalV1) parseV1(raw []byte) bool {
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return false
	}
	lines := bytes.Split(raw[:len(raw)-1], []byte{'\n'})
	if len(lines) == 0 || len(lines) > stockAttemptJournalEventMaxV1+1 {
		return false
	}
	var h StockAttemptJournalHeaderV1
	if !stockAttemptJournalCanonicalV1(lines[0], &h) || ownerModeDigestV3(lines[0]) != s.pin.HeaderSHA256 || h != (StockAttemptJournalHeaderV1{Version: 1, Lane: s.pin.Lane, StoreRef: s.pin.StoreRef, ReleaseRef: s.pin.ReleaseRef, ReleaseEpoch: s.pin.ReleaseEpoch, Symbol: s.pin.Symbol}) {
		return false
	}
	s.lastSHA = s.pin.HeaderSHA256
	for _, line := range lines[1:] {
		var e stockAttemptJournalEventV1
		if !stockAttemptJournalCanonicalV1(line, &e) || !s.applyV1(e) {
			return false
		}
		s.lastSHA = ownerModeDigestV3(line)
		s.events++
	}
	return true
}
func (s *StockAttemptJournalV1) applyV1(e stockAttemptJournalEventV1) bool {
	if e.Version != 1 || e.PreviousSHA256 != s.lastSHA || !ownerModeDigestsV3(e.RosterSHA256) || s.rosterSHA256 != "" && s.rosterSHA256 != e.RosterSHA256 {
		return false
	}
	if e.Attempt != nil {
		a := *e.Attempt
		if e.ResolutionHead != nil || e.OriginalPlanSHA256 != "" || e.OriginalOutcomeSHA256 != "" || e.OriginalOutcome != nil || e.RecoveryManifestSHA256 != "" || s.pending != "" || len(a.Plan) == 0 || len(a.Plan) > 1<<20 || !ownerModeDigestsV3(a.LeaseSHA256, a.PlanSHA256, a.ProofSHA256, a.PinsSHA256) || ownerModeDigestV3(a.Plan) != a.PlanSHA256 || s.identities[stockAttemptJournalIdentityV1(a)] {
			return false
		}
		owned, inf, ok := verifyStockAttemptProofV1(a.Proof, a.LeaseSHA256, a.AuthenticationMillis)
		if !ok || inf.lane != s.pin.Lane || inf.release != s.pin.ReleaseRef || inf.epoch != s.pin.ReleaseEpoch || inf.symbol != s.pin.Symbol || inf.writer != a.WriterID || inf.generation != a.WriterGeneration || inf.owner != a.OwnerID || inf.subject != a.SubjectRef || inf.kind != a.Kind || !bytes.Equal(inf.plan, a.Plan) || stockAttemptProofSHA1(owned) != a.ProofSHA256 || stockAttemptPinsSHA1(owned.Pins) != a.PinsSHA256 {
			return false
		}
		if _, ok := s.entries[a.PlanSHA256]; ok {
			return false
		}
		if s.latestHead.WriterGeneration > 0 && !nativeAttemptFenceAdvanceV1(s.latestHead, inf.head, false) {
			return false
		}
		s.rosterSHA256 = e.RosterSHA256
		s.latestHead = inf.head
		s.identities[stockAttemptJournalIdentityV1(a)] = true
		s.entries[a.PlanSHA256] = stockAttemptJournalEntryV1{attempt: a}
		s.pending = a.PlanSHA256
		return true
	}
	if e.ResolutionHead == nil || !nativeAttemptRosterHeadValidV1(*e.ResolutionHead, s.pin.ReleaseRef, s.pin.Symbol, s.pin.ReleaseEpoch) || !nativeAttemptFenceAdvanceV1(s.latestHead, *e.ResolutionHead, true) || e.OriginalPlanSHA256 == "" || e.OriginalPlanSHA256 != s.pending || len(e.OriginalOutcome) == 0 || len(e.OriginalOutcome) > stockAttemptOutcomeMaxV1 || !ownerModeDigestsV3(e.OriginalOutcomeSHA256, e.RecoveryManifestSHA256) || ownerModeDigestV3(e.OriginalOutcome) != e.OriginalOutcomeSHA256 {
		return false
	}
	a, ok := s.entries[s.pending]
	if !ok {
		return false
	}
	if !validStockAttemptOutcomeV1(a.attempt, e.OriginalOutcome) {
		return false
	}
	s.latestHead = *e.ResolutionHead
	a.outcome = e.OriginalOutcome
	s.entries[s.pending] = a
	s.pending = ""
	return true
}
func (s *StockAttemptJournalV1) appendV1(e stockAttemptJournalEventV1) error {
	if s.events >= stockAttemptJournalEventMaxV1 {
		return ErrUnknown
	}
	raw, err := json.Marshal(e)
	if err != nil || len(raw) > stockAttemptJournalLineMaxV1 || s.size+int64(len(raw))+1 > stockAttemptJournalMaxV1 {
		return ErrUnknown
	}
	// Do not durably admit a pending plan that cannot retain its largest
	// possible original result in the same no-rotation bounded journal.
	if e.Attempt != nil && s.size+int64(len(raw))+1+stockAttemptJournalResolutionMaxV1 > stockAttemptJournalMaxV1 {
		return ErrUnknown
	}
	if !s.unchangedV1() {
		s.poisoned = true
		return ErrUnknown
	}
	line := append(bytes.Clone(raw), '\n')
	n, err := s.file.WriteAt(line, s.size)
	if err != nil || n != len(line) || s.file.Sync() != nil {
		s.poisoned = true
		return ErrUnknown
	}
	after, ok := s.readV1()
	if !ok || int64(len(after)) != s.size+int64(len(line)) || ownerModeDigestV3(after[:s.size]) != s.contentsSHA || !bytes.Equal(after[s.size:], line) || !s.applyV1(e) {
		s.poisoned = true
		return ErrUnknown
	}
	s.size = int64(len(after))
	s.contentsSHA = ownerModeDigestV3(after)
	s.lastSHA = ownerModeDigestV3(raw)
	s.events++
	return nil
}
func (s *StockAttemptJournalV1) Close() {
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
func (s *StockAttemptJournalV1) Matches(lane, release, symbol string, epoch int64) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.poisoned && s.rosterValidV1() && s.pin.Lane == lane && s.pin.ReleaseRef == release && s.pin.Symbol == symbol && s.pin.ReleaseEpoch == epoch && s.unchangedV1()
}

// One durable immutable attempt before send. No permit is reconstructed on
// open: any pending record in an existing file is reconciliation only.

// Claim persists an exact independently signature-verified native request
// plus actual original authorization snapshot, before any transport.
func (s *StockAttemptJournalV1) claim(p StockAttemptProofV1, leaseSHA, writer string, generation, authMillis int64, states [2]NativePlanVerifiedPrestateV1) error {
	if s == nil {
		return ErrAuthority
	}
	owned, inf, ok := verifyStockAttemptProofV1(p, leaseSHA, authMillis)
	if !ok || inf.writer != writer || inf.generation != generation || !verifyStockAttemptFreshV1(owned, inf, leaseSHA, states, authMillis/1000) {
		return ErrAuthority
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().UnixMilli()
	if now < authMillis || now/1000 >= inf.expires || s.poisoned || !s.admitHeadV1(inf.head, states) || s.pending != "" || s.events+2 > stockAttemptJournalEventMaxV1 || s.pin.Lane != inf.lane || s.pin.ReleaseRef != inf.release || s.pin.Symbol != inf.symbol || s.pin.ReleaseEpoch != inf.epoch {
		return ErrUnknown
	}
	a := stockAttemptJournalAttemptV1{Kind: inf.kind, OwnerID: inf.owner, SubjectRef: inf.subject, WriterID: inf.writer, WriterGeneration: inf.generation, LeaseSHA256: leaseSHA, PlanSHA256: ownerModeDigestV3(inf.plan), ProofSHA256: stockAttemptProofSHA1(owned), PinsSHA256: stockAttemptPinsSHA1(owned.Pins), AuthenticationMillis: authMillis, Plan: bytes.Clone(inf.plan), Proof: owned}
	if s.identities[stockAttemptJournalIdentityV1(a)] {
		return ErrUnknown
	}
	if err := s.appendV1(stockAttemptJournalEventV1{Version: 1, PreviousSHA256: s.lastSHA, RosterSHA256: s.roster.identityV1(), Attempt: &a}); err != nil {
		return err
	}
	s.permit = a.PlanSHA256
	return nil
}

// Process-local send capability, consumed before the actual HTTP call.
// Never reconstructed on reopen, even if no HTTP request was made.
func (s *StockAttemptJournalV1) consume(kind string, plan, request []byte, leaseSHA string, cp, recovery, recipient OwnerFeeSignerPinV1) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.permit == "" || s.permit != s.pending || !s.rosterValidV1() || !s.unchangedV1() {
		s.permit = ""
		return false
	}
	a := s.entries[s.permit].attempt
	s.permit = ""
	p := a.Proof.Pins
	_, info, ok := verifyStockAttemptProofV1(a.Proof, a.LeaseSHA256, a.AuthenticationMillis)
	return ok && time.Now().Unix() < info.expires && a.Kind == kind && a.LeaseSHA256 == leaseSHA && bytes.Equal(a.Plan, plan) && bytes.Equal(a.Proof.Request, request) && stockAttemptSameSignerV1(p.Checkpoint, cp) && stockAttemptSameSignerV1(p.Recovery, recovery) && stockAttemptSameSignerV1(p.Recipient, recipient)
}
func (s *StockAttemptJournalV1) DiscardPermit(planSHA string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.permit == planSHA {
		s.permit = ""
	}
}

// Existing pending original identity, not a dispatch permission. Kept
// across restart even on unresolved/expired plans. No raw lease token.
func (s *StockAttemptJournalV1) PendingOriginal() (planSHA, kind string, ok bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == "" || !s.rosterValidV1() || !s.unchangedV1() {
		return
	}
	return s.pending, s.entries[s.pending].attempt.Kind, true
}

type StockRetainedAttemptV1 struct {
	valid                                            bool
	store                                            StockAttemptJournalPinV1
	proofSHA                                         string
	plan                                             []byte
	kind                                             string
	Plan, Request, Preparation, PreparationSignature []byte
	Kind, LeaseSHA256, OriginalPinsSHA256            string
	AuthenticationMillis                             int64
}

func (s *StockAttemptJournalV1) RetainedOriginal(planSHA string, pins StockAttemptPinsV1) (StockRetainedAttemptV1, error) {
	var z StockRetainedAttemptV1
	if s == nil {
		return z, ErrAuthority
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[planSHA]
	if !ok || !s.rosterValidV1() || !s.unchangedV1() {
		return z, ErrUnknown
	}
	owned, ok := ownStockAttemptPinsV1(pins, e.attempt.Kind)
	if !ok || stockAttemptPinsSHA1(owned) != e.attempt.PinsSHA256 {
		return z, ErrAuthority
	}
	p := e.attempt.Proof
	p.Pins = owned
	verified, _, ok := verifyStockAttemptProofV1(p, e.attempt.LeaseSHA256, e.attempt.AuthenticationMillis)
	if !ok {
		return z, ErrUnknown
	}
	return StockRetainedAttemptV1{valid: true, store: s.pin, proofSHA: e.attempt.ProofSHA256, plan: bytes.Clone(e.attempt.Plan), kind: e.attempt.Kind, Plan: bytes.Clone(e.attempt.Plan), Request: bytes.Clone(verified.Request), Preparation: bytes.Clone(verified.Preparation), PreparationSignature: bytes.Clone(verified.PreparationSignature), Kind: e.attempt.Kind, LeaseSHA256: e.attempt.LeaseSHA256, OriginalPinsSHA256: e.attempt.PinsSHA256, AuthenticationMillis: e.attempt.AuthenticationMillis}, nil
}

func (s *StockAttemptJournalV1) matchesRetained(kind string, plan []byte) bool {
	if s == nil || len(plan) == 0 || len(plan) > 1<<20 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.entries[ownerModeDigestV3(plan)]
	return ok && s.rosterValidV1() && s.unchangedV1() && (s.pending == "" || s.pending == ownerModeDigestV3(plan)) && a.attempt.Kind == kind && bytes.Equal(a.attempt.Plan, plan)
}

func (v StockRetainedAttemptV1) ForRecovery() ([]byte, string, bool) {
	if !v.valid || len(v.plan) == 0 {
		return nil, "", false
	}
	return bytes.Clone(v.plan), v.kind, true
}

func (s *StockAttemptJournalV1) matchesRetainedAttempt(v StockRetainedAttemptV1) bool {
	if s == nil || !v.valid || len(v.plan) == 0 || len(v.plan) > 1<<20 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sha := ownerModeDigestV3(v.plan)
	a, ok := s.entries[sha]
	return ok && s.rosterValidV1() && s.unchangedV1() && v.store == s.pin && (s.pending == "" || s.pending == sha) && a.attempt.Kind == v.kind && a.attempt.ProofSHA256 == v.proofSHA && bytes.Equal(a.attempt.Plan, v.plan)
}

func (s *StockAttemptJournalV1) matchesRetainedDigest(kind, sha string) bool {
	if s == nil || !ownerModeDigestsV3(sha) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.entries[sha]
	return ok && s.rosterValidV1() && s.unchangedV1() && (s.pending == "" || s.pending == sha) && a.attempt.Kind == kind
}

// Binding is one-time and does not confer writer authority. Reopen the
// exact same independently retained roster and original journal inode.
func (s *StockAttemptJournalV1) BindNativeAttemptRoster(r *NativeAttemptRosterV1) error {
	if s == nil || r == nil {
		return ErrAuthority
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.roster != nil && s.roster != r || !s.unchangedV1() {
		return ErrAuthority
	}
	h, ok := r.expected(s.pin.Lane, s.pin.ReleaseRef, s.pin.Symbol, s.pin.Directory, s.pin.StoreRef, s.pin.HeaderSHA256, s.pin.ReleaseEpoch, s.pin.Device, s.pin.Inode)
	if !ok || s.rosterSHA256 != "" && s.rosterSHA256 != r.identityV1() || s.latestHead.WriterGeneration > 0 && !nativeAttemptFenceAdvanceV1(h, s.latestHead, false) {
		return ErrAuthority
	}
	for _, a := range s.entries {
		_, i, ok := verifyStockAttemptProofV1(a.attempt.Proof, a.attempt.LeaseSHA256, a.attempt.AuthenticationMillis)
		if !ok || !nativeAttemptFenceAdvanceV1(h, i.head, false) {
			return ErrAuthority
		}
	}
	s.roster = r
	return nil
}
func (s *StockAttemptJournalV1) rosterInitialV1() (ConditionalProtectionHeadV1, bool) {
	if s == nil || s.roster == nil {
		return ConditionalProtectionHeadV1{}, false
	}
	return s.roster.expected(s.pin.Lane, s.pin.ReleaseRef, s.pin.Symbol, s.pin.Directory, s.pin.StoreRef, s.pin.HeaderSHA256, s.pin.ReleaseEpoch, s.pin.Device, s.pin.Inode)
}
func (s *StockAttemptJournalV1) rosterValidV1() bool { _, ok := s.rosterInitialV1(); return ok }
func (s *StockAttemptJournalV1) admitHeadV1(current ConditionalProtectionHeadV1, states [2]NativePlanVerifiedPrestateV1) bool {
	initial, ok := s.rosterInitialV1()
	if !ok || s.pending != "" || !nativeAttemptFenceAdvanceV1(initial, current, false) || s.latestHead.WriterGeneration > 0 && !nativeAttemptFenceAdvanceV1(s.latestHead, current, false) {
		return false
	}
	for _, v := range states {
		if conditionalHeadV1(v) != current {
			return false
		}
		for sha, a := range s.entries {
			if a.outcome == nil {
				return false
			}
			digest := ownerModeDigestV3(a.outcome)
			if s.pin.Lane == NativeStockPlanLaneV1 {
				if v.stockHistory == nil || v.stockHistory.outcomes[sha] != (ownerModeRecoveryOutcomeV3{sha, digest}) {
					return false
				}
			} else if v.feeOutcomes[sha] != digest {
				return false
			}
		}
	}
	return true
}

func (s *StockAttemptJournalV1) matchesNativeRosterV1(r *NativeAttemptRosterV1) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.roster == r && s.rosterValidV1()
}
