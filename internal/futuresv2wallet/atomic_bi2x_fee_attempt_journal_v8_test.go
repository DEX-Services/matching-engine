//go:build linux || darwin

package futuresv2wallet

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Test-only preprovisioning; the production constructor never initializes or
// recreates a file. Actual OS fsync, close, exclusive lock and reopen, no DB.
func v8SyntheticJournal(t *testing.T, release string, epoch int64, head ConditionalProtectionHeadV1) (*BI2XFeeAttemptJournalV8, BI2XFeeAttemptJournalPinV8, *NativeAttemptRosterV1) {
	t.Helper()
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	h := BI2XFeeAttemptJournalHeaderV8{Version: 1, Lane: BI2XFeeLaneV1, StoreRef: "synthetic-v8-journal", ReleaseRef: release, ReleaseEpoch: epoch, Symbol: bi2xAtomicSymbol}
	raw := v8RawTest(t, h)
	path := filepath.Join(dir, bi2xFeeJournalNameV8)
	if e = os.WriteFile(path, append(bytes.Clone(raw), '\n'), 0600); e != nil {
		t.Fatal(e)
	}
	st, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	fs := st.Sys().(*syscall.Stat_t)
	p := BI2XFeeAttemptJournalPinV8{Directory: dir, StoreRef: h.StoreRef, ReleaseRef: release, Symbol: h.Symbol, ReleaseEpoch: epoch, HeaderSHA256: ownerModeDigestV3(raw), Device: uint64(fs.Dev), Inode: uint64(fs.Ino)}
	j, e := OpenBI2XFeeAttemptJournalV8(p)
	if e != nil {
		t.Fatal(e)
	}
	roster, _ := syntheticNativeAttemptRosterV1(t, BI2XFeeLaneV1, NativeAttemptRosterStoreV1{Symbol: p.Symbol, Directory: p.Directory, StoreRef: p.StoreRef, HeaderSHA256: p.HeaderSHA256, Device: p.Device, Inode: p.Inode, InitialHead: head})
	if e = j.BindNativeAttemptRoster(roster); e != nil {
		t.Fatal(e)
	}
	return j, p, roster
}
func v8FreshJournalPlan(t *testing.T, f bi2xFeeRecoveryFixtureV8, plan []byte, proof BI2XFeeNativeProofV8, leaseSHA string, auth int64) BI2XFeeFreshPlanV8 {
	t.Helper()
	c, _, ok := bi2xFeeRecoveryPlanContextV8(plan, "CANCEL")
	if !ok {
		t.Fatal("plan")
	}
	p := f.pin.Current
	p.CurrentCheckpointRef = c.checkpoint
	p.CurrentSourceSequence, p.CurrentBookSequence = c.sourceSeq, c.bookSeq
	p.CurrentSourceSHA256, p.CurrentBookSHA256 = c.sourceHash, c.bookHash
	p.LeaseSHA256 = leaseSHA
	p.CheckpointSignerRef = f.pin.OriginalPins.Checkpoint.Ref
	p.CheckpointSignerSHA256 = ownerModeDigestV3(f.pin.OriginalPins.Checkpoint.Key)
	p.ExpiresUnix = c.expires
	a, e := NewBI2XFeeFreshAuthorityV8(BI2XFeeFreshPinV8{Head: p, NativePins: f.pin.OriginalPins, Kind: "CANCEL", OuterPlanSHA256: ownerModeDigestV3(plan)}, auth)
	if e != nil {
		t.Fatal(e)
	}
	v, e := VerifyBI2XFeeFreshPlanV8(a, plan, proof, auth)
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func v8SyntheticHeadAndStates(t *testing.T, v BI2XFeeFreshPlanV8, f bi2xFeeRecoveryFixtureV8) (ConditionalProtectionHeadV1, [2]BI2XFeeFreshPrestateV8) {
	t.Helper()
	cp := v.checkpoint
	h := ConditionalProtectionHeadV1{cp.ReleaseRef, cp.ReleaseEpoch, cp.Symbol, cp.WriterID, cp.WriterGeneration, v.authority.pin.Head.LeaseSHA256, cp.CheckpointRef, cp.SourceSequence, cp.BookSequence, cp.SourceSHA256, cp.BookSHA256}
	raw := v8RawTest(t, BI2XFeeNativePrestateReadV8{Version: 8, Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1, ReleaseRef: cp.ReleaseRef, ReleaseEpoch: cp.ReleaseEpoch, Symbol: cp.Symbol, WriterID: cp.WriterID, WriterGeneration: cp.WriterGeneration, SourceSequence: cp.SourceSequence, BookSequence: cp.BookSequence, SourceSHA256: cp.SourceSHA256, BookSHA256: cp.BookSHA256, SourceBytes: f.reader.PreSourceBytes, BookBytes: f.reader.PreBookBytes})
	var states [2]BI2XFeeFreshPrestateV8
	for i := range states {
		var e error
		states[i], e = VerifyBI2XFeeFreshPrestateV8(v, raw, time.Now().UnixMilli())
		if e != nil {
			t.Fatal("actual current V8 proof", e)
		}
	}
	return h, states
}
func TestAtomicBI2XFeeV8DurableJournalRestartAndResolve(t *testing.T) {
	now := time.Now().UTC().Unix()
	f := bi2xFeeSignedCancelFixtureV8(t, now)
	v := v8FreshJournalPlan(t, f, f.plan, f.proof, f.pin.OriginalLeaseSHA256, now*1000)
	head, states := v8SyntheticHeadAndStates(t, v, f)
	j, p, roster := v8SyntheticJournal(t, f.pin.Current.ReleaseRef, f.pin.Current.ReleaseEpoch, head)
	defer roster.Close()
	defer j.Close()
	if other, e := OpenBI2XFeeAttemptJournalV8(p); e == nil {
		other.Close()
		t.Fatal("second live owner")
	}
	// A new claim needs both its own and its eventual resolution slot.
	j.events = bi2xFeeJournalEventMaxV8 - 1
	prior := j.size
	if e := j.Claim(v, states); e == nil || j.size != prior || j.poisoned {
		t.Fatal("full ceiling admitted pending or poisoned")
	}
	j.events = 0
	// A new claim must leave room for the largest encoded original, too.
	j.size = bi2xFeeJournalMaxV8 - bi2xFeeJournalResolutionMaxV8 + 1
	if e := j.Claim(v, states); e == nil || j.poisoned || j.pending != "" {
		t.Fatal("byte capacity stranded pending")
	}
	j.size = prior
	if !j.unchangedV8() {
		t.Fatal("capacity failure modified journal")
	}
	if e := j.Claim(v, states); e != nil {
		t.Fatal(e)
	}
	if e := j.Claim(v, states); e == nil {
		t.Fatal("duplicate claim")
	}
	// The pending permit is NOT reconstructed even when killed before send.
	j.Close()
	j, e := OpenBI2XFeeAttemptJournalV8(p)
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	if e = j.BindNativeAttemptRoster(roster); e != nil {
		t.Fatal(e)
	}
	if j.consume(f.plan, f.proof, "CANCEL", f.pin.OriginalLeaseSHA256, f.pin.OriginalPins) {
		t.Fatal("restart recreated send permit")
	}
	if e = j.Claim(v, states); e == nil {
		t.Fatal("pending duplicate")
	}
	raw, proof, lease, auth, ok := j.RetainedOriginal(v.PlanSHA256(), f.pin.OriginalPins)
	if !ok || !bytes.Equal(raw, f.plan) || auth != now*1000 || lease != f.pin.OriginalLeaseSHA256 || !bytes.Equal(proof.CheckpointSignature, f.proof.CheckpointSignature) {
		t.Fatal("exact retained original")
	}
	proof.CheckpointSignature[0] ^= 1
	raw[0] ^= 1
	bad := f.pin.OriginalPins
	bad.Policy = f.pin.OriginalPins.Checkpoint
	if _, _, _, _, ok = j.RetainedOriginal(v.PlanSHA256(), bad); ok {
		t.Fatal("repin original authority")
	}
	// A separately signed current checkpoint, no reuse of the original one.
	f.now = time.Now().UTC().Unix()
	f.pin.Current.ExpiresUnix = f.now + 30
	f.manifest.ObservedUnix, f.manifest.ExpiresUnix = f.now, f.now+20
	var cp BI2XFeeCheckpointV8
	if !ownerModeDecodeV3(f.checkpoint, &cp, 8192) {
		t.Fatal("CP")
	}
	// Actual generation rotation changes source writer identity, not immutable
	// original outcome/postimage nor same-sequence Book. Authenticate current separately.
	currentSource := f.post
	currentSource.WriterID += "-rotated"
	currentSource.WriterGeneration++
	currentSourceRaw, currentBookRaw, currentHash := bi2xFeeImageBytesV8(t, currentSource, f.postBook, BI2XFeeCheckpointV8{})
	f.pin.Current.WriterID, f.pin.Current.WriterGeneration = currentSource.WriterID, currentSource.WriterGeneration
	f.reader.WriterID, f.reader.WriterGeneration = currentSource.WriterID, currentSource.WriterGeneration
	f.manifest.WriterID, f.manifest.WriterGeneration = currentSource.WriterID, currentSource.WriterGeneration
	f.pin.Current.CurrentSourceSHA256, f.reader.CurrentSourceSHA256, f.manifest.CurrentSourceSHA256 = currentHash.SourceSHA256, currentHash.SourceSHA256, currentHash.SourceSHA256
	cp.WriterID, cp.WriterGeneration, cp.SourceSHA256 = currentSource.WriterID, currentSource.WriterGeneration, currentHash.SourceSHA256
	cp.ObservedUnix, cp.ExpiresUnix = f.now, f.now+30
	_, ck := v8FixtureSigner(74, "current-checkpoint")
	f.checkpoint = v8RawTest(t, cp)
	f.checkpointSignature = v8FixtureSign(ck, BI2XFeeCheckpointDomainV8, f.checkpoint)
	in, native, e := f.inputs(t)
	if e != nil {
		t.Fatal(e)
	}
	if !j.MatchesRecovery(in) {
		t.Fatal("retained exact proof")
	}
	wrong := bytes.Clone(native)
	wrong[0] ^= 1
	if e = j.Resolve(t.Context(), in, native, wrong, ""); e == nil {
		t.Fatal("inconsistent original reads")
	}
	priorSize := j.size
	if e = j.Resolve(t.Context(), in, native, native, rnTestHash("contradictory observed provisional original")); e == nil || j.pending != v.PlanSHA256() || j.size != priorSize {
		t.Fatal("provisional mismatch cleared durable pending")
	}
	if e = j.Resolve(t.Context(), in, native, native, f.reader.OutcomeSHA256); e != nil {
		t.Fatal("actual signed original resolve", e)
	}
	if e = j.Resolve(t.Context(), in, native, native, f.reader.OutcomeSHA256); e != nil {
		t.Fatal("identical replay", e)
	}
	j.Close()
	j, e = OpenBI2XFeeAttemptJournalV8(p)
	if e != nil {
		t.Fatal("durable resolved reopen", e)
	}
	defer j.Close()
	if e = j.BindNativeAttemptRoster(roster); e != nil {
		t.Fatal(e)
	}
	if j.pending != "" || !bytes.Equal(j.entries[v.PlanSHA256()].outcome, f.reader.OutcomeBytes) || j.latestHead != nativeAttemptHeadFromRecoveryV1(f.pin.Current) || nativeAttemptFenceAdvanceV1(j.latestHead, head, false) {
		t.Fatal("original outcome not durable")
	}
	rawHead := v8RawTest(t, BI2XFeeNativePrestateReadV8{Version: 8, Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1, ReleaseRef: cp.ReleaseRef, ReleaseEpoch: cp.ReleaseEpoch, Symbol: cp.Symbol, WriterID: cp.WriterID, WriterGeneration: cp.WriterGeneration, SourceSequence: cp.SourceSequence, BookSequence: cp.BookSequence, SourceSHA256: cp.SourceSHA256, BookSHA256: cp.BookSHA256, SourceBytes: currentSourceRaw, BookBytes: currentBookRaw})
	// An externally different lease at unchanged generation does not permit local handback.
	wrongPin := f.pin.Current
	wrongPin.LeaseSHA256 = rnTestHash("another unapproved lease")
	if _, e = j.ReviewLocalHandbackV8(wrongPin, f.pin.CurrentCheckpointSigner, f.checkpoint, f.checkpointSignature, rawHead, rawHead, time.Now().Unix()); e == nil {
		t.Fatal("same-generation lease fence changed")
	}
	reviewPin := f.pin.Current
	review, e := j.ReviewLocalHandbackV8(reviewPin, f.pin.CurrentCheckpointSigner, f.checkpoint, f.checkpointSignature, rawHead, rawHead, time.Now().Unix())
	if e != nil || !review.LocalAttemptsReconciled || review.HandbackAuthorized || review.RetainedOriginalCount != 1 {
		t.Fatal("V8 exact local original discharge, not native handback", e, review)
	}

	if e = j.Claim(v, states); e == nil {
		t.Fatal("settled original resent")
	}
	if !j.MatchesRecovery(in) {
		t.Fatal("exact historical original lost")
	}
	j.Close()
	file, e := os.OpenFile(filepath.Join(p.Directory, bi2xFeeJournalNameV8), os.O_WRONLY|os.O_APPEND, 0)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = file.WriteString("{\"version\":1"); e != nil {
		t.Fatal(e)
	}
	if e = file.Sync(); e != nil {
		t.Fatal(e)
	}
	file.Close()
	if broken, e := OpenBI2XFeeAttemptJournalV8(p); e == nil {
		broken.Close()
		t.Fatal("ambiguous partial append accepted")
	}
}
