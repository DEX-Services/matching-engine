package futuresv2wallet

import (
	"bytes"
	"time"
)

// BI2XFeeBotC16CompositionPinsV1 comes from the independently provisioned
// registry and native candidate role configuration. Neither is selected
// from a received C16 envelope, native grant, or writer identity.
type BI2XFeeBotC16CompositionPinsV1 struct {
	Registry BI2XRegistryPinsV1
	Native   BI2XFeeBotOpenPinsV1
}

// BI2XFeeBotC16CandidateCommitmentsV1 describes only the exact matching
// independently signed originals. It is not an actor or dispatch permit,
// a lease credential, proof of protected transport contact, or a result.
// No original standing mark-reader document or bearer is returned here.
type BI2XFeeBotC16CandidateCommitmentsV1 struct {
	C16SHA256, OuterPlanSHA256, NativeProofSHA256, NativeArchiveSHA256 string
	RootSHA256, GrantSHA256, WindowSHA256, DurableChildClaimSHA256     string
	RegistrySnapshotSHA256, RegistryReadProofSHA256, CheckpointSHA256  string
	ExpiresMillis                                                      int64
}

// The operator-input object owns both verified originals. Its fields are
// private, with no execution, signing, transport or credential method.
// A separate native operator must verify its actual provider, independent
// role/lease and physical current state in its controlled transaction.
type VerifiedBI2XFeeBotC16CandidateV1 struct {
	registry         VerifiedBI2XFeeBotC16PreissueV1
	native           BI2XFeeBotVerifiedRetainedOpenV1
	commitments      BI2XFeeBotC16CandidateCommitmentsV1
	verifiedAtMillis int64
}

func (VerifiedBI2XFeeBotC16CandidateV1) String() string {
	return "private BI2X V8 composed original operator input"
}
func (VerifiedBI2XFeeBotC16CandidateV1) GoString() string {
	return "private BI2X V8 composed original operator input"
}

// Commitments uses the real wall clock. No user-supplied clock can expose
// historical proofs as current or extend the distinct signed horizons.
func (v VerifiedBI2XFeeBotC16CandidateV1) Commitments() (BI2XFeeBotC16CandidateCommitmentsV1, bool) {
	return v.commitmentsAt(time.Now().UnixMilli())
}
func (v VerifiedBI2XFeeBotC16CandidateV1) commitmentsAt(nowMS int64) (BI2XFeeBotC16CandidateCommitmentsV1, bool) {
	if !bi2xMillisV1(nowMS) || nowMS < v.verifiedAtMillis || nowMS >= v.commitments.ExpiresMillis || !ownerModeDigestsV3(v.commitments.C16SHA256, v.commitments.NativeArchiveSHA256, v.commitments.DurableChildClaimSHA256) {
		return BI2XFeeBotC16CandidateCommitmentsV1{}, false
	}
	return v.commitments, true
}

func bi2xC16SamePinV1(a, b OwnerFeeSignerPinV1) bool {
	return feeSignerPinGoodV1(a) && feeSignerPinGoodV1(b) && a.Ref == b.Ref && bytes.Equal(a.Key, b.Key)
}
func bi2xC16SameRoleMapV1(a, b map[string]OwnerFeeSignerPinV1) bool {
	if len(a) != len(b) {
		return false
	}
	for id, p := range a {
		q, ok := b[id]
		if !ok || !bi2xC16SamePinV1(p, q) {
			return false
		}
	}
	return true
}
func bi2xC16OwnNativeCandidatePinsV1(p BI2XFeeBotOpenPinsV1) BI2XFeeBotOpenPinsV1 {
	own := func(x OwnerFeeSignerPinV1) OwnerFeeSignerPinV1 { x.Key = bytes.Clone(x.Key); return x }
	p.RootSigner, p.GrantIssuer, p.RegistryIssuer = own(p.RootSigner), own(p.GrantIssuer), own(p.RegistryIssuer)
	n := p.Native
	n.Policy, n.Checkpoint, n.Mark, n.ReaderIssuer, n.Recipients, n.Match = own(n.Policy), own(n.Checkpoint), own(n.Mark), own(n.ReaderIssuer), own(n.Recipients), own(n.Match)
	n.Owners = make(map[string]OwnerFeeSignerPinV1, len(p.Native.Owners))
	for id, x := range p.Native.Owners {
		n.Owners[id] = own(x)
	}
	n.Clearing = make(map[string]OwnerFeeSignerPinV1, len(p.Native.Clearing))
	for id, x := range p.Native.Clearing {
		n.Clearing[id] = own(x)
	}
	p.Native = n
	return p
}

// Require identical actual independent OPEN principals and all owners.
// Complete C registry Match/Clearing (verified by its own strict roster)
// remain independent but are not used by the qualified OPEN native actor.
// Backend cloneV8FeeNativePins(Enabled:true) requires them unset there.
func bi2xC16NativeRegistryPinsMatchV1(c BI2XRegistryPinsV1, a BI2XFeeBotOpenPinsV1) bool {
	n := a.Native
	if c.NativeActorRole != a.NativeActorRole || c.FeeScopeApprovalRef != a.FeeScopeApprovalRef || c.FeeScopeApprovalSHA256 != a.FeeScopeApprovalSHA256 || c.RootSHA256 != a.RootSHA256 || c.ReaderApprovalRef != a.RegistryReaderApprovalRef || !bi2xC16SameRoleMapV1(c.Owners, n.Owners) || n.Match.Ref != "" || len(n.Match.Key) != 0 || len(n.Clearing) != 0 {
		return false
	}
	for _, x := range [][2]OwnerFeeSignerPinV1{{c.RootSigner, a.RootSigner}, {c.GrantIssuer, a.GrantIssuer}, {c.WindowIssuer, a.RegistryIssuer}, {c.NativePolicy, n.Policy}, {c.Checkpoint, n.Checkpoint}, {c.NativeMark, n.Mark}, {c.NativeReaderIssuer, n.ReaderIssuer}, {c.NativeRecipients, n.Recipients}} {
		if !bi2xC16SamePinV1(x[0], x[1]) {
			return false
		}
	}
	return true
}

// ComposeBI2XFeeBotC16CandidateV1 compares two genuine separately signed
// current inputs. Native writer lease SHA comes only from independent
// registry configuration. No raw writer token or actual source credential
// is supplied or issued here. The public clock cannot be backdated.
func ComposeBI2XFeeBotC16CandidateV1(p BI2XFeeBotC16CompositionPinsV1, c16, outer []byte, proof BI2XFeeBotOpenProofV1) (VerifiedBI2XFeeBotC16CandidateV1, error) {
	v, e := composeBI2XFeeBotC16CandidateAtV1(p, c16, outer, proof, time.Now().UnixMilli())
	if _, ok := v.Commitments(); e != nil || !ok {
		return VerifiedBI2XFeeBotC16CandidateV1{}, ErrOwnerModeInvalidV3
	}
	return v, nil
}
func composeBI2XFeeBotC16CandidateAtV1(p BI2XFeeBotC16CompositionPinsV1, c16, outer []byte, proof BI2XFeeBotOpenProofV1, nowMS int64) (VerifiedBI2XFeeBotC16CandidateV1, error) {
	fail := func() (VerifiedBI2XFeeBotC16CandidateV1, error) {
		return VerifiedBI2XFeeBotC16CandidateV1{}, ErrOwnerModeInvalidV3
	}
	if !bi2xMillisV1(nowMS) || len(c16) == 0 || len(c16) > 20<<20 || len(outer) == 0 || len(outer) > feeMaxPlanBytesV1 {
		return fail()
	}
	// Bound the independent native roster before cloning it, then own each
	// key and exact proof snapshot used by both comparisons.
	if len(p.Native.Native.Owners) < 1 || len(p.Native.Native.Owners) > 4096 || len(p.Native.Native.Clearing) != 0 || p.Native.Native.Match.Ref != "" || len(p.Native.Native.Match.Key) != 0 {
		return fail()
	}
	reg, err := newBI2XC16RegistryVerifierV1(p.Registry)
	if err != nil {
		return fail()
	}
	c, a := reg.p, bi2xC16OwnNativeCandidatePinsV1(p.Native)
	if !bi2xC16NativeRegistryPinsMatchV1(c, a) {
		return fail()
	}
	archive, ok := bi2xFeeBotNativeProofArchiveV1(proof.Native)
	if !ok {
		return fail()
	}
	proof.Native = archive.proof()
	for _, q := range []struct{ raw, sig *[]byte }{{&proof.Root, &proof.RootSignature}, {&proof.Grant, &proof.GrantSignature}, {&proof.RegistryWindow, &proof.RegistrySignature}} {
		raw, sig, ok := bi2xFeeBotOwnDocumentV1(*q.raw, *q.sig)
		if !ok {
			return fail()
		}
		*q.raw, *q.sig = raw, sig
	}
	c16, outer = bytes.Clone(c16), bytes.Clone(outer)
	current, err := verifyBI2XFeeBotC16PreissueAtV1(c, c16, outer, nowMS)
	if err != nil {
		return fail()
	}
	candidate, err := VerifyBI2XFeeBotRetainedOpenV1(outer, proof, a, c.WriterLeaseSHA256, nowMS)
	if err != nil {
		return fail()
	}
	deadline, ok := candidate.DeadlineMillis()
	if !ok || deadline <= nowMS {
		return fail()
	}
	var v BI2XRegistryCurrentNativeOriginalV1
	var rows []BI2XRegistryRecordV1
	var read BI2XRegistryReadProofV1
	if !ownerModeDecodeV3(current.raw, &v, 20<<20) || !ownerModeDecodeV3(v.RegistrySnapshotOriginal, &rows, 8<<20) || len(rows) == 0 || rows[0].Kind != "ROOT" || !ownerModeDecodeV3(v.RegistryReadProof, &read, 8192) {
		return fail()
	}
	orig := candidate.Originals()
	var root BI2XFeeBotRootV1
	var g BI2XFeeBotOpenGrantV1
	var w BI2XFeeBotRegistryWindowV1
	if !ownerModeDecodeV3(orig.Root, &root, bi2xFeeBotMaxDocumentV1) || !ownerModeDecodeV3(orig.Grant, &g, bi2xFeeBotMaxDocumentV1) || !ownerModeDecodeV3(orig.RegistryWindow, &w, bi2xFeeBotMaxDocumentV1) || !bytes.Equal(orig.Root, rows[0].Raw) || !bytes.Equal(orig.RootSignature, rows[0].Signature) || !bytes.Equal(proof.Native.CheckpointBytes, v.CheckpointManifestOriginal) || !bytes.Equal(proof.Native.CheckpointSignature, v.CheckpointSignature) || !bytes.Equal(orig.Outer, current.outer) {
		return fail()
	}
	x := current.evidence
	cp, claim, child, worker := x.Checkpoint, x.Claim, x.Child, x.Worker
	if BI2XFeeBotRootV1(x.Root) != root || g.RootRef != root.RootRef || g.RootSHA256 != c.RootSHA256 || g.DurableRootSHA256 != c.Root.DurableRootSHA256 || g.BotID != c.Root.BotID || g.OwnerID != c.Root.OwnerID || g.BotSpecSHA256 != c.Root.BotSpecSHA256 || g.Strategy != child.Strategy ||
		g.Slot != 0 || g.Slot != claim.Slot || g.ChildPlanSHA256 != claim.ChildPlanSHA256 || g.ChildPlanSHA256 != child.ChildPlanSHA256 || g.DurableChildClaimSHA256 != x.DurableChildClaimSHA256 || g.CycleBindingSHA256 != claim.CycleBindingSHA256 || g.ChildEvidenceSHA256 != x.ChildEvidenceSHA256 || g.ChildRegisteredUnix != x.ChildRegisteredUnix || g.WorkerEvidenceSHA256 != x.WorkerEvidenceSHA256 || g.WorkerRegisteredUnix != x.WorkerRegisteredUnix || g.WorkerID != worker.WorkerID || g.WorkerGeneration != worker.WorkerGeneration || g.WorkerLeaseSHA256 != worker.WorkerLeaseSHA256 ||
		g.ReleaseRef != cp.ReleaseRef || g.ReleaseEpoch != cp.ReleaseEpoch || g.Symbol != cp.Symbol || g.WriterID != cp.WriterID || g.WriterGeneration != cp.WriterGeneration || g.LeaseSHA256 != claim.WriterLeaseSHA256 || g.LeaseSHA256 != c.WriterLeaseSHA256 || g.CheckpointRef != cp.CheckpointRef || g.CheckpointManifestSHA256 != claim.CheckpointManifestSHA256 || g.CheckpointSignatureSHA256 != claim.CheckpointSignatureSHA256 || g.SourceSequence != cp.SourceSequence || g.BookSequence != cp.BookSequence || g.SourceSHA256 != cp.SourceSHA256 || g.BookSHA256 != cp.BookSHA256 ||
		g.PlanRef != claim.PlanRef || g.OuterPlanSHA256 != claim.OuterPlanSHA256 || g.ClientID != claim.ClientID || g.OrderID != claim.OrderID || g.RequestedQtyRaw != claim.QtyRaw || g.CustodyRef != root.CustodyRef ||
		w.ReaderApprovalRef != x.ReaderApprovalRef || w.SnapshotSHA256 != x.SnapshotSHA256 || w.ReadProofSHA256 != x.ReadProofSHA256 || !bi2xFeeBotWindowBindsGrantV1(w, g) || w.ObservedUnix < max(read.ObservedUnix, v.ObservedUnix, x.ClaimRegisteredUnix) || w.ExpiresUnix > v.ExpiresUnix || g.IssuedUnix < w.ObservedUnix || g.ExpiresUnix > w.ExpiresUnix {
		return fail()
	}
	// Existing native verifier includes current owner/recipient/mark and
	// independently signed grant. C11 and C12 have their own strict expiry.
	// Capture the minimum of every original, never use a caller clock to
	// extend either or imply an actual source contact.
	expires := min(deadline, current.expiresMillis, g.ExpiresUnix*1000, w.ExpiresUnix*1000, root.ExpiresUnix*1000, c.ApprovedUntilUnix*1000, a.ApprovedUntilUnix*1000, cp.ExpiresUnix*1000)
	if expires <= nowMS || !bi2xMillisV1(expires) {
		return fail()
	}
	d := BI2XFeeBotC16CandidateCommitmentsV1{C16SHA256: ownerModeDigestV3(current.raw), OuterPlanSHA256: ownerModeDigestV3(orig.Outer), NativeProofSHA256: ownerModeDigestV3(orig.NativeProof), NativeArchiveSHA256: ownerModeDigestV3(candidate.NativeArchive()), RootSHA256: ownerModeDigestV3(orig.Root), GrantSHA256: ownerModeDigestV3(orig.Grant), WindowSHA256: ownerModeDigestV3(orig.RegistryWindow), DurableChildClaimSHA256: x.DurableChildClaimSHA256, RegistrySnapshotSHA256: x.SnapshotSHA256, RegistryReadProofSHA256: x.ReadProofSHA256, CheckpointSHA256: claim.CheckpointManifestSHA256, ExpiresMillis: expires}
	return VerifiedBI2XFeeBotC16CandidateV1{registry: current, native: candidate, commitments: d, verifiedAtMillis: nowMS}, nil
}
