package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
)

type bi2xDispatchAdmissionFixtureV1 struct {
	candidate bi2xC16CompositionFixtureV1
	pins      BI2XFeeBotDispatchAdmissionPinsV1
	doc       BI2XFeeBotDispatchAdmissionV1
	raw, sig  []byte
}

func newBI2XDispatchAdmissionFixtureV1(t *testing.T) bi2xDispatchAdmissionFixtureV1 {
	t.Helper()
	f := bi2xC16CompositionPairedFixtureV1(t)
	candidate, e := composeBI2XFeeBotC16CandidateAtV1(f.pins, f.c16, f.outer, f.proof, f.now)
	if e != nil {
		t.Fatal(e)
	}
	c, ok := candidate.commitmentsAt(f.now)
	if !ok {
		t.Fatal("real candidate")
	}
	orig := candidate.native.Originals()
	var g BI2XFeeBotOpenGrantV1
	var w BI2XFeeBotRegistryWindowV1
	var env BI2XRegistryCurrentNativeOriginalV1
	var q BI2XRegistryReadProofV1
	if json.Unmarshal(orig.Grant, &g) != nil || json.Unmarshal(orig.RegistryWindow, &w) != nil || json.Unmarshal(candidate.registry.raw, &env) != nil || json.Unmarshal(env.RegistryReadProof, &q) != nil {
		t.Fatal("actual original fixture")
	}
	x := candidate.registry.evidence
	claim, worker, cp := x.Claim, x.Worker, x.Checkpoint
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{90}, 32))
	p := BI2XFeeBotDispatchAdmissionPinsV1{Candidate: f.pins, Issuer: OwnerFeeSignerPinV1{Ref: "paired-dispatch-admission-issuer", Key: key.Public().(ed25519.PublicKey)}, ApprovalRef: "paired-dispatch-approval", DispatchAdmissionRef: "paired-dispatch-identity", ApprovedUntilUnix: c.ExpiresMillis / 1000}
	d := BI2XFeeBotDispatchAdmissionV1{Version: 1, Kind: BI2XFeeBotDispatchAdmissionKindV1, Lane: BI2XRegistryLaneV1, CustodyLane: BI2XRegistryCustodyV1,
		ReleaseRef: cp.ReleaseRef, ReleaseEpoch: cp.ReleaseEpoch, Symbol: cp.Symbol, RootRef: x.Root.RootRef, RootAdmissionSHA256: c.RootSHA256, DurableRootSHA256: x.Root.DurableRootSHA256, RegistryRevision: q.Revision, RegistrySnapshotSHA256: c.RegistrySnapshotSHA256, RegistryReadProofSHA256: c.RegistryReadProofSHA256, DurableChildClaimSHA256: c.DurableChildClaimSHA256,
		WorkerEvidenceSHA256: x.WorkerEvidenceSHA256, WorkerID: worker.WorkerID, WorkerGeneration: worker.WorkerGeneration, WorkerLeaseSHA256: worker.WorkerLeaseSHA256, WriterID: claim.WriterID, WriterGeneration: claim.WriterGeneration, NativeLeaseSHA256: claim.WriterLeaseSHA256, ChildPlanSHA256: claim.ChildPlanSHA256, CycleBindingSHA256: claim.CycleBindingSHA256, Slot: 0, OwnerID: x.Root.OwnerID, ClientID: claim.ClientID, OrderID: claim.OrderID, PlanRef: claim.PlanRef, OuterPlanSHA256: c.OuterPlanSHA256, C16SHA256: c.C16SHA256, NativeProofSHA256: c.NativeProofSHA256, NativeArchiveSHA256: c.NativeArchiveSHA256,
		CheckpointSHA256: c.CheckpointSHA256, CheckpointSignatureSHA256: claim.CheckpointSignatureSHA256, SourceSequence: cp.SourceSequence, BookSequence: cp.BookSequence, SourceSHA256: cp.SourceSHA256, BookSHA256: cp.BookSHA256, WindowRef: w.WindowRef, WindowSHA256: c.WindowSHA256, WindowSignatureSHA256: ownerModeDigestV3(orig.RegistrySignature), GrantRef: g.GrantRef, GrantSHA256: c.GrantSHA256, GrantSignatureSHA256: ownerModeDigestV3(orig.GrantSignature),
		DispatchAdmissionRef: p.DispatchAdmissionRef, SignerRef: p.Issuer.Ref, SignerKeySHA256: ownerModeDigestV3(p.Issuer.Key), ApprovalRef: p.ApprovalRef, Nonce: "paired-independent-dispatch-nonce", ObservedUnix: f.now / 1000, ExpiresUnix: p.ApprovedUntilUnix}
	raw, sig := signBI2XDispatchFixtureV1(t, d, key)
	p.ApprovalSHA256 = ownerModeDigestV3(raw)
	return bi2xDispatchAdmissionFixtureV1{f, p, d, raw, sig}
}
func signBI2XDispatchFixtureV1(t *testing.T, d BI2XFeeBotDispatchAdmissionV1, k ed25519.PrivateKey) ([]byte, []byte) {
	t.Helper()
	raw, e := json.Marshal(d)
	if e != nil {
		t.Fatal(e)
	}
	return raw, ed25519.Sign(k, append([]byte(BI2XFeeBotDispatchAdmissionDomainV1), raw...))
}
func TestBI2XFeeBotDispatchAdmissionOriginalV1(t *testing.T) {
	x := newBI2XDispatchAdmissionFixtureV1(t)
	f := x.candidate
	raw, sig := bytes.Clone(x.raw), bytes.Clone(x.sig)
	v, e := verifyBI2XFeeBotDispatchAdmissionAtV1(x.pins, f.c16, f.outer, f.proof, raw, sig, f.now)
	o, ok := v.originalsAt(f.now)
	if e != nil || !ok || o.Admission != x.doc || !bytes.Equal(o.Raw, x.raw) || !bytes.Equal(o.Signature, x.sig) || ownerModeDigestV3(o.RegistrySnapshotOriginal) != x.doc.RegistrySnapshotSHA256 || ownerModeDigestV3(append(bytes.Clone(o.RegistryReadProof), o.RegistryReadSignature...)) != x.doc.RegistryReadProofSHA256 {
		t.Fatal("actual same-world prospective binding", e)
	}
	if _, ok := v.Originals(); ok {
		t.Fatal("historic synthetic original promoted to real-current proof")
	}
	if _, e := VerifyBI2XFeeBotDispatchAdmissionV1(x.pins, f.c16, f.outer, f.proof, x.raw, x.sig); e == nil {
		t.Fatal("public verifier accepted historical original")
	}
	raw[0] ^= 1
	sig[0] ^= 1
	o.RegistrySnapshotOriginal[0] ^= 1
	o, ok = v.originalsAt(f.now)
	if !ok || !bytes.Equal(o.Raw, x.raw) || !bytes.Equal(o.Signature, x.sig) || ownerModeDigestV3(o.RegistrySnapshotOriginal) != x.doc.RegistrySnapshotSHA256 {
		t.Fatal("original byte alias escaped")
	}
	if _, ok = v.originalsAt(x.doc.ExpiresUnix * 1000); ok {
		t.Fatal("exact expiry was still current")
	}
}
func TestBI2XFeeBotDispatchAdmissionRejectsAlternateV1(t *testing.T) {
	x := newBI2XDispatchAdmissionFixtureV1(t)
	f := x.candidate
	k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{90}, 32))
	for _, mode := range []string{"WINDOW_SIGNATURE", "GRANT_SIGNATURE", "NATIVE_ARCHIVE", "ROOT", "CLAIM", "WORKER_LEASE", "WRITER_LEASE", "REGISTRY_REV", "REGISTRY_READ", "PLAN", "EXPIRES", "OBSERVED", "NONCE_REUSE", "ROLE_ALIAS_REF", "ROLE_ALIAS_KEY", "MISSING_INDEPENDENT_APPROVAL"} {
		t.Run(mode, func(t *testing.T) {
			p, d := x.pins, x.doc
			key := k
			switch mode {
			case "WINDOW_SIGNATURE":
				d.WindowSignatureSHA256 = strings.Repeat("8", 64)
			case "GRANT_SIGNATURE":
				d.GrantSignatureSHA256 = strings.Repeat("8", 64)
			case "NATIVE_ARCHIVE":
				d.NativeArchiveSHA256 = strings.Repeat("8", 64)
			case "ROOT":
				d.DurableRootSHA256 = strings.Repeat("8", 64)
			case "CLAIM":
				d.DurableChildClaimSHA256 = strings.Repeat("8", 64)
			case "WORKER_LEASE":
				d.WorkerLeaseSHA256 = strings.Repeat("8", 64)
			case "WRITER_LEASE":
				d.NativeLeaseSHA256 = strings.Repeat("8", 64)
			case "REGISTRY_REV":
				d.RegistryRevision++
			case "REGISTRY_READ":
				d.RegistryReadProofSHA256 = strings.Repeat("8", 64)
			case "PLAN":
				d.OuterPlanSHA256 = strings.Repeat("8", 64)
			case "EXPIRES":
				d.ExpiresUnix++
				p.ApprovedUntilUnix++
			case "OBSERVED":
				d.ObservedUnix--
			case "NONCE_REUSE":
				var g BI2XFeeBotOpenGrantV1
				if json.Unmarshal(f.proof.Grant, &g) != nil {
					t.Fatal("grant")
				}
				d.Nonce = g.Nonce
			case "ROLE_ALIAS_REF":
				p.Issuer.Ref = p.Candidate.Registry.Physical.Ref
				d.SignerRef = p.Issuer.Ref
			case "ROLE_ALIAS_KEY":
				key = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{82}, 32))
				p.Issuer.Key = key.Public().(ed25519.PublicKey)
				d.SignerKeySHA256 = ownerModeDigestV3(p.Issuer.Key)
				if !bytes.Equal(p.Issuer.Key, p.Candidate.Registry.Physical.Key) {
					t.Fatal("synthetic role key mismatch")
				}
			}
			raw, sig := signBI2XDispatchFixtureV1(t, d, key)
			p.ApprovalSHA256 = ownerModeDigestV3(raw)
			if mode == "MISSING_INDEPENDENT_APPROVAL" {
				p.ApprovalSHA256 = ""
			}
			if got, e := verifyBI2XFeeBotDispatchAdmissionAtV1(p, f.c16, f.outer, f.proof, raw, sig, f.now); e == nil {
				_, ok := got.originalsAt(f.now)
				t.Fatal("wrong prospective signed scope accepted", mode, ok)
			}
		})
	}
}
