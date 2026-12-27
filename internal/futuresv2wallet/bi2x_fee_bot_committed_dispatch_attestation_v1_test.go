package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"strconv"
	"strings"
	"testing"
)

type bi2xCommittedAttestationFixtureV1 struct {
	signed   bi2xDispatchAdmissionFixtureV1
	pins     BI2XFeeBotCommittedDispatchPinsV1
	row      BI2XFeeBotCommittedDispatchRowV1
	document BI2XFeeBotCommittedDispatchAttestationV1
	proof    BI2XFeeBotCommittedDispatchProofV1
	key      ed25519.PrivateKey
}

func newBI2XCommittedAttestationFixtureV1(t *testing.T) bi2xCommittedAttestationFixtureV1 {
	t.Helper()
	paired := newBI2XDispatchAdmissionFixtureV1(t)
	c := paired.candidate
	d := paired.doc
	v, e := verifyBI2XFeeBotDispatchAdmissionAtV1(paired.pins, c.c16, c.outer, c.proof, paired.raw, paired.sig, c.now)
	prior, ok := v.originalsAt(c.now)
	if e != nil || !ok {
		t.Fatal("real paired C20/V8 originals required", e)
	}
	// Actual same-world prospective fixture. This synthetic committed
	// row uses exactly the sealed C20-S derivation and the fixture's real
	// historical clock, not a native write, active role or actual receipt.
	row := BI2XFeeBotCommittedDispatchRowV1{RootSHA256: d.DurableRootSHA256, ClaimSHA256: d.DurableChildClaimSHA256, DispatchAdmissionRef: d.DispatchAdmissionRef,
		DispatchAdmissionSHA256: ownerModeDigestV3(prior.Raw), DispatchAdmissionSignatureSHA256: ownerModeDigestV3(prior.Signature), RegistryRevision: d.RegistryRevision,
		RegistrySnapshotSHA256: d.RegistrySnapshotSHA256, RegistryReadProofSHA256: d.RegistryReadProofSHA256,
		AdmissionOriginal: prior.Raw, AdmissionSignature: prior.Signature, RegistryReadProof: prior.RegistryReadProof, RegistryReadSignature: prior.RegistryReadSignature, RegisteredUnix: c.now / 1000}
	// Independent exact C20-S committed row formula from
	// bots 228fd47 read-only producer (nine LF-joined values).
	row.CommittedRowIdentitySHA256 = ownerModeDigestV3([]byte("BITDX_FUTURES_BI2X_V8_BOT_DISPATCH_COMMITTED_ROW_V1\n" + row.RootSHA256 + "\n" + row.ClaimSHA256 + "\n" +
		row.DispatchAdmissionRef + "\n" + row.DispatchAdmissionSHA256 + "\n" + row.DispatchAdmissionSignatureSHA256 + "\n" + strconv.FormatInt(row.RegistryRevision, 10) + "\n" +
		row.RegistrySnapshotSHA256 + "\n" + row.RegistryReadProofSHA256 + "\n" + strconv.FormatInt(row.RegisteredUnix, 10)))
	k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{117}, ed25519.SeedSize))
	issuer := OwnerFeeSignerPinV1{Ref: "test-only-independent-C-committed-attestor", Key: k.Public().(ed25519.PublicKey)}
	p := BI2XFeeBotCommittedDispatchPinsV1{Prospective: paired.pins, Attestor: issuer, CommittedReaderApprovalRef: "independent-C20-actual-committed-read-slot",
		AttestationApprovalRef: "independent-verified-C-committed-row-approval", ApprovedUntilUnix: d.ExpiresUnix}
	a := BI2XFeeBotCommittedDispatchAttestationV1{Version: 1, Kind: "BI2X_V8_BOT_DISPATCH_COMMITTED", Lane: d.Lane, CustodyLane: d.CustodyLane,
		ReleaseRef: d.ReleaseRef, ReleaseEpoch: d.ReleaseEpoch, Symbol: d.Symbol, RootRef: d.RootRef, RootAdmissionSHA256: d.RootAdmissionSHA256, DurableRootSHA256: d.DurableRootSHA256,
		WorkerID: d.WorkerID, WorkerGeneration: d.WorkerGeneration, WorkerLeaseSHA256: d.WorkerLeaseSHA256, WriterID: d.WriterID, WriterGeneration: d.WriterGeneration, NativeLeaseSHA256: d.NativeLeaseSHA256,
		WindowRef: d.WindowRef, WindowSHA256: d.WindowSHA256, WindowSignatureSHA256: d.WindowSignatureSHA256, GrantRef: d.GrantRef, GrantSHA256: d.GrantSHA256, GrantSignatureSHA256: d.GrantSignatureSHA256,
		PlanRef: d.PlanRef, OuterPlanSHA256: d.OuterPlanSHA256, NativeProofSHA256: d.NativeProofSHA256, NativeArchiveSHA256: d.NativeArchiveSHA256, DispatchAdmissionRef: d.DispatchAdmissionRef,
		DispatchAdmissionSHA256: row.DispatchAdmissionSHA256, DispatchAdmissionSignatureSHA256: row.DispatchAdmissionSignatureSHA256,
		CommittedRowSHA256: row.CommittedRowIdentitySHA256, RegistryRevision: d.RegistryRevision, RegistrySnapshotSHA256: d.RegistrySnapshotSHA256, RegistryReadProofSHA256: d.RegistryReadProofSHA256,
		DurableChildClaimSHA256: d.DurableChildClaimSHA256, RegisteredUnix: row.RegisteredUnix, CommittedReaderApprovalRef: p.CommittedReaderApprovalRef,
		ApprovalRef: p.AttestationApprovalRef, SignerRef: issuer.Ref, SignerKeySHA256: ownerModeDigestV3(issuer.Key), Nonce: "new-independent-attestation-nonce", ObservedUnix: row.RegisteredUnix, ExpiresUnix: d.ExpiresUnix}
	f := bi2xCommittedAttestationFixtureV1{signed: paired, pins: p, row: row, document: a, proof: BI2XFeeBotCommittedDispatchProofV1{RegistrySnapshotOriginal: prior.RegistrySnapshotOriginal}, key: k}
	f.sign(t)
	return f
}
func (f *bi2xCommittedAttestationFixtureV1) sign(t *testing.T) {
	t.Helper()
	f.proof.CommittedRowOriginal = feeRecoveryTestRawV5(t, f.row)
	f.proof.AttestationOriginal = feeRecoveryTestRawV5(t, f.document)
	f.proof.AttestationSignature = ed25519.Sign(f.key, append([]byte(BI2XFeeBotCommittedDispatchAttestationDomainV1), f.proof.AttestationOriginal...))
	f.pins.AttestationSHA256 = ownerModeDigestV3(f.proof.AttestationOriginal)
}
func TestBI2XFeeBotCommittedDispatchAttestationMatchesExactHistoricalFixtureV1(t *testing.T) {
	f := newBI2XCommittedAttestationFixtureV1(t)
	c := f.signed.candidate
	if bi2xFeeBotCommittedDispatchRowIdentityV1(f.row) != f.row.CommittedRowIdentitySHA256 {
		t.Fatal("independently sealed C row hash algorithm diverged")
	}
	v, e := verifyBI2XFeeBotCommittedDispatchAttestationAtV1(f.pins, c.c16, c.outer, c.proof, f.proof, c.now)
	a, p, ok := v.originalsAt(c.now)
	if e != nil || !ok || a != f.document || !bytes.Equal(p.CommittedRowOriginal, f.proof.CommittedRowOriginal) || !bytes.Equal(p.RegistrySnapshotOriginal, f.proof.RegistrySnapshotOriginal) || !bytes.Equal(p.AttestationOriginal, f.proof.AttestationOriginal) || !bytes.Equal(p.AttestationSignature, f.proof.AttestationSignature) {
		t.Fatal("exact independently signed committed C fixture refused", e)
	}
	p.CommittedRowOriginal[0] ^= 1
	p.RegistrySnapshotOriginal[0] ^= 1
	p.AttestationOriginal[0] ^= 1
	p.AttestationSignature[0] ^= 1
	_, p, ok = v.originalsAt(c.now)
	if !ok || !bytes.Equal(p.CommittedRowOriginal, f.proof.CommittedRowOriginal) || !bytes.Equal(p.RegistrySnapshotOriginal, f.proof.RegistrySnapshotOriginal) || !bytes.Equal(p.AttestationOriginal, f.proof.AttestationOriginal) || !bytes.Equal(p.AttestationSignature, f.proof.AttestationSignature) {
		t.Fatal("matched committed original aliases caller bytes")
	}
	if _, _, ok = v.originalsAt(c.now - 1); ok {
		t.Fatal("backdated opaque current original")
	}
	if _, _, ok = v.originalsAt(a.ExpiresUnix * 1000); ok {
		t.Fatal("retained result can be used past actual expiry")
	}
	if _, _, ok = v.Originals(); ok {
		t.Fatal("historical proof promoted to wall clock current")
	}
	if _, e = VerifyBI2XFeeBotCommittedDispatchAttestationV1(f.pins, c.c16, c.outer, c.proof, f.proof); e == nil {
		t.Fatal("public verifier accepted expired native/registry history")
	}
}
func TestBI2XFeeBotCommittedDispatchAttestationRequiresSeparateRowAndCommitIssuerV1(t *testing.T) {
	for _, x := range []struct {
		name    string
		edit    func(*bi2xCommittedAttestationFixtureV1)
		reissue bool
	}{
		{"only-prospective-valid-sig-no-postcommit", func(f *bi2xCommittedAttestationFixtureV1) {
			f.proof.AttestationOriginal = f.row.AdmissionOriginal
			f.proof.AttestationSignature = f.row.AdmissionSignature
			f.pins.AttestationSHA256 = ownerModeDigestV3(f.proof.AttestationOriginal)
		}, false},
		{"no-actual-C-row", func(f *bi2xCommittedAttestationFixtureV1) { f.proof.CommittedRowOriginal = nil }, false},
		{"unapproved-raw-postcommit", func(f *bi2xCommittedAttestationFixtureV1) {
			f.pins.AttestationSHA256 = ownerModeDigestV3([]byte("unapproved attestation"))
		}, false},
		{"wrong-registry-prefix", func(f *bi2xCommittedAttestationFixtureV1) { f.proof.RegistrySnapshotOriginal = []byte("[]") }, false},
		{"reissued-different-C-registry-revision", func(f *bi2xCommittedAttestationFixtureV1) {
			f.row.RegistryRevision++
			f.document.RegistryRevision++
			f.row.CommittedRowIdentitySHA256 = bi2xFeeBotCommittedDispatchRowIdentityV1(f.row)
			f.document.CommittedRowSHA256 = f.row.CommittedRowIdentitySHA256
		}, true},
		{"reissued-different-signature-bytes", func(f *bi2xCommittedAttestationFixtureV1) {
			f.row.AdmissionSignature = bytes.Clone(f.row.AdmissionSignature)
			f.row.AdmissionSignature[0] ^= 1
			f.row.DispatchAdmissionSignatureSHA256 = ownerModeDigestV3(f.row.AdmissionSignature)
			f.document.DispatchAdmissionSignatureSHA256 = f.row.DispatchAdmissionSignatureSHA256
			f.row.CommittedRowIdentitySHA256 = bi2xFeeBotCommittedDispatchRowIdentityV1(f.row)
			f.document.CommittedRowSHA256 = f.row.CommittedRowIdentitySHA256
		}, true},
		{"reissued-wrong-C-row-digest", func(f *bi2xCommittedAttestationFixtureV1) {
			f.row.CommittedRowIdentitySHA256 = strings.Repeat("f", 64)
			f.document.CommittedRowSHA256 = f.row.CommittedRowIdentitySHA256
		}, true},
		{"reissued-false-early-C-register", func(f *bi2xCommittedAttestationFixtureV1) {
			f.row.RegisteredUnix--
			f.document.RegisteredUnix = f.row.RegisteredUnix
			f.row.CommittedRowIdentitySHA256 = bi2xFeeBotCommittedDispatchRowIdentityV1(f.row)
			f.document.CommittedRowSHA256 = f.row.CommittedRowIdentitySHA256
		}, true},
		{"reissued-postcommit-observed-before-registered", func(f *bi2xCommittedAttestationFixtureV1) { f.document.ObservedUnix-- }, true},
		{"reissued-prospective-issuer-also-attestor", func(f *bi2xCommittedAttestationFixtureV1) {
			f.key = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{90}, ed25519.SeedSize))
			f.pins.Attestor.Key = f.key.Public().(ed25519.PublicKey)
			f.document.SignerKeySHA256 = ownerModeDigestV3(f.pins.Attestor.Key)
		}, true},
		{"reissued-writer-as-attestor", func(f *bi2xCommittedAttestationFixtureV1) {
			f.pins.Attestor.Ref = f.document.WriterID
			f.document.SignerRef = f.pins.Attestor.Ref
		}, true},
		{"reissued-attestor-wrong-CP-registered-generation", func(f *bi2xCommittedAttestationFixtureV1) { f.document.WriterGeneration++ }, true},
		{"reissued-wrong-window-original-signature-hash", func(f *bi2xCommittedAttestationFixtureV1) { f.document.WindowSignatureSHA256 = f.document.WindowSHA256 }, true},
		{"reissued-wrong-native-archive-original-hash", func(f *bi2xCommittedAttestationFixtureV1) {
			f.document.NativeArchiveSHA256 = f.document.NativeProofSHA256
		}, true},
		{"reissued-wrong-fixed-C-committed-reader", func(f *bi2xCommittedAttestationFixtureV1) {
			f.document.CommittedReaderApprovalRef = "different-reader-approval"
		}, true},
		{"reissued-C-registry-current-reader-is-not-postcommit-reader", func(f *bi2xCommittedAttestationFixtureV1) {
			f.pins.CommittedReaderApprovalRef = f.pins.Prospective.Candidate.Registry.ReaderApprovalRef
			f.document.CommittedReaderApprovalRef = f.pins.CommittedReaderApprovalRef
		}, true},
		{"reissued-can-not-extend-prospective-or-native-horizon", func(f *bi2xCommittedAttestationFixtureV1) {
			f.document.ExpiresUnix++
			f.pins.ApprovedUntilUnix = f.document.ExpiresUnix
		}, true},
		{"reissued-same-prospective-nonce", func(f *bi2xCommittedAttestationFixtureV1) { f.document.Nonce = f.signed.doc.Nonce }, true},
	} {
		t.Run(x.name, func(t *testing.T) {
			f := newBI2XCommittedAttestationFixtureV1(t)
			c := f.signed.candidate
			x.edit(&f)
			if x.reissue {
				f.sign(t)
			}
			v, e := verifyBI2XFeeBotCommittedDispatchAttestationAtV1(f.pins, c.c16, c.outer, c.proof, f.proof, c.now)
			if _, _, ok := v.originalsAt(c.now); e == nil || ok {
				t.Fatal("exact committed-row/independent issuer boundary promoted alternate", x.name, e)
			}
		})
	}
}
