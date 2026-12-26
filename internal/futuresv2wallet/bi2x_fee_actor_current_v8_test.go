package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"
)

// Actual paired public native original retained after one OWNER and one
// BOT dispatch. Its current checkpoint and native actor prefix are exact
// A/C original signed fixture bytes. A new independent synthetic observer
// signs only the proposed read-current manifest at the fixture's original
// bounded current clock. No actual protected source, actor or DB is used.
type bi2xFeeActorCurrentFixtureV8 struct {
	pins        BI2XFeeActorCurrentPinsV8
	approval    BI2XFeeActorCurrentApprovalV8
	read        BI2XFeeActorCurrentOriginalV8
	observerKey ed25519.PrivateKey
	now         int64
}

func newBI2XFeeActorCurrentFixtureV8(t *testing.T) bi2xFeeActorCurrentFixtureV8 {
	t.Helper()
	var f struct {
		RegistryPins BI2XRegistryPinsV1           `json:"registryPins"`
		OriginalPins BI2XFeeBotOpenPinsV1         `json:"originalPins"`
		CurrentPins  BI2XFeeBotOriginalReadPinsV1 `json:"currentPins"`
		NativeRaw    []byte                       `json:"nativeRaw"`
		Now          int64                        `json:"now"`
	}
	if ownerModeDigestV3(bi2xC16PairedOriginalPaidFixtureV1) != "3e6f242599c4c788d80c7d13d81be1fced282e0e79169078a7c0ea3cffa26ffe" || json.Unmarshal(bi2xC16PairedOriginalPaidFixtureV1, &f) != nil {
		t.Fatal("missing actual paired public paid fixture")
	}
	var old bi2xFeeBotOriginalReadEvidenceV1
	var aold BI2XFeeBotOriginalReadApprovalV1
	var cp BI2XFeeCheckpointV8
	if json.Unmarshal(f.NativeRaw, &old) != nil || !ownerModeDecodeV3(old.CurrentCheckpointOriginalBytes, &cp, 8192) || !ownerModeDecodeV3(f.CurrentPins.ApprovalOriginal, &aold, bi2xFeeBotMaxDocumentV1) {
		t.Fatal("actual current CP and actor prefix unavailable")
	}
	if !feeVerifyV1(f.CurrentPins.CurrentCheckpointSigner, BI2XFeeCheckpointDomainV8, old.CurrentCheckpointOriginalBytes, old.CurrentCheckpointSignature) || !feeVerifyV1(f.CurrentPins.Reviewer, BI2XFeeBotOriginalReadDomainV1, f.CurrentPins.ApprovalOriginal, f.CurrentPins.ApprovalSignature) {
		t.Fatal("fixture's actual independent checkpoint/historical approval not signed")
	}
	observer, key := v8FixtureSigner(250, "synthetic-independent-actor-current-observer")
	reg := f.RegistryPins
	other := []OwnerFeeSignerPinV1{reg.RootSigner, reg.Inception, reg.Physical, reg.Child, reg.Claim, reg.Reader, reg.Checkpoint, reg.GrantIssuer, reg.WindowIssuer, reg.NativePolicy, reg.NativeMark, reg.NativeReaderIssuer, reg.NativeRecipients, reg.NativeMatch, f.CurrentPins.Reviewer}
	for _, x := range reg.Owners {
		other = append(other, x)
	}
	for _, x := range reg.Clearing {
		other = append(other, x)
	}
	other = append(other, reg.OtherAuthorities...)
	var roster []OwnerFeeSignerPinV1
	for _, x := range other {
		if bi2xC16SamePinV1(x, f.CurrentPins.CurrentCheckpointSigner) {
			continue
		}
		roster = append(roster, x)
	}
	p := BI2XFeeActorCurrentPinsV8{Observer: observer, Checkpoint: f.CurrentPins.CurrentCheckpointSigner, ApprovalRef: "synthetic-actor-current-review", ReleaseRef: cp.ReleaseRef, Symbol: cp.Symbol, WriterID: cp.WriterID, LeaseSHA256: aold.CurrentLeaseSHA256, CheckpointRef: cp.CheckpointRef, NativeActorRole: f.OriginalPins.NativeActorRole, ReleaseEpoch: cp.ReleaseEpoch, WriterGeneration: cp.WriterGeneration, ApprovedUntilUnix: f.Now + 10, OtherAuthorities: roster}
	img, ok := parseBI2XFeeNativeImagesV8(old.CurrentSourceBytes, old.CurrentBookBytes, cp)
	if !ok || len(img.Source.Outbox) != 2 {
		t.Fatal("actual complete current native source/Book unavailable")
	}
	pre := BI2XFeeNativePrestateReadV8{Version: 8, Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1, ReleaseRef: cp.ReleaseRef, ReleaseEpoch: cp.ReleaseEpoch, Symbol: cp.Symbol, WriterID: cp.WriterID, WriterGeneration: cp.WriterGeneration, SourceSequence: cp.SourceSequence, BookSequence: cp.BookSequence, SourceSHA256: cp.SourceSHA256, BookSHA256: cp.BookSHA256, SourceBytes: old.CurrentSourceBytes, BookBytes: old.CurrentBookBytes}
	a := BI2XFeeActorCurrentApprovalV8{Version: 1, Kind: BI2XFeeActorCurrentApprovalKindV8, Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1, ApprovalRef: p.ApprovalRef, ReaderRole: BI2XFeeActorCurrentReaderRoleV8, ObserverRef: p.Observer.Ref, ObserverKeySHA256: ownerModeDigestV3(p.Observer.Key), ReleaseRef: cp.ReleaseRef, ReleaseEpoch: cp.ReleaseEpoch, Symbol: cp.Symbol, WriterID: cp.WriterID, WriterGeneration: cp.WriterGeneration, LeaseSHA256: p.LeaseSHA256, CheckpointRef: cp.CheckpointRef, CheckpointManifestSHA256: ownerModeDigestV3(old.CurrentCheckpointOriginalBytes), CheckpointSignatureSHA256: ownerModeDigestV3(old.CurrentCheckpointSignature), CheckpointSignerRef: p.Checkpoint.Ref, CheckpointSignerKeySHA256: ownerModeDigestV3(p.Checkpoint.Key), SourceSequence: cp.SourceSequence, BookSequence: cp.BookSequence, DispatchSequence: int64(len(img.Source.Outbox)), SourceSHA256: cp.SourceSHA256, BookSHA256: cp.BookSHA256, ActorPrefixSHA256: ownerModeDigestV3(old.ActorPrefixOriginalBytes), ObservedUnix: f.Now, ExpiresUnix: p.ApprovedUntilUnix}
	v := BI2XFeeActorCurrentOriginalV8{Version: 1, Kind: BI2XFeeActorCurrentOriginalKindV8, Lane: a.Lane, CustodyLane: a.CustodyLane, ApprovalRef: a.ApprovalRef, ReleaseRef: a.ReleaseRef, ReleaseEpoch: a.ReleaseEpoch, Symbol: a.Symbol, WriterID: a.WriterID, WriterGeneration: a.WriterGeneration, LeaseSHA256: a.LeaseSHA256, CheckpointRef: a.CheckpointRef, SourceSequence: a.SourceSequence, BookSequence: a.BookSequence, DispatchSequence: a.DispatchSequence, SourceSHA256: a.SourceSHA256, BookSHA256: a.BookSHA256, ActorPrefixSHA256: a.ActorPrefixSHA256, NativePrestateOriginal: feeFixtureJSONBLikeV1(t, pre), CheckpointManifestOriginal: old.CurrentCheckpointOriginalBytes, CheckpointSignature: old.CurrentCheckpointSignature, ActorPrefixOriginal: old.ActorPrefixOriginalBytes, ObservedUnix: a.ObservedUnix, ExpiresUnix: a.ExpiresUnix}
	return bi2xFeeActorCurrentFixtureV8{p, a, v, key, f.Now}
}
func (f bi2xFeeActorCurrentFixtureV8) exact(t *testing.T) (BI2XFeeActorCurrentPinsV8, []byte, []byte, []byte) {
	t.Helper()
	p, v := f.pins, f.read
	a := feeRecoveryTestRawV5(t, f.approval)
	s := v8FixtureSign(f.observerKey, BI2XFeeActorCurrentDomainV8, a)
	p.ApprovalSHA256 = ownerModeDigestV3(a)
	v.ApprovalSHA256 = p.ApprovalSHA256
	return p, a, s, feeFixtureJSONBLikeV1(t, v)
}
func (f *bi2xFeeActorCurrentFixtureV8) editPrefix(t *testing.T, edit func([]BI2XFeeActorCurrentPrefixItemV8) []BI2XFeeActorCurrentPrefixItemV8) {
	t.Helper()
	var r []BI2XFeeActorCurrentPrefixItemV8
	if json.Unmarshal(f.read.ActorPrefixOriginal, &r) != nil {
		t.Fatal("invalid fixture prefix")
	}
	r = edit(r)
	f.read.ActorPrefixOriginal = feeFixtureJSONBLikeV1(t, r)
	f.approval.ActorPrefixSHA256 = ownerModeDigestV3(f.read.ActorPrefixOriginal)
	f.read.ActorPrefixSHA256 = f.approval.ActorPrefixSHA256
}
func TestBI2XFeeActorCurrentExactIndependentOriginalV8(t *testing.T) {
	f := newBI2XFeeActorCurrentFixtureV8(t)
	p, a, s, r := f.exact(t)
	v, e := verifyBI2XFeeActorCurrentOriginalAtV8(p, a, s, r, f.now)
	aa, ss, rr, exp, ok := v.originalsAt(f.now)
	if e != nil || !ok || v.approval != f.approval || exp != f.approval.ExpiresUnix || !bytes.Equal(aa, a) || !bytes.Equal(ss, s) || !bytes.Equal(rr, r) {
		t.Fatal("actual current signed original rejected", e)
	}
	aa[0] ^= 1
	ss[0] ^= 1
	rr[0] ^= 1
	if aa, ss, rr, _, ok = v.originalsAt(f.now); !ok || !bytes.Equal(aa, a) || !bytes.Equal(ss, s) || !bytes.Equal(rr, r) {
		t.Fatal("returned originals alias retained evidence")
	}
	if a, _, _, _, ok = v.originalsAt(f.now - 1); ok || len(a) != 0 {
		t.Fatal("clock rewind returned original")
	}
	if a, _, _, _, ok = v.originalsAt(exp); ok || len(a) != 0 {
		t.Fatal("expired original returned")
	}
	if _, ok = v.Approval(); ok {
		t.Fatal("actual clock returned historical approval")
	}
	if a, _, _, _, ok = v.Originals(); ok || len(a) != 0 {
		t.Fatal("actual clock returned historical original")
	}
	if _, err := VerifyBI2XFeeActorCurrentOriginalV8(p, a, s, r); err == nil {
		t.Fatal("public verifier backdated historical read")
	}
	// Exact originally signed raw prefixes need not use Go JSON key order.
	f.read.ActorPrefixOriginal = append([]byte(" \n"), f.read.ActorPrefixOriginal...)
	f.approval.ActorPrefixSHA256 = ownerModeDigestV3(f.read.ActorPrefixOriginal)
	f.read.ActorPrefixSHA256 = f.approval.ActorPrefixSHA256
	p, a, s, r = f.exact(t)
	if _, err := verifyBI2XFeeActorCurrentOriginalAtV8(p, a, s, r, f.now); err != nil {
		t.Fatal("exact re-signed raw whitespace/JSONB refused", err)
	}
}
func TestBI2XFeeActorCurrentRejectsSignedActorPrefixDriftV8(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func([]BI2XFeeActorCurrentPrefixItemV8) []BI2XFeeActorCurrentPrefixItemV8
	}{
		{"dispatch-gap", func(r []BI2XFeeActorCurrentPrefixItemV8) []BI2XFeeActorCurrentPrefixItemV8 {
			r[1].DispatchNo++
			return r
		}},
		{"swapped-native-order", func(r []BI2XFeeActorCurrentPrefixItemV8) []BI2XFeeActorCurrentPrefixItemV8 {
			r[0], r[1] = r[1], r[0]
			return r
		}},
		{"wrong-event", func(r []BI2XFeeActorCurrentPrefixItemV8) []BI2XFeeActorCurrentPrefixItemV8 {
			r[1].EventSHA256 = ownerModeDigestV3([]byte("different-event"))
			return r
		}},
		{"wrong-plan", func(r []BI2XFeeActorCurrentPrefixItemV8) []BI2XFeeActorCurrentPrefixItemV8 {
			r[1].OuterPlanSHA256 = ownerModeDigestV3([]byte("different-plan"))
			return r
		}},
		{"wrong-actor", func(r []BI2XFeeActorCurrentPrefixItemV8) []BI2XFeeActorCurrentPrefixItemV8 {
			r[1].ActorKind = "V4"
			return r
		}},
		{"all-owner-no-BOT", func(r []BI2XFeeActorCurrentPrefixItemV8) []BI2XFeeActorCurrentPrefixItemV8 {
			r[1].ActorKind = "OWNER"
			r[1].TerminalSHA256 = nil
			r[1].ArchiveSHA256 = nil
			return r
		}},
		{"owner-claims-BOT-hash", func(r []BI2XFeeActorCurrentPrefixItemV8) []BI2XFeeActorCurrentPrefixItemV8 {
			r[0].TerminalSHA256 = r[1].TerminalSHA256
			return r
		}},
		{"BOT-archive-missing", func(r []BI2XFeeActorCurrentPrefixItemV8) []BI2XFeeActorCurrentPrefixItemV8 {
			r[1].ArchiveSHA256 = nil
			return r
		}},
		{"BOT-terminal-missing", func(r []BI2XFeeActorCurrentPrefixItemV8) []BI2XFeeActorCurrentPrefixItemV8 {
			r[1].TerminalSHA256 = nil
			return r
		}},
		{"duplicate-BOT-terminal", func(r []BI2XFeeActorCurrentPrefixItemV8) []BI2XFeeActorCurrentPrefixItemV8 {
			r[0].ActorKind = "BOT"
			r[0].TerminalSHA256 = r[1].TerminalSHA256
			h := ownerModeDigestV3([]byte("unique-archive"))
			r[0].ArchiveSHA256 = &h
			return r
		}},
		{"duplicate-BOT-archive", func(r []BI2XFeeActorCurrentPrefixItemV8) []BI2XFeeActorCurrentPrefixItemV8 {
			r[0].ActorKind = "BOT"
			r[0].ArchiveSHA256 = r[1].ArchiveSHA256
			h := ownerModeDigestV3([]byte("unique-terminal"))
			r[0].TerminalSHA256 = &h
			return r
		}},
		{"missing-last-dispatch", func(r []BI2XFeeActorCurrentPrefixItemV8) []BI2XFeeActorCurrentPrefixItemV8 { return r[:1] }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newBI2XFeeActorCurrentFixtureV8(t)
			f.editPrefix(t, tt.edit)
			p, a, s, r := f.exact(t)
			v, e := verifyBI2XFeeActorCurrentOriginalAtV8(p, a, s, r, f.now)
			if a, _, _, _, ok := v.originalsAt(f.now); e == nil || ok || len(a) != 0 {
				t.Fatal("re-signed incompatible actor prefix accepted")
			}
		})
	}
}
func TestBI2XFeeActorCurrentExpiryAndScopeRefusalV8(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func(*bi2xFeeActorCurrentFixtureV8)
	}{
		{"expired-observer", func(f *bi2xFeeActorCurrentFixtureV8) { f.now = f.approval.ExpiresUnix }},
		{"approval-after-now", func(f *bi2xFeeActorCurrentFixtureV8) {
			f.approval.ObservedUnix = f.now + 1
			f.read.ObservedUnix = f.approval.ObservedUnix
		}},
		{"response-renews-unsigned-clock", func(f *bi2xFeeActorCurrentFixtureV8) { f.read.ExpiresUnix++ }},
		{"response-changes-observation", func(f *bi2xFeeActorCurrentFixtureV8) { f.read.ObservedUnix++ }},
		{"approval-beyond-config", func(f *bi2xFeeActorCurrentFixtureV8) { f.approval.ExpiresUnix++; f.read.ExpiresUnix++ }},
		{"approval-beyond-signed-CP", func(f *bi2xFeeActorCurrentFixtureV8) {
			var cp BI2XFeeCheckpointV8
			_ = json.Unmarshal(f.read.CheckpointManifestOriginal, &cp)
			f.approval.ExpiresUnix = cp.ExpiresUnix + 1
			f.read.ExpiresUnix = f.approval.ExpiresUnix
			f.pins.ApprovedUntilUnix = f.approval.ExpiresUnix
		}},
		{"approval-before-signed-CP", func(f *bi2xFeeActorCurrentFixtureV8) {
			var cp BI2XFeeCheckpointV8
			_ = json.Unmarshal(f.read.CheckpointManifestOriginal, &cp)
			f.approval.ObservedUnix = cp.ObservedUnix - 1
			f.read.ObservedUnix = f.approval.ObservedUnix
		}},
		{"observer-as-checkpoint", func(f *bi2xFeeActorCurrentFixtureV8) { f.pins.Checkpoint = f.pins.Observer }},
		{"observer-as-independent-authority", func(f *bi2xFeeActorCurrentFixtureV8) { f.pins.OtherAuthorities[0] = f.pins.Observer }},
		{"matching-native-role-as-observer", func(f *bi2xFeeActorCurrentFixtureV8) {
			f.pins.Observer.Ref = f.pins.NativeActorRole
			f.approval.ObserverRef = f.pins.Observer.Ref
		}},
		{"read-only-role-as-native-actor", func(f *bi2xFeeActorCurrentFixtureV8) { f.pins.NativeActorRole = BI2XFeeActorCurrentReaderRoleV8 }},
		{"signed-legacy-reader-role", func(f *bi2xFeeActorCurrentFixtureV8) { f.approval.ReaderRole = BI2XFeeBotNativeOriginalReadRoleV1 }},
		{"wrong-lease-digest", func(f *bi2xFeeActorCurrentFixtureV8) {
			f.approval.LeaseSHA256 = ownerModeDigestV3([]byte("other-lease"))
			f.read.LeaseSHA256 = f.approval.LeaseSHA256
		}},
		{"wrong-writer-generation", func(f *bi2xFeeActorCurrentFixtureV8) { f.approval.WriterGeneration++; f.read.WriterGeneration++ }},
		{"missing-independent-roster", func(f *bi2xFeeActorCurrentFixtureV8) { f.pins.OtherAuthorities = nil }},
		{"changed-source-byte-with-signed-observer-head-claim", func(f *bi2xFeeActorCurrentFixtureV8) {
			var n BI2XFeeNativePrestateReadV8
			_ = json.Unmarshal(f.read.NativePrestateOriginal, &n)
			n.SourceBytes = append(n.SourceBytes, ' ')
			n.SourceSHA256 = ownerModeDigestV3(n.SourceBytes)
			f.read.NativePrestateOriginal = feeRecoveryTestRawV5(t, n)
			f.approval.SourceSHA256 = n.SourceSHA256
			f.read.SourceSHA256 = n.SourceSHA256
		}},
		{"changed-CP-signature-rehashed-observer", func(f *bi2xFeeActorCurrentFixtureV8) {
			f.read.CheckpointSignature[0] ^= 1
			f.approval.CheckpointSignatureSHA256 = ownerModeDigestV3(f.read.CheckpointSignature)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newBI2XFeeActorCurrentFixtureV8(t)
			tt.edit(&f)
			p, a, s, r := f.exact(t)
			v, e := verifyBI2XFeeActorCurrentOriginalAtV8(p, a, s, r, f.now)
			if a, _, _, _, ok := v.originalsAt(f.now); e == nil || ok || len(a) != 0 {
				t.Fatal("invalid current original accepted")
			}
		})
	}
	// Exact observer pin and canonical signed approval cannot be replaced by
	// an unpinned body or unknown/duplicate signed response fields.
	f := newBI2XFeeActorCurrentFixtureV8(t)
	p, a, s, r := f.exact(t)
	s[0] ^= 1
	if _, e := verifyBI2XFeeActorCurrentOriginalAtV8(p, a, s, r, f.now); e == nil {
		t.Fatal("altered observer signature accepted")
	}
	p, a, s, r = f.exact(t)
	r = append([]byte(`{"version":1,`), bytes.TrimPrefix(bytes.TrimSpace(r), []byte("{"))...)
	if _, e := verifyBI2XFeeActorCurrentOriginalAtV8(p, a, s, r, f.now); e == nil {
		t.Fatal("duplicate response field accepted")
	}
}
