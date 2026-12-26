package futuresv2wallet

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"testing"
)

// Exact C canonical public synthetic fixture (C13/C16 paid, original
// current clock). The independently signed rows, native old CP and actual
// before-effect source/Book are owned evidence; no private key, transport,
// actor, writer lease bearer, DB, grant issuance or execution is tested.
//
//go:embed testdata/bi2x_c16_paired_original_paid_v1.json
var bi2xC16PairedOriginalPaidFixtureV1 []byte

func bi2xC16PairedOriginalFixtureV1(t *testing.T) (BI2XRegistryPinsV1, BI2XRegistryCurrentNativeOriginalV1, []byte, int64) {
	t.Helper()
	var f struct {
		RegistryPins BI2XRegistryPinsV1     `json:"registryPins"`
		Rows         []BI2XRegistryRecordV1 `json:"rows"`
		Proof        []byte                 `json:"registryReadProof"`
		Signature    []byte                 `json:"registryReadSignature"`
		At           int64                  `json:"registryNow"`
		NativeRaw    []byte                 `json:"nativeRaw"`
	}
	if len(bi2xC16PairedOriginalPaidFixtureV1) != 141305 || ownerModeDigestV3(bi2xC16PairedOriginalPaidFixtureV1) != "3e6f242599c4c788d80c7d13d81be1fced282e0e79169078a7c0ea3cffa26ffe" || json.Unmarshal(bi2xC16PairedOriginalPaidFixtureV1, &f) != nil || len(f.Rows) != 5 {
		t.Fatal("canonical independent C16 paid fixture missing")
	}
	var old struct {
		PreSource []byte `json:"preSourceBytes"`
		PreBook   []byte `json:"preBookBytes"`
		CP        []byte `json:"oldCheckpointOriginalBytes"`
		CPSig     []byte `json:"oldCheckpointSignature"`
		Outer     []byte `json:"originalPlanBytes"`
	}
	if json.Unmarshal(f.NativeRaw, &old) != nil {
		t.Fatal("actual retained pre-effect native original missing")
	}
	var cp BI2XRegistryCheckpointV1
	var q BI2XRegistryReadProofV1
	if !ownerModeDecodeV3(old.CP, &cp, 8192) || !ownerModeDecodeV3(f.Proof, &q, 8192) || f.Rows[4].Kind != "CLAIM" || !bytes.Equal(f.Rows[4].Aux, old.CP) || !bytes.Equal(f.Rows[4].AuxSignature, old.CPSig) {
		t.Fatal("actual signed CP / claim original missing")
	}
	// Same exact pre-first C12 wire body and C16 original assembly grammar
	// as canonical 86bddabe paired test; no inferred transport authenticity.
	r := BI2XFeeNativePrestateReadV8{Version: 8, Lane: BI2XRegistryLaneV1, CustodyLane: BI2XRegistryCustodyV1, ReleaseRef: cp.ReleaseRef, ReleaseEpoch: cp.ReleaseEpoch, Symbol: cp.Symbol, WriterID: cp.WriterID, WriterGeneration: cp.WriterGeneration, SourceSequence: cp.SourceSequence, BookSequence: cp.BookSequence, SourceSHA256: cp.SourceSHA256, BookSHA256: cp.BookSHA256, SourceBytes: old.PreSource, BookBytes: old.PreBook}
	raw := feeRecoveryTestRawV5(t, r)
	rows := feeRecoveryTestRawV5(t, f.Rows)
	if ownerModeDigestV3(rows) != q.SnapshotSHA256 {
		t.Fatal("canonical signed roster mismatch")
	}
	return f.RegistryPins, BI2XRegistryCurrentNativeOriginalV1{Version: 1, Kind: BI2XRegistryCurrentNativeOriginalKindV1, Lane: BI2XRegistryLaneV1, CustodyLane: BI2XRegistryCustodyV1, DurableRootSHA256: f.RegistryPins.Root.DurableRootSHA256, RootAdmissionSHA256: f.RegistryPins.RootSHA256, RegistryReaderApprovalRef: f.RegistryPins.ReaderApprovalRef, RegistrySnapshotSHA256: q.SnapshotSHA256, RegistryReadProofSHA256: ownerModeDigestV3(append(bytes.Clone(f.Proof), f.Signature...)), DurableChildClaimSHA256: q.DurableChildClaimSHA256, RegistrySnapshotOriginal: rows, RegistryReadProof: f.Proof, RegistryReadSignature: f.Signature, NativePrestateOriginal: raw, NativePrestateSHA256: ownerModeDigestV3(raw), CheckpointManifestOriginal: old.CP, CheckpointSignature: old.CPSig, ObservedUnix: f.At, ExpiresUnix: min(q.ExpiresUnix, cp.ExpiresUnix)}, old.Outer, f.At * 1000
}

func TestBI2XFeeBotC16PreissueActualPairedOriginalV1(t *testing.T) {
	p, v, outer, now := bi2xC16PairedOriginalFixtureV1(t)
	raw := feeRecoveryTestRawV5(t, v)
	got, e := verifyBI2XFeeBotC16PreissueAtV1(p, raw, outer, now)
	a, b, x, until, ok := got.originalsAt(now)
	if e != nil || !ok || !bytes.Equal(a, raw) || !bytes.Equal(b, outer) || x.DurableChildClaimSHA256 != v.DurableChildClaimSHA256 || x.Claim.Slot != 0 || x.Claim.OuterPlanSHA256 != ownerModeDigestV3(outer) || x.Checkpoint.SourceSHA256 == "" || until <= now || until > v.ExpiresUnix*1000 {
		t.Fatal("actual C16 current signed originals not retained", e)
	}
	a[0] ^= 1
	b[0] ^= 1
	if a, b, _, _, ok = got.originalsAt(now); !ok || !bytes.Equal(a, raw) || !bytes.Equal(b, outer) {
		t.Fatal("returned originals alias retained proof")
	}
	if a, _, _, _, ok = got.originalsAt(now - 1); ok || len(a) != 0 {
		t.Fatal("clock rewind exported preissue evidence")
	}
	if a, _, _, _, ok = got.originalsAt(until); ok || len(a) != 0 {
		t.Fatal("expired evidence exported")
	}
	// Public current operation uses wall clock, never accepts the historic
	// fixed fixture as current and never allows a supplied backdated clock.
	if live, e := VerifyBI2XFeeBotC16PreissueV1(p, raw, outer); e == nil {
		t.Fatal("public verifier backdated archived fixture", live.expiresMillis)
	}
	if a, _, _, _, ok = got.Originals(); ok || len(a) != 0 {
		t.Fatal("public accessor exported expired historic evidence")
	}
}

func TestBI2XFeeBotC16PreissueRefusesDifferentOrExpiredEvidenceV1(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(*BI2XRegistryPinsV1, *BI2XRegistryCurrentNativeOriginalV1, *[]byte, *int64)
	}{
		{"bad-lane", func(_ *BI2XRegistryPinsV1, v *BI2XRegistryCurrentNativeOriginalV1, _ *[]byte, _ *int64) {
			v.CustodyLane = "STOCK_NINE"
		}},
		{"wrong-root", func(_ *BI2XRegistryPinsV1, v *BI2XRegistryCurrentNativeOriginalV1, _ *[]byte, _ *int64) {
			v.RootAdmissionSHA256 = ownerModeDigestV3([]byte("other-root"))
		}},
		{"wrong-reader", func(_ *BI2XRegistryPinsV1, v *BI2XRegistryCurrentNativeOriginalV1, _ *[]byte, _ *int64) {
			v.RegistryReaderApprovalRef = "other-reader"
		}},
		{"untrusted-observation-clock", func(_ *BI2XRegistryPinsV1, v *BI2XRegistryCurrentNativeOriginalV1, _ *[]byte, n *int64) {
			v.ObservedUnix = *n/1000 + 1
		}},
		{"observation-before-claim", func(_ *BI2XRegistryPinsV1, v *BI2XRegistryCurrentNativeOriginalV1, _ *[]byte, _ *int64) {
			v.ObservedUnix = 1
		}},
		{"unsigned-expiry-extension", func(_ *BI2XRegistryPinsV1, v *BI2XRegistryCurrentNativeOriginalV1, _ *[]byte, _ *int64) {
			v.ExpiresUnix++
		}},
		{"expired-signed-chain", func(_ *BI2XRegistryPinsV1, v *BI2XRegistryCurrentNativeOriginalV1, _ *[]byte, n *int64) {
			*n = v.ExpiresUnix * 1000
		}},
		{"reader-claim-key-alias", func(p *BI2XRegistryPinsV1, _ *BI2XRegistryCurrentNativeOriginalV1, _ *[]byte, _ *int64) {
			p.Claim = p.Reader
		}},
		{"native-mark-root-key-alias", func(p *BI2XRegistryPinsV1, _ *BI2XRegistryCurrentNativeOriginalV1, _ *[]byte, _ *int64) {
			p.NativeMark.Key = bytes.Clone(p.RootSigner.Key)
		}},
		{"protected-reader-as-actor", func(p *BI2XRegistryPinsV1, _ *BI2XRegistryCurrentNativeOriginalV1, _ *[]byte, _ *int64) {
			p.NativeActorRole = bi2xRegistryOriginalReaderRoleV1
		}},
		{"foreign-writer-generation", func(p *BI2XRegistryPinsV1, _ *BI2XRegistryCurrentNativeOriginalV1, _ *[]byte, _ *int64) {
			p.WriterGeneration++
		}},
		{"substituted-checkpoint-signature", func(_ *BI2XRegistryPinsV1, v *BI2XRegistryCurrentNativeOriginalV1, _ *[]byte, _ *int64) {
			v.CheckpointSignature[0] ^= 1
		}},
		{"substituted-read-signature-rehashed", func(_ *BI2XRegistryPinsV1, v *BI2XRegistryCurrentNativeOriginalV1, _ *[]byte, _ *int64) {
			v.RegistryReadSignature[0] ^= 1
			v.RegistryReadProofSHA256 = ownerModeDigestV3(append(bytes.Clone(v.RegistryReadProof), v.RegistryReadSignature...))
		}},
		{"changed-claim-commitment", func(_ *BI2XRegistryPinsV1, v *BI2XRegistryCurrentNativeOriginalV1, _ *[]byte, _ *int64) {
			v.DurableChildClaimSHA256 = ownerModeDigestV3([]byte("new-claim"))
		}},
		{"altered-signed-roster-rehashed", func(_ *BI2XRegistryPinsV1, v *BI2XRegistryCurrentNativeOriginalV1, _ *[]byte, _ *int64) {
			var rows []BI2XRegistryRecordV1
			_ = json.Unmarshal(v.RegistrySnapshotOriginal, &rows)
			rows[4].Signature[0] ^= 1
			v.RegistrySnapshotOriginal = feeRecoveryTestRawV5(t, rows)
			v.RegistrySnapshotSHA256 = ownerModeDigestV3(v.RegistrySnapshotOriginal)
		}},
		{"later-slot-claim", func(_ *BI2XRegistryPinsV1, v *BI2XRegistryCurrentNativeOriginalV1, _ *[]byte, _ *int64) {
			var rows []BI2XRegistryRecordV1
			var c BI2XRegistryClaimV1
			_ = json.Unmarshal(v.RegistrySnapshotOriginal, &rows)
			_ = json.Unmarshal(rows[4].Raw, &c)
			c.Slot = 1
			rows[4].Raw = feeRecoveryTestRawV5(t, c)
			v.RegistrySnapshotOriginal = feeRecoveryTestRawV5(t, rows)
			v.RegistrySnapshotSHA256 = ownerModeDigestV3(v.RegistrySnapshotOriginal)
		}},
		{"native-book-atom-changed-rehashed", func(_ *BI2XRegistryPinsV1, v *BI2XRegistryCurrentNativeOriginalV1, _ *[]byte, _ *int64) {
			var r BI2XFeeNativePrestateReadV8
			_ = json.Unmarshal(v.NativePrestateOriginal, &r)
			r.BookBytes = append(r.BookBytes, ' ')
			r.BookSHA256 = ownerModeDigestV3(r.BookBytes)
			v.NativePrestateOriginal = feeRecoveryTestRawV5(t, r)
			v.NativePrestateSHA256 = ownerModeDigestV3(v.NativePrestateOriginal)
		}},
		{"missing-native-source", func(_ *BI2XRegistryPinsV1, v *BI2XRegistryCurrentNativeOriginalV1, _ *[]byte, _ *int64) {
			var r BI2XFeeNativePrestateReadV8
			_ = json.Unmarshal(v.NativePrestateOriginal, &r)
			r.SourceBytes = nil
			v.NativePrestateOriginal = feeRecoveryTestRawV5(t, r)
			v.NativePrestateSHA256 = ownerModeDigestV3(v.NativePrestateOriginal)
		}},
		{"altered-native-outer-plan", func(_ *BI2XRegistryPinsV1, _ *BI2XRegistryCurrentNativeOriginalV1, outer *[]byte, _ *int64) {
			(*outer)[15] ^= 1
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, v, outer, now := bi2xC16PairedOriginalFixtureV1(t)
			tt.change(&p, &v, &outer, &now)
			got, e := verifyBI2XFeeBotC16PreissueAtV1(p, feeRecoveryTestRawV5(t, v), outer, now)
			if a, _, _, _, ok := got.originalsAt(now); e == nil || ok || len(a) != 0 {
				t.Fatal("invalid original promoted")
			}
		})
	}
}
