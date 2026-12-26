package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"testing"
)

// The exact public fixture sealed with C16 includes independently signed
// original A grant/window and native archive. Reconstruct the typed input
// from their actual original bytes at their original synthetic capture
// millisecond, not a historical authorization promoted to a new order.
type bi2xC16CompositionFixtureV1 struct {
	pins                BI2XFeeBotC16CompositionPinsV1
	c16, outer          []byte
	proof               BI2XFeeBotOpenProofV1
	archive, transcript []byte
	now                 int64
}

func bi2xC16CompositionPairedFixtureV1(t *testing.T) bi2xC16CompositionFixtureV1 {
	t.Helper()
	c, v, outer, _ := bi2xC16PairedOriginalFixtureV1(t)
	var f struct {
		OriginalPins BI2XFeeBotOpenPinsV1 `json:"originalPins"`
		NativeRaw    []byte               `json:"nativeRaw"`
	}
	if json.Unmarshal(bi2xC16PairedOriginalPaidFixtureV1, &f) != nil {
		t.Fatal("paired A originals missing")
	}
	var n struct {
		Outer           []byte `json:"originalPlanBytes"`
		NativeProof     []byte `json:"originalNativeProofBytes"`
		Root            []byte `json:"rootOriginalBytes"`
		RootSignature   []byte `json:"rootSignature"`
		Grant           []byte `json:"grantOriginalBytes"`
		GrantSignature  []byte `json:"grantSignature"`
		Window          []byte `json:"registryWindowOriginalBytes"`
		WindowSignature []byte `json:"registryWindowSignature"`
		Archive         []byte `json:"nativeArchiveOriginalBytes"`
		Now             int64  `json:"archiveObservedMillis"`
		LeaseSHA256     string `json:"oldWriterLeaseSha256"`
	}
	if json.Unmarshal(f.NativeRaw, &n) != nil || !bytes.Equal(outer, n.Outer) || n.LeaseSHA256 != c.WriterLeaseSHA256 || n.Now != 1700000000100 {
		t.Fatal("wrong A/C shared original")
	}
	var a bi2xFeeBotNativeArchiveV1
	if !ownerModeDecodeV3(n.Archive, &a, bi2xFeeBotNativeArchiveMaxV1) || a.OuterPlanSHA256 != ownerModeDigestV3(outer) || a.NativeProofSHA256 != ownerModeDigestV3(n.NativeProof) {
		t.Fatal("actual native proof originals missing")
	}
	p := BI2XFeeBotOpenProofV1{Native: a.proof(), Root: n.Root, RootSignature: n.RootSignature, Grant: n.Grant, GrantSignature: n.GrantSignature, RegistryWindow: n.Window, RegistrySignature: n.WindowSignature}
	// C's complete distinct registry roster deliberately retains its Match
	// and clearing pins. The actual Backend OPEN private constructor must
	// instead receive no exit-only Match/Clearing pin. Only that unused
	// candidate config projection changes; signed native originals do not.
	if !bi2xC16SamePinV1(c.NativeMatch, f.OriginalPins.Native.Match) || !bi2xC16SameRoleMapV1(c.Clearing, f.OriginalPins.Native.Clearing) || len(c.Clearing) == 0 {
		t.Fatal("full independent C roster no longer matches exact public fixture")
	}
	f.OriginalPins.Native.Match = OwnerFeeSignerPinV1{}
	f.OriginalPins.Native.Clearing = nil
	return bi2xC16CompositionFixtureV1{BI2XFeeBotC16CompositionPinsV1{c, f.OriginalPins}, feeRecoveryTestRawV5(t, v), outer, p, n.Archive, n.NativeProof, n.Now}
}

func TestBI2XFeeBotC16CompositionSameWorldOriginalsV1(t *testing.T) {
	f := bi2xC16CompositionPairedFixtureV1(t)
	v, e := composeBI2XFeeBotC16CandidateAtV1(f.pins, f.c16, f.outer, f.proof, f.now)
	d, ok := v.commitmentsAt(f.now)
	if e != nil || !ok || d.C16SHA256 != ownerModeDigestV3(f.c16) || d.OuterPlanSHA256 != ownerModeDigestV3(f.outer) || d.NativeProofSHA256 != ownerModeDigestV3(f.transcript) || d.NativeArchiveSHA256 != ownerModeDigestV3(f.archive) || d.RootSHA256 != ownerModeDigestV3(f.proof.Root) || d.GrantSHA256 != ownerModeDigestV3(f.proof.Grant) || d.WindowSHA256 != ownerModeDigestV3(f.proof.RegistryWindow) || d.ExpiresMillis != 1700000003000 {
		t.Fatal("exact same-world proof composition failed", e)
	}
	// Tests inspect ownership internally only. Public access is commitments,
	// not proof bytes, native proof, standing lease, or a dispatch interface.
	f.c16[0] ^= 1
	f.outer[0] ^= 1
	f.proof.Root[0] ^= 1
	f.proof.Native.CheckpointBytes[0] ^= 1
	got, ok := v.commitmentsAt(f.now)
	if !ok || got != d || ownerModeDigestV3(v.registry.raw) != d.C16SHA256 || ownerModeDigestV3(v.native.Originals().Root) != d.RootSHA256 || ownerModeDigestV3(v.native.NativeArchive()) != d.NativeArchiveSHA256 {
		t.Fatal("original input ownership not retained")
	}
	if _, ok = v.commitmentsAt(f.now - 1); ok {
		t.Fatal("clock rewind returned current commitments")
	}
	if _, ok = v.commitmentsAt(d.ExpiresMillis); ok {
		t.Fatal("expired candidate returned current commitments")
	}
	if _, ok = v.Commitments(); ok {
		t.Fatal("public commitment accessor backdated original")
	}
	if raw, _ := json.Marshal(v); !bytes.Equal(raw, []byte("{}")) || fmt.Sprintf("%#v", v) != "private BI2X V8 composed original operator input" {
		t.Fatal("private original serialized or formatted")
	}
	f = bi2xC16CompositionPairedFixtureV1(t)
	if live, e := ComposeBI2XFeeBotC16CandidateV1(f.pins, f.c16, f.outer, f.proof); e == nil {
		t.Fatal("public verifier backdated old signed grant", live.commitments.ExpiresMillis)
	}
}

// These are the exact deterministic repository test keys, never actual
// keys. Confirm each public key against the existing synthetic fixture
// before constructing a separately valid changed-world native input.
func bi2xC16CompositionSyntheticKeyV1(t *testing.T, n byte, pin OwnerFeeSignerPinV1) ed25519.PrivateKey {
	t.Helper()
	p, k := v8FixtureSigner(n, pin.Ref)
	if !bi2xC16SamePinV1(p, pin) {
		t.Fatal("expected repository synthetic fixture pin differs")
	}
	return k
}
func (f *bi2xC16CompositionFixtureV1) resign(t *testing.T, change func(*BI2XFeeBotRootV1, *BI2XFeeBotOpenGrantV1, *BI2XFeeBotRegistryWindowV1)) {
	t.Helper()
	var r BI2XFeeBotRootV1
	var g BI2XFeeBotOpenGrantV1
	var w BI2XFeeBotRegistryWindowV1
	if json.Unmarshal(f.proof.Root, &r) != nil || json.Unmarshal(f.proof.Grant, &g) != nil || json.Unmarshal(f.proof.RegistryWindow, &w) != nil {
		t.Fatal("bad original fixture")
	}
	change(&r, &g, &w)
	p := &f.pins.Native
	f.proof.Root = feeRecoveryTestRawV5(t, r)
	f.proof.RootSignature = v8FixtureSign(bi2xC16CompositionSyntheticKeyV1(t, 41, p.RootSigner), BI2XFeeBotRootDomainV1, f.proof.Root)
	p.RootSHA256 = ownerModeDigestV3(f.proof.Root)
	g.RootSHA256, w.RootSHA256 = p.RootSHA256, p.RootSHA256
	f.proof.RegistryWindow = feeRecoveryTestRawV5(t, w)
	f.proof.RegistrySignature = v8FixtureSign(bi2xC16CompositionSyntheticKeyV1(t, 43, p.RegistryIssuer), BI2XFeeBotWindowDomainV1, f.proof.RegistryWindow)
	p.RegistryWindowSHA256 = ownerModeDigestV3(f.proof.RegistryWindow)
	g.RegistryWindowSHA256 = p.RegistryWindowSHA256
	g.RegistryWindowSignatureSHA256 = ownerModeDigestV3(f.proof.RegistrySignature)
	f.proof.Grant = feeRecoveryTestRawV5(t, g)
	f.proof.GrantSignature = v8FixtureSign(bi2xC16CompositionSyntheticKeyV1(t, 42, p.GrantIssuer), BI2XFeeBotGrantDomainV1, f.proof.Grant)
	p.GrantSHA256 = ownerModeDigestV3(f.proof.Grant)
}
func TestBI2XFeeBotC16CompositionRejectsIndependentlySignedDifferentWorldV1(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(*testing.T, *bi2xC16CompositionFixtureV1)
	}{
		{"genuine-other-root-funding-original", func(t *testing.T, f *bi2xC16CompositionFixtureV1) {
			f.resign(t, func(r *BI2XFeeBotRootV1, _ *BI2XFeeBotOpenGrantV1, _ *BI2XFeeBotRegistryWindowV1) {
				r.FundingEvidenceRef = "other-independent-synthetic-funding"
			})
		}},
		{"genuine-other-durable-claim", func(t *testing.T, f *bi2xC16CompositionFixtureV1) {
			f.resign(t, func(_ *BI2XFeeBotRootV1, g *BI2XFeeBotOpenGrantV1, w *BI2XFeeBotRegistryWindowV1) {
				g.DurableChildClaimSHA256 = ownerModeDigestV3([]byte("other-independent-claim"))
				w.DurableChildClaimSHA256 = g.DurableChildClaimSHA256
			})
		}},
		{"genuine-other-registry-read", func(t *testing.T, f *bi2xC16CompositionFixtureV1) {
			f.resign(t, func(_ *BI2XFeeBotRootV1, _ *BI2XFeeBotOpenGrantV1, w *BI2XFeeBotRegistryWindowV1) {
				w.ReadProofSHA256 = ownerModeDigestV3([]byte("other-independently-reviewed-read"))
			})
		}},
		{"genuine-same-head-different-checkpoint-original", func(t *testing.T, f *bi2xC16CompositionFixtureV1) {
			var cp BI2XFeeCheckpointV8
			if json.Unmarshal(f.proof.Native.CheckpointBytes, &cp) != nil {
				t.Fatal("missing CP")
			}
			cp.ObservedUnix--
			f.proof.Native.CheckpointBytes = feeRecoveryTestRawV5(t, cp)
			f.proof.Native.CheckpointSignature = v8FixtureSign(bi2xC16CompositionSyntheticKeyV1(t, 24, f.pins.Native.Native.Checkpoint), BI2XFeeCheckpointDomainV8, f.proof.Native.CheckpointBytes)
			native, e := VerifyBI2XFeeNativeProofV8(f.outer, f.proof.Native, f.pins.Native.Native, f.pins.Registry.WriterLeaseSHA256, "OPEN", f.now)
			if e != nil {
				t.Fatal("independently signed changed CP must still match its own native proof", e)
			}
			f.resign(t, func(_ *BI2XFeeBotRootV1, g *BI2XFeeBotOpenGrantV1, w *BI2XFeeBotRegistryWindowV1) {
				g.CheckpointManifestSHA256 = ownerModeDigestV3(f.proof.Native.CheckpointBytes)
				w.CheckpointManifestSHA256 = g.CheckpointManifestSHA256
				g.CheckpointSignatureSHA256 = ownerModeDigestV3(f.proof.Native.CheckpointSignature)
				g.NativeProofSHA256 = ownerModeDigestV3(native)
			})
		}},
		{"newer-observed-C16-compared-to-earlier-window", func(t *testing.T, f *bi2xC16CompositionFixtureV1) {
			var v BI2XRegistryCurrentNativeOriginalV1
			_ = json.Unmarshal(f.c16, &v)
			v.ObservedUnix++
			f.c16 = feeRecoveryTestRawV5(t, v)
			f.now += 1000
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := bi2xC16CompositionPairedFixtureV1(t)
			tt.change(t, &f)
			if _, e := verifyBI2XFeeBotC16PreissueAtV1(f.pins.Registry, f.c16, f.outer, f.now); e != nil {
				t.Fatal("unchanged signed C16 or later bounded observation must be valid separately", e)
			}
			if _, e := VerifyBI2XFeeBotRetainedOpenV1(f.outer, f.proof, f.pins.Native, f.pins.Registry.WriterLeaseSHA256, f.now); e != nil {
				t.Fatal("altered/re-signed A proof must be valid separately", e)
			}
			got, e := composeBI2XFeeBotC16CandidateAtV1(f.pins, f.c16, f.outer, f.proof, f.now)
			if _, ok := got.commitmentsAt(f.now); e == nil || ok {
				t.Fatal("different valid worlds combined")
			}
		})
	}
}

func TestBI2XFeeBotC16CompositionExpiryAndRoleRefusalV1(t *testing.T) {
	f := bi2xC16CompositionPairedFixtureV1(t)
	f.resign(t, func(_ *BI2XFeeBotRootV1, g *BI2XFeeBotOpenGrantV1, w *BI2XFeeBotRegistryWindowV1) {
		g.ExpiresUnix--
		w.ExpiresUnix--
	})
	v, e := composeBI2XFeeBotC16CandidateAtV1(f.pins, f.c16, f.outer, f.proof, f.now)
	if d, ok := v.commitmentsAt(f.now); e != nil || !ok || d.ExpiresMillis != 1700000002000 {
		t.Fatal("shorter independently signed horizon not respected", e)
	}
	if got, e := composeBI2XFeeBotC16CandidateAtV1(f.pins, f.c16, f.outer, f.proof, 1700000002000); e == nil {
		t.Fatal("expired shorter grant accepted", got.commitments.ExpiresMillis)
	}
	for _, tt := range []struct {
		name   string
		change func(*testing.T, *bi2xC16CompositionFixtureV1)
	}{
		{"distinct-native-reader-role", func(t *testing.T, f *bi2xC16CompositionFixtureV1) {
			f.pins.Native.Native.ReaderIssuer = f.pins.Registry.Claim
		}},
		{"distinct-native-owner-key", func(t *testing.T, f *bi2xC16CompositionFixtureV1) {
			for k := range f.pins.Native.Native.Owners {
				f.pins.Native.Native.Owners[k] = f.pins.Registry.Claim
				break
			}
		}},
		{"reintroduced-unused-native-clearing", func(t *testing.T, f *bi2xC16CompositionFixtureV1) {
			f.pins.Native.Native.Clearing = f.pins.Registry.Clearing
		}},
		{"reintroduced-unused-native-match", func(t *testing.T, f *bi2xC16CompositionFixtureV1) {
			f.pins.Native.Native.Match = f.pins.Registry.NativeMatch
		}},
		{"partial-native-unused-match-ref", func(t *testing.T, f *bi2xC16CompositionFixtureV1) {
			f.pins.Native.Native.Match.Ref = f.pins.Registry.NativeMatch.Ref
		}},
		{"C-match-alias-still-forbidden", func(t *testing.T, f *bi2xC16CompositionFixtureV1) {
			f.pins.Registry.NativeMatch = f.pins.Registry.NativePolicy
		}},
		{"C-clearing-alias-still-forbidden", func(t *testing.T, f *bi2xC16CompositionFixtureV1) {
			for k := range f.pins.Registry.Clearing {
				f.pins.Registry.Clearing[k] = f.pins.Registry.RootSigner
				break
			}
		}},
		{"changed-writer-lease-hash", func(t *testing.T, f *bi2xC16CompositionFixtureV1) {
			f.pins.Registry.WriterLeaseSHA256 = ownerModeDigestV3([]byte("other-writer-lease"))
		}},
		{"expired-native-original", func(t *testing.T, f *bi2xC16CompositionFixtureV1) { f.now = 1700000003000 }},
		{"genuine-future-grant-time", func(t *testing.T, f *bi2xC16CompositionFixtureV1) {
			f.resign(t, func(_ *BI2XFeeBotRootV1, g *BI2XFeeBotOpenGrantV1, w *BI2XFeeBotRegistryWindowV1) {
				g.IssuedUnix++
				w.ObservedUnix++
			})
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := bi2xC16CompositionPairedFixtureV1(t)
			tt.change(t, &f)
			got, e := composeBI2XFeeBotC16CandidateAtV1(f.pins, f.c16, f.outer, f.proof, f.now)
			if _, ok := got.commitmentsAt(f.now); e == nil || ok {
				t.Fatal("invalid role/time accepted")
			}
		})
	}
}
