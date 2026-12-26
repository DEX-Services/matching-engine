package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestBI2XFeeBotNativeArchiveV1RetainsExactVerifiedOriginals(t *testing.T) {
	for _, x := range []struct {
		name, strategy string
		positive       bool
	}{{"DCA", "futures_dca", true}, {"TWAP-zero", "futures_twap", false}} {
		t.Run(x.name, func(t *testing.T) {
			f := newBI2XBotFixtureV1(t, x.strategy, true, x.positive)
			chosen, err := VerifyBI2XFeeBotRetainedOpenV1(f.outer, f.proof, f.pins, f.lease, f.now)
			if err != nil {
				t.Fatal(err)
			}
			raw := chosen.NativeArchive()
			var a bi2xFeeBotNativeArchiveV1
			if !ownerModeDecodeV3(raw, &a, bi2xFeeBotNativeArchiveMaxV1) || a.Makers == nil || a.OuterPlanSHA256 != ownerModeDigestV3(f.outer) ||
				!bytes.Equal(a.StandingReaderOriginal, f.proof.Native.ReaderLeaseBytes) || !bytes.Equal(a.CurrentRecipientOriginal, f.proof.Native.RecipientBytes) ||
				!bytes.Equal(a.CurrentRecipientSignature, f.proof.Native.RecipientSignature) || !bytes.Equal(a.CheckpointOriginal, f.proof.Native.CheckpointBytes) ||
				!bytes.Equal(a.CheckpointSignature, f.proof.Native.CheckpointSignature) || len(a.Makers) != len(f.proof.Native.Opening.Makers) {
				t.Fatal("archive changed exact accepted originals")
			}
			receipts, ok := chosen.current.ExpiryUnix()
			if !ok || receipts <= f.now/1000 || len(chosen.Originals().Root) == 0 {
				t.Fatal("lost current opaque recipient or independent BOT evidence")
			}
			if err := verifyRetainedBI2XFeeNativeProofV1(raw, f.outer, f.native, f.pins.Native, f.lease, f.now); err != nil {
				t.Fatal(err)
			}
			raw[0] = 0
			f.proof.Native.ReaderLeaseBytes[0] = 0
			if err := verifyRetainedBI2XFeeNativeProofV1(chosen.NativeArchive(), f.outer, f.native, f.pins.Native, f.lease, f.now); err != nil {
				t.Fatal("archive did not own verification input", err)
			}
		})
	}
}

func TestBI2XFeeBotNativeArchiveV1HistoricalFixedProof(t *testing.T) {
	f := newBI2XBotFixtureV1(t, "futures_dca", true, true)
	v, err := VerifyBI2XFeeBotRetainedOpenV1(f.outer, f.proof, f.pins, f.lease, f.now)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		name string
		edit func(*bi2xFeeBotNativeArchiveV1)
	}{
		{"legacy-actor-blind-transcript-is-not-raw-proof", func(a *bi2xFeeBotNativeArchiveV1) { a.Kind = "V8" }},
		{"altered-inner-native-consent", func(a *bi2xFeeBotNativeArchiveV1) { a.Makers[0].ConsentSignature[0] ^= 1 }},
		{"altered-policy", func(a *bi2xFeeBotNativeArchiveV1) { a.PolicySignature[0] ^= 1 }},
		{"archive-does-not-supply-standing-lease", func(a *bi2xFeeBotNativeArchiveV1) { a.StandingReaderOriginal = nil }},
		{"wrong-recipient-signature", func(a *bi2xFeeBotNativeArchiveV1) { a.CurrentRecipientSignature[0] ^= 1 }},
		{"missing-raw-maker-consent", func(a *bi2xFeeBotNativeArchiveV1) { a.Makers = nil }},
		{"wrong-bot-plan", func(a *bi2xFeeBotNativeArchiveV1) { a.OuterPlanSHA256 = modeFixtureHashV3("f") }},
	} {
		t.Run(x.name, func(t *testing.T) {
			var a bi2xFeeBotNativeArchiveV1
			if !ownerModeDecodeV3(v.NativeArchive(), &a, bi2xFeeBotNativeArchiveMaxV1) {
				t.Fatal("invalid fixture")
			}
			x.edit(&a)
			raw, err := json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
			if err = verifyRetainedBI2XFeeNativeProofV1(raw, f.outer, f.native, f.pins.Native, f.lease, f.now); err == nil {
				t.Fatal("detached or altered old raw proof passed")
			}
		})
	}
	for _, tm := range []int64{f.now / 1000 * 1000, f.now + 4000} {
		if err = verifyRetainedBI2XFeeNativeProofV1(v.NativeArchive(), f.outer, f.native, f.pins.Native, f.lease, tm); err == nil {
			t.Fatal("unverified rounded or expired capture accepted")
		}
	}
	if err = verifyRetainedBI2XFeeNativeProofV1(v.NativeArchive(), f.outer, f.native, f.pins.Native, modeFixtureHashV3("f"), f.now); err == nil {
		t.Fatal("old proof reauthorized with a different writer lease")
	}
	// Native exact evidence by itself is authentic but not BOT-authorized.
	// An outer archive kind is not a signature or root/registry issuer.
	if _, err = VerifyBI2XFeeNativeProofV8(f.outer, f.proof.Native, f.pins.Native, f.lease, "OPEN", f.now); err != nil {
		t.Fatal("existing independent OWNER verifier should still pass", err)
	}
	ownerOnly := BI2XFeeBotOpenProofV1{Native: f.proof.Native}
	if v, e := VerifyBI2XFeeBotRetainedOpenV1(f.outer, ownerOnly, f.pins, f.lease, f.now); e == nil || len(v.NativeArchive()) != 0 {
		t.Fatal("owner-only native proof produced BOT archive candidate")
	}
}
