package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func stockMixedPreadmitFixtureV1(t *testing.T, side string) (mixedIntakeFixtureV1, StockMixedPreadmissionPinsV1, StockMixedPreadmissionApprovalV1, ed25519.PrivateKey) {
	t.Helper()
	f := newMixedNativeIntakeFixtureV1(t, side)
	v, e := VerifyStockMixedIntakeV1(f.pins, f.raw, 110)
	n, ok := v.NativeInvocation(110)
	if e != nil || !ok {
		t.Fatalf("mixed fixture failed independent intake: %v", e)
	}
	s, k := v8FixtureSigner(21, "mixed-independent-preadmission-proof")
	p := StockMixedPreadmissionPinsV1{Intake: f.pins, ApprovalRef: "mixed-one-action-approval", Approver: s}
	a := StockMixedPreadmissionApprovalV1{
		Version: 1, Kind: StockMixedPreadmissionKindV1, Role: StockMixedPreadmissionRoleV1,
		ApprovalRef: p.ApprovalRef, SignerRef: s.Ref, ActionRef: n.ActionRef, EffectID: n.EffectID,
		TradeID: n.TradeID, Head: n.Head, ObservationSHA256: ownerModeDigestV3(n.ObservationOriginal),
		PlanSHA256: f.pins.PlanSHA256, ProofRosterSHA256: ownerModeDigestV3(n.ProofRosterOriginal),
		ObservedUnix: 108, ExpiresUnix: n.ApprovedUntilUnix,
	}
	return f, p, a, k
}

func stockMixedPreadmitSignV1(t *testing.T, p *StockMixedPreadmissionPinsV1, a StockMixedPreadmissionApprovalV1, k ed25519.PrivateKey) StockMixedSignedRawV1 {
	t.Helper()
	b := feeRecoveryTestRawV5(t, a)
	p.ApprovalSHA256 = ownerModeDigestV3(b)
	return StockMixedSignedRawV1{b, ed25519.Sign(k, append([]byte(StockMixedPreadmissionDomainV1), b...))}
}

func TestStockMixedPreadmissionExactCurrentOriginalV1(t *testing.T) {
	for _, side := range []string{"LONG", "SHORT"} {
		t.Run(side, func(t *testing.T) {
			f, p, a, k := stockMixedPreadmitFixtureV1(t, side)
			r := stockMixedPreadmitSignV1(t, &p, a, k)
			v, err := VerifyStockMixedPreadmissionV1(p, f.raw, r, 110)
			n, ok := v.NativeAdmission(110)
			if err != nil || !ok || n.Approval != a || !bytes.Equal(n.ApprovalRaw.Original, r.Original) ||
				!bytes.Equal(n.Intake.ObservationOriginal, f.raw.Observation) || !bytes.Equal(n.Close.Signature, f.raw.Close.Signature) ||
				!bytes.Equal(n.Absence.Original, f.raw.Absence.Original) || !bytes.Equal(n.Maker.Original, f.raw.Maker.Original) ||
				!bytes.Equal(n.Pool.Signature, f.raw.Pool.Signature) || !bytes.Equal(n.Publication.Original, f.raw.Publication.Original) ||
				!bytes.Equal(n.Plan.Original, f.raw.Plan.Original) || !bytes.Equal(n.Inventory, f.raw.Inventory) {
				t.Fatalf("exact original not established: %v", err)
			}
			r.Original[0], n.ApprovalRaw.Signature[0], n.Close.Original[0], f.raw.Pool.Original[0], f.raw.Inventory[0] = 'X', 'X', 'X', 'X', 'X'
			raw, ok := v.NativeAdmission(116)
			if !ok || raw.ApprovalRaw.Original[0] != '{' || raw.Inventory[0] != '{' || raw.Close.Original[0] != '{' ||
				raw.Pool.Original[0] != '{' || ownerModeDigestV3(raw.ApprovalRaw.Original) != p.ApprovalSHA256 ||
				!feeVerifyV1(p.Approver, StockMixedPreadmissionDomainV1, raw.ApprovalRaw.Original, raw.ApprovalRaw.Signature) {
				t.Fatal("private evidence was not owned")
			}
			for _, when := range []int64{107, 117, 150} {
				if _, ok := v.NativeAdmission(when); ok {
					t.Fatalf("outside-horizon result escaped at %d", when)
				}
			}
		})
	}
	if _, ok := (VerifiedStockMixedPreadmissionV1{}).NativeAdmission(110); ok {
		t.Fatal("zero opaque proof succeeded")
	}
}

func TestStockMixedPreadmissionRefusesSignedRoleAliasAndWrongBindingV1(t *testing.T) {
	cases := map[string]func(*mixedIntakeFixtureV1, *StockMixedPreadmissionPinsV1, *StockMixedPreadmissionApprovalV1, *ed25519.PrivateKey){
		"write-role": func(_ *mixedIntakeFixtureV1, _ *StockMixedPreadmissionPinsV1, a *StockMixedPreadmissionApprovalV1, _ *ed25519.PrivateKey) {
			a.Role = "bitdx_futures_v3_mixed_executor"
		},
		"sibling-writer-ref": func(f *mixedIntakeFixtureV1, p *StockMixedPreadmissionPinsV1, a *StockMixedPreadmissionApprovalV1, _ *ed25519.PrivateKey) {
			p.Approver.Ref = f.pins.ScopeCheckpoints[0].WriterID
			a.SignerRef = p.Approver.Ref
		},
		"checkpoint-ref": func(f *mixedIntakeFixtureV1, p *StockMixedPreadmissionPinsV1, a *StockMixedPreadmissionApprovalV1, _ *ed25519.PrivateKey) {
			p.Approver.Ref = f.pins.ScopeCheckpoints[0].CheckpointSignerRef
			a.SignerRef = p.Approver.Ref
		},
		"checkpoint-key-new-ref": func(_ *mixedIntakeFixtureV1, p *StockMixedPreadmissionPinsV1, _ *StockMixedPreadmissionApprovalV1, k *ed25519.PrivateKey) {
			*k = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
			p.Approver.Key = k.Public().(ed25519.PublicKey)
		},
		"same-maker-key-different-ref": func(f *mixedIntakeFixtureV1, p *StockMixedPreadmissionPinsV1, _ *StockMixedPreadmissionApprovalV1, k *ed25519.PrivateKey) {
			p.Approver.Key = f.pins.Maker.Key
			*k = f.makerKey
		},
		"old-source-head": func(_ *mixedIntakeFixtureV1, _ *StockMixedPreadmissionPinsV1, a *StockMixedPreadmissionApprovalV1, _ *ed25519.PrivateKey) {
			a.Head.SourceSequence--
		},
		"wrong-roster": func(_ *mixedIntakeFixtureV1, _ *StockMixedPreadmissionPinsV1, a *StockMixedPreadmissionApprovalV1, _ *ed25519.PrivateKey) {
			a.ProofRosterSHA256 = modeFixtureHashV3("a")
		},
		"wrong-action": func(_ *mixedIntakeFixtureV1, _ *StockMixedPreadmissionPinsV1, a *StockMixedPreadmissionApprovalV1, _ *ed25519.PrivateKey) {
			a.ActionRef = "mixed-other-action"
		},
		"wrong-plan": func(_ *mixedIntakeFixtureV1, _ *StockMixedPreadmissionPinsV1, a *StockMixedPreadmissionApprovalV1, _ *ed25519.PrivateKey) {
			a.PlanSHA256 = modeFixtureHashV3("b")
		},
		"older-observed": func(_ *mixedIntakeFixtureV1, _ *StockMixedPreadmissionPinsV1, a *StockMixedPreadmissionApprovalV1, _ *ed25519.PrivateKey) {
			a.ObservedUnix = 106
		},
		"overlong-horizon": func(_ *mixedIntakeFixtureV1, _ *StockMixedPreadmissionPinsV1, a *StockMixedPreadmissionApprovalV1, _ *ed25519.PrivateKey) {
			a.ExpiresUnix++
		},
		"missing-sibling-source": func(f *mixedIntakeFixtureV1, _ *StockMixedPreadmissionPinsV1, _ *StockMixedPreadmissionApprovalV1, _ *ed25519.PrivateKey) {
			f.raw.Scopes = f.raw.Scopes[1:]
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f, p, a, k := stockMixedPreadmitFixtureV1(t, "LONG")
			change(&f, &p, &a, &k)
			r := stockMixedPreadmitSignV1(t, &p, a, k)
			v, err := VerifyStockMixedPreadmissionV1(p, f.raw, r, 110)
			if _, ok := v.NativeAdmission(110); err == nil || ok {
				t.Fatal("wrong signed admission accepted")
			}
		})
	}
}

func TestStockMixedPreadmissionReservedRoleCannotBeCurrentProofIdentityV1(t *testing.T) {
	for _, attack := range []string{"signed-maker", "signed-checkpoint", "signed-sibling-writer"} {
		t.Run(attack, func(t *testing.T) {
			f, p, a, k := stockMixedPreadmitFixtureV1(t, "LONG")
			switch attack {
			case "signed-maker":
				f.pins.Maker.Ref = StockMixedPreadmissionRoleV1
				f.maker.SignerRef = StockMixedPreadmissionRoleV1
			case "signed-checkpoint":
				for i := range f.pins.ScopeCheckpoints {
					f.pins.ScopeCheckpoints[i].CheckpointSignerRef = StockMixedPreadmissionRoleV1
					f.plan.ScopePreheads[i].CheckpointSignerRef = StockMixedPreadmissionRoleV1
				}
			case "signed-sibling-writer":
				i := 0
				pin := &f.pins.ScopeCheckpoints[i]
				raw := &f.raw.Scopes[i]
				if pin.Symbol == f.pins.Book.Head.Symbol {
					t.Fatal("expected a changed sibling writer only")
				}
				var reader nativePlanPrestateReadV1
				var checkpoint NativePlanCheckpointV1
				if json.Unmarshal(raw.ReaderOriginal, &reader) != nil || json.Unmarshal(raw.CheckpointOriginal, &checkpoint) != nil {
					t.Fatal("invalid protected original fixture")
				}
				src, err := base64.StdEncoding.DecodeString(reader.SourceBytes)
				var document map[string]json.RawMessage
				if err != nil || json.Unmarshal(src, &document) != nil {
					t.Fatal("invalid physical sibling pre-source fixture")
				}
				document["writerId"] = feeRecoveryTestRawV5(t, StockMixedPreadmissionRoleV1)
				src = feeRecoveryTestRawV5(t, document)
				pin.WriterID, pin.SourceSHA256 = StockMixedPreadmissionRoleV1, ownerModeDigestV3(src)
				reader.WriterID, reader.SourceSHA256 = pin.WriterID, pin.SourceSHA256
				reader.SourceBytes = base64.StdEncoding.EncodeToString(src)
				checkpoint.WriterID, checkpoint.SourceSHA256 = pin.WriterID, pin.SourceSHA256
				raw.ReaderOriginal = feeRecoveryTestRawV5(t, reader)
				raw.CheckpointOriginal = feeRecoveryTestRawV5(t, checkpoint)
				cpKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
				raw.CheckpointSignature = ed25519.Sign(cpKey, append([]byte(nativeStockCheckpointDomainV1), raw.CheckpointOriginal...))
				h := &f.plan.ScopePreheads[i]
				h.WriterID, h.SourceSHA256 = pin.WriterID, pin.SourceSHA256
				h.CheckpointManifestSHA256 = ownerModeDigestV3(raw.CheckpointOriginal)
				h.CheckpointSignatureSHA256 = ownerModeDigestV3(raw.CheckpointSignature)
			}
			f.sign(t)
			v, e := VerifyStockMixedIntakeV1(f.pins, f.raw, 110)
			n, ok := v.NativeInvocation(110)
			if e != nil || !ok {
				t.Fatalf("fixture did not establish actual signed intake before the distinct preadmit role bound: %v", e)
			}
			p.Intake = f.pins
			a.PlanSHA256 = ownerModeDigestV3(n.PlanOriginal)
			a.ProofRosterSHA256 = ownerModeDigestV3(n.ProofRosterOriginal)
			approval := stockMixedPreadmitSignV1(t, &p, a, k)
			v2, e := VerifyStockMixedPreadmissionV1(p, f.raw, approval, 110)
			if _, ok := v2.NativeAdmission(110); e == nil || ok {
				t.Fatal("actual protected role alias escaped the private admission verifier")
			}
		})
	}
}
