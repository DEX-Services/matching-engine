package futuresv2wallet

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"testing"
)

// The exact checked-in Backend/C paired artifact contains original signed
// before-attempt registry rows, dispatch, checkpoint and recipient proof.
// Test current replay at its original synthetic clock, not at the later
// archive review clock. No native write, broker, or authority is simulated.
func stockFeeBotCurrentRegistryFixtureV5(t *testing.T) (StockFeeBotCurrentRegistryPinsV5, stockFeeBotOriginalProofMaterialV5, []byte, OwnerFeePlanV1) {
	t.Helper()
	m := makeStockFeeBotOriginalProofMaterialV5(t)
	r := m.R
	var q AtomicFeeV5CurrentOpenRequest
	if !ownerModeDecodeV3(r.DispatchOriginal, &q, 2<<20) {
		t.Fatal("exact original dispatch missing")
	}
	proof, err := VerifyOwnerFeeCurrentRecipientProofV1(q.Plan, q.CurrentRecipientProof, q.CurrentRecipientSignature, m.Pin.Enrollment.CurrentRecipient, r.Scope.Head.LeaseSHA256, 110)
	if err != nil {
		t.Fatal("exact signed recipient proof", err)
	}
	p, err := proof.Plan()
	if err != nil {
		t.Fatal(err)
	}
	i, err := DecodeOwnerModePlanV3(p.InnerPlan)
	if err != nil || len(i.Fills) == 0 {
		t.Fatal("exact original inner fill proof missing", err)
	}
	pins := StockFeeBotCurrentRegistryPinsV5{Scope: r.Scope, Enrollment: m.Pin.Enrollment, Registry: m.Pin.Registry}
	// Match the independent public key in A's current-only synthetic capsule;
	// the old archive reviewer's separate key is not used here.
	publicationKey, err := base64.StdEncoding.DecodeString("7TI0snbUztpX1ZutFPuvWnc8DzGMmZ3jpg1TxaWzTAU=")
	if err != nil {
		t.Fatal(err)
	}
	pins.Enrollment.Publication = OwnerFeeSignerPinV1{Ref: "independent-synthetic-current-publication", Key: publicationKey}
	pins.Enrollment.Makers = make([]OwnerFeeSignerPinV1, 0, len(i.Fills))
	for _, f := range i.Fills {
		pins.Enrollment.Makers = append(pins.Enrollment.Makers, m.Pin.NativeOwners[f.MakerOwnerID])
	}
	raw, err := json.Marshal(map[string]any{"version": 1, "kind": stockFeeBotCurrentRegistryKindV5, "lane": OwnerFeeLaneV1, "custodyLane": "STOCK_NINE",
		"rootSha256": r.Scope.Root.RootSHA256, "registryReaderApprovalRef": r.Scope.RegistryReaderApprovalRef, "registrySnapshotOriginal": r.RegistrySnapshotOriginal,
		"registryReadProof": r.RegistryReadOriginal, "registryReadSignature": r.RegistryReadSignature})
	// Golden bytes independently captured from A's actual portable current
	// synthetic public capsule (current proof, not later archived review).
	if err != nil || ownerModeDigestV3(raw) != "3fc4f29466a799007d01b58b12dcbe4a9465cfbf3c653d78844fd2b1556014fc" ||
		ownerModeDigestV3(r.DispatchOriginal) != "17d95a385605160fc8c84ff8c549eaca550fcbfff47a4ed365154c5fc00d6920" {
		t.Fatal("exact A current public original differs", err)
	}
	return pins, m, raw, p
}

func TestStockFeeBotCurrentRegistryOriginalPairedV5(t *testing.T) {
	pins, f, raw, p := stockFeeBotCurrentRegistryFixtureV5(t)
	now := int64(110) // actual fixture decision, before any terminal review
	r := f.R
	got, e := VerifyStockFeeBotCurrentRegistryOriginalV5(pins, raw, r.DispatchOriginal, now)
	read, sig, snapshot, commitments, expires, claim, ok := got.OriginalCommitments()
	var q AtomicFeeV5CurrentOpenRequest
	if json.Unmarshal(r.DispatchOriginal, &q) != nil || e != nil || !ok || commitments != StockFeeBotOpeningBytesV5(r.DispatchOriginal, q, p) ||
		expires != r.Scope.RegistryReadExpiresUnix || expires <= now || claim != f.A.Original.DurableChildClaimSHA256 ||
		!bytes.Equal(read, r.RegistryReadOriginal) || !bytes.Equal(sig, r.RegistryReadSignature) || !bytes.Equal(snapshot, r.RegistrySnapshotOriginal) {
		t.Fatal("signed current C original not retained exactly", e)
	}
	// C's registry claims expire at 120, while the full A native candidate
	// expires earlier at 114. The C-only fact is still readable at 114 and
	// never implies live admission after the separate candidate horizon.
	if _, e := VerifyStockFeeBotCurrentRegistryOriginalV5(pins, raw, r.DispatchOriginal, 114); e != nil {
		t.Fatal("C original itself no longer readable at distinct actor horizon", e)
	}
	read[0] ^= 1
	sig[0] ^= 1
	snapshot[0] ^= 1
	read, sig, snapshot, _, _, _, ok = got.OriginalCommitments()
	if !ok || !bytes.Equal(read, r.RegistryReadOriginal) || !bytes.Equal(sig, r.RegistryReadSignature) || !bytes.Equal(snapshot, r.RegistrySnapshotOriginal) {
		t.Fatal("returned current original aliases verified evidence")
	}
	for _, tt := range []struct {
		name   string
		change func(*StockFeeBotCurrentRegistryPinsV5, *stockFeeBotCurrentRegistryOriginalV5, *AtomicFeeV5CurrentOpenRequest, *int64)
	}{
		{"expired-registry", func(p *StockFeeBotCurrentRegistryPinsV5, _ *stockFeeBotCurrentRegistryOriginalV5, _ *AtomicFeeV5CurrentOpenRequest, now *int64) {
			*now = p.Scope.RegistryReadExpiresUnix
		}},
		{"before-admission", func(_ *StockFeeBotCurrentRegistryPinsV5, _ *stockFeeBotCurrentRegistryOriginalV5, _ *AtomicFeeV5CurrentOpenRequest, now *int64) {
			*now = 1
		}},
		{"wrong-root", func(_ *StockFeeBotCurrentRegistryPinsV5, v *stockFeeBotCurrentRegistryOriginalV5, _ *AtomicFeeV5CurrentOpenRequest, _ *int64) {
			v.RootSHA256 = ownerModeDigestV3([]byte("different-root"))
		}},
		{"wrong-lane", func(_ *StockFeeBotCurrentRegistryPinsV5, v *stockFeeBotCurrentRegistryOriginalV5, _ *AtomicFeeV5CurrentOpenRequest, _ *int64) {
			v.CustodyLane = "BI2X"
		}},
		{"altered-claim-roster", func(_ *StockFeeBotCurrentRegistryPinsV5, v *stockFeeBotCurrentRegistryOriginalV5, _ *AtomicFeeV5CurrentOpenRequest, _ *int64) {
			v.RegistrySnapshotOriginal[12] ^= 1
		}},
		{"altered-reader-signature", func(_ *StockFeeBotCurrentRegistryPinsV5, v *stockFeeBotCurrentRegistryOriginalV5, _ *AtomicFeeV5CurrentOpenRequest, _ *int64) {
			v.RegistryReadSignature[0] ^= 1
		}},
		{"reader-valid-key-not-claim-issuer", func(p *StockFeeBotCurrentRegistryPinsV5, _ *stockFeeBotCurrentRegistryOriginalV5, _ *AtomicFeeV5CurrentOpenRequest, _ *int64) {
			p.Registry.Claim = p.Enrollment.RegistryReader
		}},
		{"writer-is-claim-issuer", func(p *StockFeeBotCurrentRegistryPinsV5, _ *stockFeeBotCurrentRegistryOriginalV5, _ *AtomicFeeV5CurrentOpenRequest, _ *int64) {
			p.Registry.Claim.Ref = p.Scope.Head.WriterID
		}},
		{"wrong-current-head", func(p *StockFeeBotCurrentRegistryPinsV5, _ *stockFeeBotCurrentRegistryOriginalV5, _ *AtomicFeeV5CurrentOpenRequest, _ *int64) {
			p.Scope.Head.SourceSequence++
		}},
		{"substituted-checkpoint-signature", func(_ *StockFeeBotCurrentRegistryPinsV5, _ *stockFeeBotCurrentRegistryOriginalV5, q *AtomicFeeV5CurrentOpenRequest, _ *int64) {
			q.CheckpointSignature[0] ^= 1
		}},
		{"substituted-recipient-signature", func(_ *StockFeeBotCurrentRegistryPinsV5, _ *stockFeeBotCurrentRegistryOriginalV5, q *AtomicFeeV5CurrentOpenRequest, _ *int64) {
			q.CurrentRecipientSignature[0] ^= 1
		}},
		{"unsupported-symbol", func(_ *StockFeeBotCurrentRegistryPinsV5, _ *stockFeeBotCurrentRegistryOriginalV5, q *AtomicFeeV5CurrentOpenRequest, _ *int64) {
			q.Symbol = "BI2X-BI2XUSD"
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pp, _, rr, _ := stockFeeBotCurrentRegistryFixtureV5(t)
			var v stockFeeBotCurrentRegistryOriginalV5
			var d AtomicFeeV5CurrentOpenRequest
			if json.Unmarshal(rr, &v) != nil || json.Unmarshal(r.DispatchOriginal, &d) != nil {
				t.Fatal("invalid fixture")
			}
			clock := now
			tt.change(&pp, &v, &d, &clock)
			var baseline AtomicFeeV5CurrentOpenRequest
			if json.Unmarshal(r.DispatchOriginal, &baseline) != nil || !bytes.Equal(feeRecoveryTestRawV5(t, baseline), r.DispatchOriginal) {
				t.Fatal("unmodified dispatch raw not canonical")
			}
			rawDispatch := feeRecoveryTestRawV5(t, d)
			x, err := VerifyStockFeeBotCurrentRegistryOriginalV5(pp, feeFixtureJSONBLikeV1(t, v), rawDispatch, clock)
			if _, _, _, _, _, _, exposed := x.OriginalCommitments(); err == nil || exposed {
				t.Fatal("invalid current original provided verified commitments")
			}
		})
	}
}

func TestStockFeeBotNativeOpenTerminalCurrentComparisonV5(t *testing.T) {
	_, f, _, p := stockFeeBotCurrentRegistryFixtureV5(t)
	r := f.R
	const now int64 = 110
	binding, err := VerifyStockFeeBotOpenBindingV5(f.Pin.Binding, r.DispatchOriginal, r.GrantOriginal, r.GrantSignature, r.BindingOriginal, r.BindingSignature, now)
	if err != nil {
		t.Fatal("original binding", err)
	}
	term, ok := stockFeeBotPositiveTerminalShapeV5(r.TerminalOriginal)
	if !ok {
		t.Fatal("actual synthetic terminal missing")
	}
	actual, err := MatchStockFeeBotNativeOpenTerminalV5(r.TerminalOriginal, binding, p, term.PreDispatch, now)
	if err != nil || actual.NativeTxID != term.NativeTxID || actual.Scope != term.Scope || len(actual.ChildLots) != len(term.ChildLots) || actual.ChildPaidFeeRaw != term.ChildPaidFeeRaw {
		t.Fatal("typed terminal comparison refused", err)
	}
	for _, tt := range []struct {
		name   string
		change func(*StockFeeBotPositiveTerminalV5)
	}{
		{"wrong-actor", func(v *StockFeeBotPositiveTerminalV5) { v.ActorKind = "OWNER" }},
		{"wrong-child-risk", func(v *StockFeeBotPositiveTerminalV5) { v.ChildLots[0].RiskRaw++ }},
		{"negative-child-reserve", func(v *StockFeeBotPositiveTerminalV5) { v.ChildLots[0].FeeRaw = -1 }},
		{"overheld-child-reserve", func(v *StockFeeBotPositiveTerminalV5) { v.ChildLots[0].FeeRaw = 9223372036854775807 }},
		{"wrong-child-fee", func(v *StockFeeBotPositiveTerminalV5) { v.ChildPaidFeeRaw = "1" }},
		{"wrong-order-identity", func(v *StockFeeBotPositiveTerminalV5) { v.ChildLots[0].OrderID = "other-order" }},
		{"wrong-plan", func(v *StockFeeBotPositiveTerminalV5) { v.PlanRef = "different-plan" }},
		{"future-decision", func(v *StockFeeBotPositiveTerminalV5) { v.DecisionUnix = now + 1 }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v, ok := stockFeeBotPositiveTerminalShapeV5(r.TerminalOriginal)
			if !ok {
				t.Fatal("invalid fixture")
			}
			tt.change(&v)
			if got, err := MatchStockFeeBotNativeOpenTerminalV5(feeFixtureJSONBLikeV1(t, v), binding, p, term.PreDispatch, now); err == nil || got.NativeTxID != "" {
				t.Fatal("invalid current terminal returned as matched")
			}
		})
	}
	if _, e := MatchStockFeeBotNativeOpenTerminalV5(r.TerminalOriginal, binding, p, term.PreDispatch+1, now); e == nil {
		t.Fatal("wrong dispatch predecessor accepted")
	}
	if _, e := MatchStockFeeBotNativeOpenTerminalV5(r.TerminalOriginal, binding, p, term.PreDispatch, term.ExpiresUnix); e == nil {
		t.Fatal("expired terminal accepted as current")
	}
}
