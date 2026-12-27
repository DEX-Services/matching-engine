package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"testing"
)

// Independently verified historical V5 current fixture, followed by new
// synthetic command-bound wire originals and a deterministic test-only
// preadmission signer. This verifies the mirror's wire contract only. The
// changed inner command hashes are not asserted to be covered by the old
// outer/registry/grant/binding signatures or native admission.
func stockFeeBotMirrorPreadmissionFixtureV5(t *testing.T) (StockFeeBotPreadmissionPinsV5, StockFeeBotPreadmissionCommitmentsV5, []byte, []byte, StockFeeBotPreadmissionApprovalV5, ed25519.PrivateKey) {
	t.Helper()
	registryPins, m, currentRaw, outer := stockFeeBotCurrentRegistryFixtureV5(t)
	r := m.R
	registry, err := VerifyStockFeeBotCurrentRegistryOriginalV5(registryPins, currentRaw, r.DispatchOriginal, 110)
	if err != nil {
		t.Fatal("existing exact signed current fixture", err)
	}
	_, _, _, scopeBytes, until, claimSHA, ok := registry.OriginalCommitments()
	if !ok || until <= 110 || claimSHA != m.A.Original.DurableChildClaimSHA256 {
		t.Fatal("actual prior child claim missing")
	}
	binding, err := VerifyStockFeeBotOpenBindingV5(m.Pin.Binding, r.DispatchOriginal, r.GrantOriginal, r.GrantSignature, r.BindingOriginal, r.BindingSignature, 110)
	if err != nil {
		t.Fatal("existing exact grant and binding", err)
	}
	g, _, gs, bs, ok := binding.Manifest()
	if !ok || g.Bytes != scopeBytes {
		t.Fatal("matched old scope commitments")
	}
	plan, err := DecodeOwnerModePlanV3(outer.InnerPlan)
	if err != nil || plan.Reserve == nil || plan.Remainder == nil || len(plan.Fills) != 1 {
		t.Fatalf("expected actual MARKET IOC shape: %v", err)
	}
	originals := make([]StockFeeBotPreadmissionEffectOriginalV5, 0, len(plan.Fills)+2)
	bind := func(kind string, e *OwnerModeEffectV3, f OwnerModeFillV3, qty, px int64) {
		i := plan.Intent
		// Exact compact native V3 command format, matching canonical
		// Backend's stockFeeBotPreadmissionWireFixtureV5 test.
		cmd := []byte(fmt.Sprintf(`{"version":3,"planRef":%q,"intentSha256":%q,"effectId":%q,"kind":%q,"symbol":%q,"releaseRef":%q,"releaseEpoch":%d,"writerGeneration":%d,"orderId":%q,"ownerId":%q,"makerOrderId":%q,"makerOwnerId":%q,"makerVersion":%d,"tradeId":%q,"evidenceId":%q,"qtyRaw":%d,"priceRaw":%d}`,
			plan.PlanRef, plan.IntentSHA256, e.EffectID, kind, i.Symbol, i.ReleaseRef, i.ReleaseEpoch, plan.WriterGeneration, i.OrderID, i.OwnerID, f.MakerOrderID, f.MakerOwnerID, f.MakerOrderVersion, f.TradeID, f.EvidenceID, qty, px))
		e.CommandSHA256 = ownerModeDigestV3(cmd)
		maker := ""
		if kind == "execute" {
			maker = "native-independent-synthetic-maker-consent"
		}
		originals = append(originals, StockFeeBotPreadmissionEffectOriginalV5{Kind: kind, EffectID: e.EffectID, CommandOriginal: cmd, EffectEvidenceRef: "synthetic-effect-approval-" + kind, MakerConsentRef: maker})
	}
	bind("reserve", plan.Reserve, OwnerModeFillV3{}, plan.Intent.QtyRaw, plan.Intent.MaxPriceRaw)
	for n := range plan.Fills {
		f := &plan.Fills[n]
		bind("execute", &f.Effect, *f, f.QtyRaw, f.PriceRaw)
	}
	bind("cancel", plan.Remainder, OwnerModeFillV3{}, plan.Intent.QtyRaw-plan.MatchableQtyRaw, 0)
	ir, er := feeRecoveryTestRawV5(t, plan), feeRecoveryTestRawV5(t, originals)
	if _, e := DecodeOwnerModePlanV3(ir); e != nil {
		t.Fatal("exact command-bound synthetic inner plan", e)
	}
	// Only the separately tested wire fixture's expected inner commitment
	// changes. A full execution composition must independently re-bind and
	// sign the entire current candidate before accepting any such new plan.
	g.Bytes.InnerPlanSHA256 = ownerModeDigestV3(ir)
	k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{231}, 32))
	pk := k.Public().(ed25519.PublicKey)
	pin := StockFeeBotPreadmissionPinsV5{Signer: OwnerFeeSignerPinV1{Ref: "independent-synthetic-fee-bot-preadmitter", Key: pk}, ApprovalRef: "independent-synthetic-v5-intake", AllStockHeadsSHA256: ownerModeDigestV3([]byte("synthetic-physical-nine-heads")), PreDispatch: m.A.Original.PreDispatch, ApprovedUntilUnix: min(g.ExpiresUnix, until)}
	c := StockFeeBotPreadmissionCommitmentsV5{Scope: r.Scope, Bytes: g.Bytes, GrantEvidenceSHA256: gs, BindingEvidenceSHA256: bs,
		EnrollmentSignatureSHA256: ownerModeDigestV3([]byte("synthetic-verified-enrollment-signature")), DurableChildClaimSHA256: ownerModeDigestV3([]byte("synthetic-verified-claim")),
		AuthorityRosterSHA256: ownerModeDigestV3([]byte("synthetic-verified-role-roster")), NotBeforeUnix: 110, ExpiresUnix: pin.ApprovedUntilUnix}
	a := StockFeeBotPreadmissionApprovalV5{Version: 5, Kind: stockFeeBotPreadmissionKindV5, Lane: OwnerFeeLaneV1, CustodyLane: "STOCK_NINE", WriterRole: StockFeeBotPreadmissionWriterRoleV5,
		NativeActorRole: StockFeeBotNativeExecutorRoleV5, ApprovalRef: pin.ApprovalRef, Nonce: "one-synthetic-v5-action", SignerRef: pin.Signer.Ref, SignerKeySHA256: ownerModeDigestV3(pk), PlanRef: plan.PlanRef,
		Scope: c.Scope, Bytes: c.Bytes, GrantEvidenceSHA256: gs, BindingEvidenceSHA256: bs, EnrollmentSignatureSHA256: c.EnrollmentSignatureSHA256, DurableChildClaimSHA256: c.DurableChildClaimSHA256,
		AuthorityRosterSHA256: c.AuthorityRosterSHA256, RecipientAdmissionRef: "independent-synthetic-v5-recipient-approval", EffectsSHA256: ownerModeDigestV3(er), AllStockHeadsSHA256: pin.AllStockHeadsSHA256,
		PreDispatch: pin.PreDispatch, OwnerEvidenceRef: "independent-synthetic-v5-owner-evidence", ObservedUnix: 110, ExpiresUnix: c.ExpiresUnix}
	return pin, c, ir, er, a, k
}

func stockFeeBotMirrorSignPreadmissionV5(t *testing.T, a StockFeeBotPreadmissionApprovalV5, k ed25519.PrivateKey) ([]byte, []byte) {
	t.Helper()
	raw := feeRecoveryTestRawV5(t, a)
	return raw, ed25519.Sign(k, append([]byte(StockFeeBotPreadmissionDomainV5), raw...))
}

func TestStockFeeBotPreadmissionMirrorSignedOriginalsV5(t *testing.T) {
	p, c, plan, effects, a, k := stockFeeBotMirrorPreadmissionFixtureV5(t)
	raw, sig := stockFeeBotMirrorSignPreadmissionV5(t, a, k)
	v, e := VerifyStockFeeBotPreadmissionApprovalV5(p, c, plan, effects, raw, sig, 110)
	got, retained, ok := v.OriginalEffects()
	if e != nil || !ok || got != a || !bytes.Equal(retained, effects) {
		t.Fatal("exact independently signed wire fixture rejected", e)
	}
	retained[0] ^= 1
	_, still, _ := v.OriginalEffects()
	if !bytes.Equal(still, effects) {
		t.Fatal("owned effect original aliased")
	}
	t.Logf("canonical signed synthetic wire approval %s, exact command-bound inner %s, effects %s", ownerModeDigestV3(raw), ownerModeDigestV3(plan), ownerModeDigestV3(effects))
	for _, tc := range []struct {
		name   string
		mutate func(*StockFeeBotPreadmissionApprovalV5, *StockFeeBotPreadmissionPinsV5, *[]byte)
	}{
		{"owner-actor", func(a *StockFeeBotPreadmissionApprovalV5, p *StockFeeBotPreadmissionPinsV5, _ *[]byte) {
			a.NativeActorRole = "bitdx_futures_v3_fee_atomic_executor"
		}},
		{"wrong-role", func(a *StockFeeBotPreadmissionApprovalV5, p *StockFeeBotPreadmissionPinsV5, _ *[]byte) {
			a.WriterRole = StockFeeBotNativeExecutorRoleV5
		}},
		{"signer-role-alias", func(a *StockFeeBotPreadmissionApprovalV5, p *StockFeeBotPreadmissionPinsV5, _ *[]byte) {
			a.SignerRef = a.NativeActorRole
			p.Signer.Ref = a.SignerRef
		}},
		{"other-lane", func(a *StockFeeBotPreadmissionApprovalV5, p *StockFeeBotPreadmissionPinsV5, _ *[]byte) {
			a.CustodyLane = "BI2X_ONLY"
		}},
		{"foreign-claim", func(a *StockFeeBotPreadmissionApprovalV5, p *StockFeeBotPreadmissionPinsV5, _ *[]byte) {
			a.DurableChildClaimSHA256 = ownerModeDigestV3([]byte("foreign"))
		}},
		{"changed-signed-head", func(a *StockFeeBotPreadmissionApprovalV5, p *StockFeeBotPreadmissionPinsV5, _ *[]byte) {
			a.AllStockHeadsSHA256 = ownerModeDigestV3([]byte("wrong"))
		}},
		{"changed-native-order", func(a *StockFeeBotPreadmissionApprovalV5, p *StockFeeBotPreadmissionPinsV5, _ *[]byte) {
			a.Scope.OrderID = "other-order"
		}},
		{"observed-before-proof", func(a *StockFeeBotPreadmissionApprovalV5, p *StockFeeBotPreadmissionPinsV5, _ *[]byte) {
			a.ObservedUnix--
		}},
		{"overlong-expiry", func(a *StockFeeBotPreadmissionApprovalV5, p *StockFeeBotPreadmissionPinsV5, _ *[]byte) {
			a.ExpiresUnix++
			p.ApprovedUntilUnix++
		}},
		{"missing-maker-consent", func(a *StockFeeBotPreadmissionApprovalV5, p *StockFeeBotPreadmissionPinsV5, e *[]byte) {
			var x []StockFeeBotPreadmissionEffectOriginalV5
			_ = json.Unmarshal(*e, &x)
			x[1].MakerConsentRef = ""
			*e = feeRecoveryTestRawV5(t, x)
			a.EffectsSHA256 = ownerModeDigestV3(*e)
		}},
		{"changed-command-original", func(a *StockFeeBotPreadmissionApprovalV5, p *StockFeeBotPreadmissionPinsV5, e *[]byte) {
			var x []StockFeeBotPreadmissionEffectOriginalV5
			_ = json.Unmarshal(*e, &x)
			x[1].CommandOriginal = bytes.Replace(x[1].CommandOriginal, []byte(`"priceRaw":`), []byte(`"priceRaw":1`), 1)
			*e = feeRecoveryTestRawV5(t, x)
			a.EffectsSHA256 = ownerModeDigestV3(*e)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x, y, z := a, p, bytes.Clone(effects)
			tc.mutate(&x, &y, &z)
			rr, ss := stockFeeBotMirrorSignPreadmissionV5(t, x, k)
			if got, err := VerifyStockFeeBotPreadmissionApprovalV5(y, c, plan, z, rr, ss, 110); err == nil {
				_, _, valid := got.OriginalEffects()
				t.Fatalf("altered evidence accepted %v", valid)
			}
		})
	}
	bad := bytes.Clone(sig)
	bad[0] ^= 1
	if _, e := VerifyStockFeeBotPreadmissionApprovalV5(p, c, plan, effects, raw, bad, 110); e == nil {
		t.Fatal("changed signature accepted")
	}
	if _, e := VerifyStockFeeBotPreadmissionApprovalV5(p, c, plan, effects, raw, sig, a.ExpiresUnix); e == nil {
		t.Fatal("expired approval accepted")
	}
}
