package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

// Exact existing current-scope signed plan, registry and binding proof.
// The publication authorization is independently signed with a public
// deterministic test-only principal; no actual publication grant or
// native approval was issued in this wire mirror test.
func stockFeeBotMirrorPublicationFixtureV5(t *testing.T) (StockFeeBotPublicationApprovalPinsV5, StockFeeBotPublicationApprovalV5, ed25519.PrivateKey) {
	t.Helper()
	registryPins, m, currentRaw, outer := stockFeeBotCurrentRegistryFixtureV5(t)
	r := m.R
	registry, err := VerifyStockFeeBotCurrentRegistryOriginalV5(registryPins, currentRaw, r.DispatchOriginal, 110)
	if err != nil {
		t.Fatal("exact prior current proof", err)
	}
	_, _, _, commits, until, _, ok := registry.OriginalCommitments()
	if !ok {
		t.Fatal("current proof originals")
	}
	binding, err := VerifyStockFeeBotOpenBindingV5(m.Pin.Binding, r.DispatchOriginal, r.GrantOriginal, r.GrantSignature, r.BindingOriginal, r.BindingSignature, 110)
	if err != nil {
		t.Fatal("exact old grant and binding", err)
	}
	g, _, gs, bs, ok := binding.Manifest()
	if !ok || commits != g.Bytes {
		t.Fatal("actual old signed candidate commitments")
	}
	i, e := DecodeOwnerModePlanV3(outer.InnerPlan)
	if e != nil {
		t.Fatal(e)
	}
	k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{212}, 32))
	q := registryPins.Enrollment
	if !bytes.Equal(k.Public().(ed25519.PublicKey), q.Publication.Key) {
		t.Fatal("known current fixture publication signer differs")
	}
	others := []OwnerFeeSignerPinV1{q.Enrollment, q.RegistryReader, q.Grant, q.Binding, q.Owner, q.Policy, q.CurrentRecipient, q.Checkpoint,
		registryPins.Registry.Inception, registryPins.Registry.Physical, registryPins.Registry.Child, registryPins.Registry.Claim}
	others = append(others, q.Makers...)
	p := StockFeeBotPublicationApprovalPinsV5{
		Signer: q.Publication, OtherSigners: others, Head: r.Scope.Head, WorkerID: r.Scope.WorkerID, PlanRef: i.PlanRef,
		PreadmissionSHA256: ownerModeDigestV3([]byte("synthetic prior native proof-only admission")), GrantSHA256: ownerModeDigestV3([]byte("synthetic independently pinned exact current native grant")),
		OuterPlanSHA256: g.Bytes.OuterPlanSHA256, GrantEvidenceSHA256: gs, BindingEvidenceSHA256: bs, Destination: "bitdx.stock.synthetic.publication", PriorDispatch: m.A.Original.PreDispatch, GrantEpoch: 7, NotBeforeUnix: 110, ApprovedUntilUnix: min(until, g.ExpiresUnix),
	}
	a := StockFeeBotPublicationApprovalV5{Version: 5, Kind: "STOCK_FEE_V5_BOT_PUBLICATION_APPROVAL", Lane: OwnerFeeLaneV1, CustodyLane: "STOCK_NINE", ActorKind: "STOCK_FEE_V5_BOT", ReaderRole: StockFeeBotPublicationRoleV5,
		PlanRef: p.PlanRef, ReleaseRef: p.Head.ReleaseRef, ReleaseEpoch: p.Head.ReleaseEpoch, Symbol: p.Head.Symbol, OuterPlanSHA256: p.OuterPlanSHA256, GrantEvidenceSHA256: p.GrantEvidenceSHA256, BindingEvidenceSHA256: p.BindingEvidenceSHA256,
		PriorDispatch: p.PriorDispatch, Destination: p.Destination, GrantEpoch: p.GrantEpoch, SignerRef: p.Signer.Ref, SignerKeySHA256: ownerModeDigestV3(p.Signer.Key), ObservedUnix: 110, ExpiresUnix: p.ApprovedUntilUnix}
	return p, a, k
}
func stockFeeBotMirrorSignPublicationV5(t *testing.T, a StockFeeBotPublicationApprovalV5, k ed25519.PrivateKey) ([]byte, []byte) {
	t.Helper()
	raw := feeRecoveryTestRawV5(t, a)
	return raw, ed25519.Sign(k, append([]byte(StockFeeBotPublicationApprovalDomainV5), raw...))
}
func TestStockFeeBotPublicationApprovalMirrorExactSignedOriginalV5(t *testing.T) {
	p, a, k := stockFeeBotMirrorPublicationFixtureV5(t)
	raw, sig := stockFeeBotMirrorSignPublicationV5(t, a, k)
	p.PublicationSHA256 = ownerModeDigestV3(raw)
	v, e := VerifyStockFeeBotPublicationApprovalV5(p, raw, sig, 110)
	got, original, signature, ok := v.Original()
	if e != nil || !ok || got != a || !bytes.Equal(raw, original) || !bytes.Equal(sig, signature) {
		t.Fatal("exact signed publication wire fixture rejected", e)
	}
	original[0] ^= 1
	signature[0] ^= 1
	_, o, s, _ := v.Original()
	if !bytes.Equal(o, raw) || !bytes.Equal(s, sig) {
		t.Fatal("verified originals not owned")
	}
	t.Logf("canonical synthetic publication approval %s", ownerModeDigestV3(raw))
	for _, tc := range []struct {
		name   string
		mutate func(*StockFeeBotPublicationApprovalV5, *StockFeeBotPublicationApprovalPinsV5)
	}{
		{"other-destination", func(a *StockFeeBotPublicationApprovalV5, _ *StockFeeBotPublicationApprovalPinsV5) {
			a.Destination = "elsewhere"
		}},
		{"grant-epoch", func(a *StockFeeBotPublicationApprovalV5, _ *StockFeeBotPublicationApprovalPinsV5) { a.GrantEpoch++ }},
		{"dispatch", func(a *StockFeeBotPublicationApprovalV5, _ *StockFeeBotPublicationApprovalPinsV5) { a.PriorDispatch++ }},
		{"wrong-plan", func(a *StockFeeBotPublicationApprovalV5, _ *StockFeeBotPublicationApprovalPinsV5) {
			a.PlanRef = "another-plan"
		}},
		{"old-owner-role", func(a *StockFeeBotPublicationApprovalV5, _ *StockFeeBotPublicationApprovalPinsV5) {
			a.ReaderRole = "bitdx_futures_v3_fee_publication_caller"
		}},
		{"wrong-actor", func(a *StockFeeBotPublicationApprovalV5, _ *StockFeeBotPublicationApprovalPinsV5) {
			a.ActorKind = "OWNER"
		}},
		{"signer-role-alias", func(a *StockFeeBotPublicationApprovalV5, p *StockFeeBotPublicationApprovalPinsV5) {
			a.SignerRef = StockFeeBotPublicationApprovalWriterRoleV5
			p.Signer.Ref = a.SignerRef
		}},
		{"checkpoint-key-alias", func(_ *StockFeeBotPublicationApprovalV5, p *StockFeeBotPublicationApprovalPinsV5) {
			p.OtherSigners = append(append([]OwnerFeeSignerPinV1(nil), p.OtherSigners...), OwnerFeeSignerPinV1{Ref: "forged-other-role", Key: p.Signer.Key})
		}},
		{"expiry", func(a *StockFeeBotPublicationApprovalV5, _ *StockFeeBotPublicationApprovalPinsV5) { a.ExpiresUnix++ }},
		{"future-observed", func(a *StockFeeBotPublicationApprovalV5, _ *StockFeeBotPublicationApprovalPinsV5) { a.ObservedUnix++ }},
		{"old-binding", func(a *StockFeeBotPublicationApprovalV5, _ *StockFeeBotPublicationApprovalPinsV5) {
			a.BindingEvidenceSHA256 = ownerModeDigestV3([]byte("old-binding"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x, y := a, p
			tc.mutate(&x, &y)
			rr, ss := stockFeeBotMirrorSignPublicationV5(t, x, k)
			y.PublicationSHA256 = ownerModeDigestV3(rr)
			if _, err := VerifyStockFeeBotPublicationApprovalV5(y, rr, ss, 110); err == nil {
				t.Fatal("altered independently signed publication approval accepted")
			}
		})
	}
	bad := bytes.Clone(sig)
	bad[0] ^= 1
	if _, e := VerifyStockFeeBotPublicationApprovalV5(p, raw, bad, 110); e == nil {
		t.Fatal("changed signature accepted")
	}
	if _, e := VerifyStockFeeBotPublicationApprovalV5(p, raw, sig, a.ExpiresUnix); e == nil {
		t.Fatal("expired approval accepted")
	}
}
