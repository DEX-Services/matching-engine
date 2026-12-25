package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

func feeTermsFixtureV1(p OwnerModePlanV3, owner, ref, digest string) OwnerFeeTermsV1 {
	return OwnerFeeTermsV1{Version: 1, Lane: OwnerFeeLaneV1, ReleaseRef: p.Intent.ReleaseRef, ReleaseEpoch: p.Intent.ReleaseEpoch, Symbol: p.Intent.Symbol, OwnerID: owner, PolicyRef: ref, PolicySHA256: digest,
		ConfigurationRef: "config-ref", ConfigurationSHA256: modeFixtureHashV3("a"), GlobalMakerRateRaw8: 45000, GlobalTakerRateRaw8: 90000, AccountClass: "NORMAL", AccountClassRef: "role-ref", AccountClassSHA256: modeFixtureHashV3("b"), DiscountRaw8: 50000000, DiscountRef: "discount-ref", DiscountSHA256: modeFixtureHashV3("c"),
		ReferralRef: "referral-proof", ReferralSHA256: modeFixtureHashV3("d"), ReferralShareRaw4: 3333, Referral: &OwnerFeeRecipientV1{"referral-id", "referral-custody", 1, modeFixtureHashV3("a"), "referral-approval", modeFixtureHashV3("e")}, Treasury: OwnerFeeRecipientV1{"treasury-id", "treasury-custody", 1, modeFixtureHashV3("b"), "treasury-approval", modeFixtureHashV3("f")}, ObservedUnix: 99, ExpiresUnix: 130}
}
func TestFeeTermsV1ExactPolicyAndAtomAllocation(t *testing.T) {
	p := modeFixturePlanV3(t)
	term := feeTermsFixtureV1(p, p.Intent.OwnerID, p.Intent.PolicyRef, p.Intent.PolicySHA256)
	m, k, ok := term.EffectiveRates()
	if !ok || m != 22500 || k != 45000 {
		t.Fatal(m, k, ok)
	}
	// Symbol positive on either selects both, even if other is zero.
	term.SymbolMakerRateRaw8 = 0
	term.SymbolTakerRateRaw8 = 45000
	m, k, ok = term.EffectiveRates()
	if !ok || m != 0 || k != 22500 {
		t.Fatal(m, k, ok)
	}
	term.SymbolTakerRateRaw8 = 0
	a, ok := term.Allocation("TAKER", 100000000, 11000000000)
	if !ok || a.NotionalRaw != 110000000 || a.FeeRaw != 49500 || a.ReferralRaw != 16498 || a.TreasuryRaw != 33002 {
		t.Fatal(a, ok)
	}
	term.AccountClass = "PROPFIRM_MASTER"
	term.OwnerID = "propfirm-master"
	m, k, ok = term.EffectiveRates()
	if !ok || m != 45000 || k != 90000 {
		t.Fatal(m, k, ok)
	}
	term.AccountClass = "TRUSTED_PLATFORM_MM"
	term.OwnerID = "mm:BTC:futures"
	m, k, ok = term.EffectiveRates()
	if !ok || m != 0 || k != 0 {
		t.Fatal(m, k, ok)
	}
	term.AccountClass = "FAKE"
	if _, _, ok = term.EffectiveRates(); ok {
		t.Fatal("unknown role")
	}
	term.AccountClass = "NORMAL"
	term.OwnerID = "fixture-owner"
	term.GlobalTakerRateRaw8 = 5000001
	if term.Validate() {
		t.Fatal("rate exceeds actual normal quote limit")
	}
	term.GlobalTakerRateRaw8 = 90000
	term.AccountClass = "TRUSTED_PLATFORM_MM"
	if term.Validate() {
		t.Fatal("role label without exact desk identity")
	}
	term.AccountClass = "NORMAL"
	term.Treasury = OwnerFeeRecipientV1{}
	if term.Validate() {
		t.Fatal("missing treasury accepted")
	}
}
func TestFeePlanV1ExactReserveAndActualLegAllocation(t *testing.T) {
	p := modeFixturePlanV3(t)
	p.Intent.QtyRaw = 300000000
	p.Intent.MaxPriceRaw = 10000000000
	p.Intent.LimitPriceRaw = 10000000000
	p.MatchableQtyRaw = 100000000
	p.Fills[0].PriceRaw = 10000000000
	p.Fills[0].QtyRaw = 100000000
	p.Fills[0].MakerAvailableQtyRaw = 100000000
	modeFixtureBindIntentV3(t, &p)
	raw, e := EncodeOwnerModePlanV3(p)
	if e != nil {
		t.Fatal(e)
	}
	taker := feeTermsFixtureV1(p, p.Intent.OwnerID, p.Intent.PolicyRef, p.Intent.PolicySHA256)
	maker := feeTermsFixtureV1(p, p.Fills[0].MakerOwnerID, "maker-policy", p.Fills[0].MakerPolicySHA256)
	tr, e := EncodeOwnerFeeTermsV1(taker)
	if e != nil {
		t.Fatal(e)
	}
	mr, e := EncodeOwnerFeeTermsV1(maker)
	if e != nil {
		t.Fatal(e)
	}
	reserve, ok := taker.OpeningFeeReserve(p.Intent.QtyRaw, p.Intent.MaxPriceRaw)
	if !ok || reserve != 135000 {
		t.Fatal(reserve, ok)
	}
	ma, ok := maker.Allocation("MAKER", p.Fills[0].QtyRaw, p.Fills[0].PriceRaw)
	if !ok {
		t.Fatal(ma)
	}
	ta, ok := taker.Allocation("TAKER", p.Fills[0].QtyRaw, p.Fills[0].PriceRaw)
	if !ok {
		t.Fatal(ta)
	}
	fp := OwnerFeePlanV1{1, OwnerFeeLaneV1, raw, ownerModeDigestV3(raw), tr, ownerModeDigestV3(tr), reserve, []OwnerFeeFillV1{{p.Fills[0].Effect.EffectID, mr, ownerModeDigestV3(mr), ma, ta}}}
	b, e := EncodeOwnerFeePlanV1(fp)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = DecodeOwnerFeePlanV1(b); e != nil {
		t.Fatal(e)
	}
	if _, e = DecodeOwnerModePlanV3(b); e == nil {
		t.Fatal("fee mode decoded as old plan")
	}
	key := func(n byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32)) }
	pol, own, mk := key(1), key(2), key(3)
	pin := func(ref string, k ed25519.PrivateKey) OwnerFeeSignerPinV1 {
		return OwnerFeeSignerPinV1{ref, k.Public().(ed25519.PublicKey)}
	}
	sign := func(k ed25519.PrivateKey, domain string, raw []byte) []byte {
		return ed25519.Sign(k, append([]byte(domain), raw...))
	}
	proof := OwnerFeePlanProofV1{sign(pol, OwnerFeePlanDomainV1, b), sign(own, OwnerFeeOwnerDomainV1, b), sign(pol, OwnerFeeTermsDomainV1, tr), []OwnerFeeMakerProofV1{{fp.Fills[0].EffectID, sign(pol, OwnerFeeTermsDomainV1, mr), sign(mk, OwnerFeeMakerDomainV1+fp.Fills[0].EffectID+"\n", b)}}}
	owners := map[string]OwnerFeeSignerPinV1{p.Intent.OwnerID: pin("owner-key", own), p.Fills[0].MakerOwnerID: pin("maker-key", mk)}
	if !VerifyOwnerFeePlanProofV1(b, proof, pin("policy-key", pol), owners, 110) {
		t.Fatal("exact synthetic proof")
	}
	if VerifyOwnerFeePlanProofV1(b, proof, pin("policy-key", pol), owners, 120) {
		t.Fatal("expired proof")
	}
	proof.Makers[0].EffectID = "other-effect"
	if VerifyOwnerFeePlanProofV1(b, proof, pin("policy-key", pol), owners, 110) {
		t.Fatal("wrong effect accepted")
	}
	if _, e = DecodeOwnerFeePlanV1(append(bytes.Clone(b), ' ')); e == nil {
		t.Fatal("noncanonical accepted")
	}
	fp.Fills[0].TakerAllocation.TreasuryRaw++
	if fp.Validate() {
		t.Fatal("unfunded allocation accepted")
	}
	fp.Fills[0].TakerAllocation = ta
	fp.OpeningFeeReserveRaw--
	if fp.Validate() {
		t.Fatal("one atom short reserve accepted")
	}
}
