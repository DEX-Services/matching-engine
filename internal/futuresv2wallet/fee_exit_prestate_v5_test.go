package futuresv2wallet

import (
	"encoding/json"
	"strconv"
	"testing"
)

func TestFeeExitCurrentResidualCorrelationV5(t *testing.T) {
	f := newFeeExitFixtureV5(t, "PARTIAL_PAIRED_CLOSE")
	p, _ := DecodeOwnerFeeExitPlanV1(f.plan)
	i, _ := DecodeAtomicV3ExitPlan(p.InnerExitPlan)
	v := NativePlanVerifiedPrestateV1{valid: true, cumulativeFee: true, pin: NativePlanPrestatePinV1{Version: 5, Lane: OwnerFeeLaneV1, ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol, WriterID: i.WriterID, WriterGeneration: i.WriterGeneration, CheckpointRef: i.CheckpointRef, SourceSequence: i.SourceSequence, BookSequence: i.BookSequence, SourceSHA256: i.SourceSHA256, BookSHA256: i.BookSHA256, LeaseSHA256: f.pin.OriginalLeaseSHA256, ExpiresUnix: i.ExpiresUnix}, checkpoint: NativePlanCheckpointV1{ObservedUnix: i.ObservedUnix, ExpiresUnix: i.ExpiresUnix}, custody: map[string]ownerModeRecoveryCustodyV3{}, lots: map[string]ownerModeRecoveryLotV3{}, effects: map[string]bool{}, feeRecipients: map[string]ownerFeeImageRecipientV5{}}
	for _, l := range []AtomicV3ExitLeg{i.First, *i.Second} {
		v.custody[l.OwnerID] = ownerModeRecoveryCustodyV3{l.OwnerID, l.CustodyRef, l.CustodyVersion, l.CustodySHA256}
		v.lots[l.LotID] = ownerModeRecoveryLotV3{ID: l.LotID, Account: l.OwnerID, Side: l.Side, QtyRaw: l.QtyRaw, EntryNotionalRaw: json.Number(strconv.FormatInt(l.EntryNotionalRaw, 10)), RiskRaw: l.RiskRaw, FeeRaw: l.FeeRaw, Version: l.Version, OriginOrderID: l.OrderID}
	}
	c := i.Clearing
	v.custody[c.OwnerID] = ownerModeRecoveryCustodyV3{c.OwnerID, c.CustodyRef, c.Version, c.CustodySHA256}
	proof := mustDecodeRecoveryFixtureV3(f.witness["currentRecipientProofBytes"].(string))
	sig := mustDecodeRecoveryFixtureV3(f.witness["currentRecipientSignature"].(string))
	verified, e := VerifyOwnerFeeExitCurrentRecipientsV1(f.plan, proof, sig, f.pin.OriginalRecipientSigner, v.pin.LeaseSHA256, i.ObservedUnix)
	if e != nil {
		t.Fatal(e)
	}
	for id, h := range verified.heads {
		r := h.Recipient
		v.feeRecipients[i.Symbol+"\x00"+id] = ownerFeeImageRecipientV5{i.Symbol, r.RecipientID, r.CustodyRef, r.ApprovalRef, r.ApprovalSHA256, h.CreditedRaw, r.CustodyVersion, r.CustodySHA256}
	}
	check := func() error {
		_, e := VerifyOwnerFeeExitAgainstCumulativePrestateV5(v, f.plan, proof, sig, f.pin.OriginalRecipientSigner, i.ObservedUnix)
		return e
	}
	if e := check(); e != nil {
		t.Fatal("exact current residual", e)
	}
	original := v.lots[i.First.LotID]
	wrong := original
	wrong.EntryNotionalRaw = json.Number(strconv.FormatInt(i.First.EntryNotionalRaw-1, 10))
	v.lots[i.First.LotID] = wrong
	if check() == nil {
		t.Fatal("reconstructed or wrong residual basis")
	}
	v.lots[i.First.LotID] = original
	v.effects[i.EffectID] = true
	if check() == nil {
		t.Fatal("already committed effect")
	}
	delete(v.effects, i.EffectID)
	for id, r := range v.feeRecipients {
		r.CreditedRaw = "1001"
		v.feeRecipients[id] = r
	}
	if check() == nil {
		t.Fatal("wrong current recipient credit")
	}
}
