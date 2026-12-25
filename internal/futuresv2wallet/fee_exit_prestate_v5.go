package futuresv2wallet

import (
	"bytes"
	"strconv"
)

// VerifyOwnerFeeExitAgainstCumulativePrestateV5 correlates an already admitted
// exit to the exact independently signed current native image. This is not
// consent, a receipt, or a balance/clearing availability proof.
func VerifyOwnerFeeExitAgainstCumulativePrestateV5(v NativePlanVerifiedPrestateV1, planRaw, proofRaw, signature []byte, signer OwnerFeeSignerPinV1, now int64) (int64, error) {
	fail := func() (int64, error) { return 0, ErrOwnerModeInvalidV3 }
	if !v.valid || !v.cumulativeFee || v.pin.Version != 5 || v.pin.Lane != OwnerFeeLaneV1 || now < v.checkpoint.ObservedUnix || now >= v.checkpoint.ExpiresUnix || now >= v.pin.ExpiresUnix {
		return fail()
	}
	p, e := DecodeOwnerFeeExitPlanV1(planRaw)
	if e != nil {
		return fail()
	}
	i, e := DecodeAtomicV3ExitPlan(p.InnerExitPlan)
	if e != nil || i.ReleaseRef != v.pin.ReleaseRef || i.ReleaseEpoch != v.pin.ReleaseEpoch || i.Symbol != v.pin.Symbol || i.WriterID != v.pin.WriterID || i.WriterGeneration != v.pin.WriterGeneration || i.CheckpointRef != v.pin.CheckpointRef || i.SourceSequence != v.pin.SourceSequence || i.BookSequence != v.pin.BookSequence || i.SourceSHA256 != v.pin.SourceSHA256 || i.BookSHA256 != v.pin.BookSHA256 || i.ObservedUnix < v.checkpoint.ObservedUnix || i.ObservedUnix > now || i.ExpiresUnix <= now || i.ExpiresUnix > min(v.pin.ExpiresUnix, v.checkpoint.ExpiresUnix) || v.effects[i.EffectID] {
		return fail()
	}
	custody := func(id, ref string, version int64, digest string) bool {
		x, ok := v.custody[id]
		return ok && x.OwnerID == id && x.CustodyRef == ref && x.Version == version && x.CustodySHA256 == digest
	}
	l := i.First
	if !custody(l.OwnerID, l.CustodyRef, l.CustodyVersion, l.CustodySHA256) {
		return fail()
	}
	if i.Kind == "CANCEL" {
		if proofRaw != nil || signature != nil || signer.Ref != "" || len(signer.Key) != 0 {
			return fail()
		}
		for _, r := range v.feeRows {
			if r.ID == l.OrderID && r.Account == l.OwnerID && r.Side == l.Side && r.Version == l.Version && r.RemainingRaw == l.QtyRaw && r.HeldRiskRaw == l.RiskRaw && r.HeldFeeRaw == l.FeeRaw && r.HeldOpeningFeeRaw == p.CancelOpeningFeeRaw && r.OpeningFeeTermsSHA256 == p.CancelOriginalTermsSHA256 && r.PolicyRef == l.PolicyRef && r.PolicySHA256 == l.PolicySHA256 && r.CustodyRef == l.CustodyRef && r.CustodyVersion == l.CustodyVersion && r.CustodySHA256 == l.CustodySHA256 {
				return i.ExpiresUnix, nil
			}
		}
		return fail()
	}
	lot := func(l AtomicV3ExitLeg) bool {
		x, ok := v.lots[l.LotID]
		return ok && x.ID == l.LotID && x.Account == l.OwnerID && x.OriginOrderID == l.OrderID && x.Side == l.Side && x.Version == l.Version && x.QtyRaw == l.QtyRaw && x.EntryNotionalRaw.String() == strconv.FormatInt(l.EntryNotionalRaw, 10) && x.RiskRaw == l.RiskRaw && x.FeeRaw == l.FeeRaw && custody(l.OwnerID, l.CustodyRef, l.CustodyVersion, l.CustodySHA256)
	}
	if i.Second == nil || i.Clearing == nil || !lot(i.First) || !lot(*i.Second) || !custody(i.Clearing.OwnerID, i.Clearing.CustodyRef, i.Clearing.Version, i.Clearing.CustodySHA256) || len(signer.Key) != 32 {
		return fail()
	}
	signer.Key = bytes.Clone(signer.Key)
	if signer.Ref == v.pin.CheckpointSignerRef || bytes.Equal(signer.Key, v.pin.CheckpointSigner) {
		return fail()
	}
	r, e := VerifyOwnerFeeExitCurrentRecipientsV1(planRaw, proofRaw, signature, signer, v.pin.LeaseSHA256, now)
	if e != nil || r.ExpiryUnix() > i.ExpiresUnix {
		return fail()
	}
	for id, head := range r.heads {
		actual, ok := v.feeRecipients[v.pin.Symbol+"\x00"+id]
		if !ok || actual.head() != head {
			return fail()
		}
	}
	return min(i.ExpiresUnix, r.ExpiryUnix()), nil
}
