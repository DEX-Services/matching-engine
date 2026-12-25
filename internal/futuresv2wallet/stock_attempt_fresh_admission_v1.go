package futuresv2wallet

import "bytes"

// Requires two opaque independently verified complete current native
// images. The engine obtains them from two actual fixed protected reads;
// this pure verifier does not itself claim transport distinctness. Both
// images bind exact source/Book, original checkpoint/lease, final approved
// plan and the existing deterministic preparation or exact exit witness.
func verifyStockAttemptFreshV1(p StockAttemptProofV1, i stockAttemptInfoV1, lease string, states [2]NativePlanVerifiedPrestateV1, now int64) bool {
	var cpRaw []byte
	check := func(v NativePlanVerifiedPrestateV1) bool {
		if !v.valid || v.pin.Lane != i.lane || v.pin.ReleaseRef != i.release || v.pin.ReleaseEpoch != i.epoch || v.pin.Symbol != i.symbol || v.pin.WriterID != i.writer || v.pin.WriterGeneration != i.generation || v.pin.LeaseSHA256 != lease || v.pin.CheckpointSignerRef != p.Pins.Checkpoint.Ref || !bytes.Equal(v.pin.CheckpointSigner, p.Pins.Checkpoint.Key) || now < v.checkpoint.ObservedUnix || now >= v.checkpoint.ExpiresUnix || now >= v.pin.ExpiresUnix {
			return false
		}
		pin := NativePlanPreparationPinV1{SignerRef: p.Pins.Preparation.Ref, Signer: p.Pins.Preparation.Key, GrantRef: p.PreparationGrantRef, IntentSHA256: p.PreparationIntentSHA256}
		switch i.kind {
		case "V3_OPEN":
			var q AtomicV3OpenRequest
			if !ownerModeDecodeV3(p.Request, &q, 256<<10) || v.pin.Version != 3 {
				return false
			}
			cpRaw = q.CheckpointManifest
			x, e := PrepareNativeOwnerModeV1(v, pin, p.Preparation, p.PreparationSignature, NativePlanPreparationTermsV1{}, nil, now)
			if e != nil || !bytes.Equal(x.Raw, i.plan) {
				return false
			}
		case "V5_OPEN":
			var q AtomicFeeV5CurrentOpenRequest
			if !ownerModeDecodeV3(p.Request, &q, 2<<20) || v.pin.Version != 5 || !v.cumulativeFee {
				return false
			}
			cpRaw = q.CheckpointManifest
			outer, _, e := feeCumulativePlanV5(i.plan)
			if e != nil {
				return false
			}
			terms := NativePlanPreparationTermsV1{Taker: outer.TakerTerms, Makers: make([][]byte, len(outer.Fills))}
			for j, f := range outer.Fills {
				terms.Makers[j] = f.MakerTerms
			}
			x, e := PrepareNativeOwnerFeeCumulativeV1(v, pin, p.Preparation, p.PreparationSignature, terms, now)
			if e != nil || !bytes.Equal(x.Raw, i.plan) {
				return false
			}
			if _, e = VerifyOwnerFeeRecipientsAgainstCumulativePrestateV1(v, i.plan, q.CurrentRecipientProof, q.CurrentRecipientSignature, p.Pins.Recipient, now); e != nil {
				return false
			}
		case "V3_EXIT":
			var q AtomicV3ExitRequest
			if !ownerModeDecodeV3(p.Request, &q, 48<<10) {
				return false
			}
			cpRaw = q.CheckpointManifest
			if _, e := VerifyStockExitAgainstPrestateV1(v, i.plan, now); e != nil {
				return false
			}
		case "V5_EXIT":
			var q AtomicFeeV5ExitRequest
			if !ownerModeDecodeV3(p.Request, &q, 512<<10) {
				return false
			}
			cpRaw = q.CheckpointManifest
			if _, e := VerifyOwnerFeeExitAgainstCumulativePrestateV5(v, i.plan, q.CurrentRecipientProof, q.CurrentRecipientSignature, p.Pins.Recipient, now); e != nil {
				return false
			}
		default:
			return false
		}
		return bytes.Equal(cpRaw, slCheckpointBytesV1(v))
	}
	if !check(states[0]) || !check(states[1]) {
		return false
	}
	return conditionalHeadV1(states[0]) == conditionalHeadV1(states[1]) && states[0].checkpoint == states[1].checkpoint
}
