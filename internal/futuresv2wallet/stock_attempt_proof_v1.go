package futuresv2wallet

import (
	"bytes"
	"encoding/json"
)

// Independent ORIGINAL public verification roles. No private key or lease
// token is part of the durable proof. The exact public roster is retained
// and rechecked with independently supplied original pins on reconciliation.
type StockAttemptPinsV1 struct {
	Owners                                              map[string]OwnerFeeSignerPinV1
	Policy                                              OwnerFeeSignerPinV1
	Clearing                                            map[string]OwnerFeeSignerPinV1
	Match, Checkpoint, Recovery, Recipient, Preparation OwnerFeeSignerPinV1
}
type StockAttemptProofV1 struct {
	Kind                                         string
	Request, Preparation, PreparationSignature   []byte
	PreparationGrantRef, PreparationIntentSHA256 string
	Pins                                         StockAttemptPinsV1
}
type stockAttemptInfoV1 struct {
	head                                                ConditionalProtectionHeadV1
	kind, lane, release, symbol, writer, owner, subject string
	epoch, generation, observed, expires                int64
	plan                                                []byte
}

func stockAttemptSameSignerV1(a, b OwnerFeeSignerPinV1) bool {
	return a.Ref == b.Ref && bytes.Equal(a.Key, b.Key)
}
func stockAttemptPinsSHA1(p StockAttemptPinsV1) string {
	b, e := json.Marshal(p)
	if e != nil {
		return ""
	}
	return ownerModeDigestV3(b)
}
func stockAttemptProofSHA1(p StockAttemptProofV1) string {
	b, e := json.Marshal(p)
	if e != nil {
		return ""
	}
	return ownerModeDigestV3(b)
}
func stockAttemptIsOpenV1(kind string) bool { return kind == "V3_OPEN" || kind == "V5_OPEN" }
func ownStockAttemptPinsV1(p StockAttemptPinsV1, kind string) (StockAttemptPinsV1, bool) {
	var z StockAttemptPinsV1
	if kind != "V3_OPEN" && kind != "V3_EXIT" && kind != "V5_OPEN" && kind != "V5_EXIT" || len(p.Owners) == 0 || len(p.Owners) > 4096 || len(p.Clearing) > 9 {
		return z, false
	}
	refs, keys := map[string]bool{}, map[string]bool{}
	own := func(x OwnerFeeSignerPinV1, required bool) (OwnerFeeSignerPinV1, bool) {
		if x.Ref == "" && len(x.Key) == 0 && !required {
			return OwnerFeeSignerPinV1{}, true
		}
		if len(x.Key) != 32 {
			return OwnerFeeSignerPinV1{}, false
		}
		x.Key = bytes.Clone(x.Key)
		if !feeSignerPinGoodV1(x) || refs[x.Ref] || keys[string(x.Key)] {
			return OwnerFeeSignerPinV1{}, false
		}
		refs[x.Ref], keys[string(x.Key)] = true, true
		return x, true
	}
	var ok bool
	z.Policy, ok = own(p.Policy, true)
	if !ok {
		return StockAttemptPinsV1{}, false
	}
	z.Checkpoint, ok = own(p.Checkpoint, true)
	if !ok {
		return StockAttemptPinsV1{}, false
	}
	z.Recovery, ok = own(p.Recovery, true)
	if !ok {
		return StockAttemptPinsV1{}, false
	}
	z.Preparation, ok = own(p.Preparation, stockAttemptIsOpenV1(kind))
	if !ok || !stockAttemptIsOpenV1(kind) && z.Preparation.Ref != "" {
		return StockAttemptPinsV1{}, false
	}
	z.Recipient, ok = own(p.Recipient, kind == "V5_OPEN")
	if !ok || kind != "V5_OPEN" && kind != "V5_EXIT" && z.Recipient.Ref != "" {
		return StockAttemptPinsV1{}, false
	}
	z.Match, ok = own(p.Match, false)
	if !ok || stockAttemptIsOpenV1(kind) && z.Match.Ref != "" {
		return StockAttemptPinsV1{}, false
	}
	z.Owners, z.Clearing = map[string]OwnerFeeSignerPinV1{}, map[string]OwnerFeeSignerPinV1{}
	for id, x := range p.Owners {
		if !ownerModeIDsV3(id) {
			return StockAttemptPinsV1{}, false
		}
		z.Owners[id], ok = own(x, true)
		if !ok {
			return StockAttemptPinsV1{}, false
		}
	}
	for id, x := range p.Clearing {
		if !ownerModeIDsV3(id) || z.Owners[id].Ref != "" || stockAttemptIsOpenV1(kind) {
			return StockAttemptPinsV1{}, false
		}
		z.Clearing[id], ok = own(x, true)
		if !ok {
			return StockAttemptPinsV1{}, false
		}
	}
	return z, true
}

func stockAttemptCheckpointV1(pin OwnerFeeSignerPinV1, raw, sig []byte, version int, lane, rel, symbol, writer, ref, source, book string, epoch, gen, sourceSeq, bookSeq, observed, expires, now int64) bool {
	var cp NativePlanCheckpointV1
	domain := nativeStockCheckpointDomainV1
	if version == 5 {
		domain = OwnerFeeCheckpointDomainV5
	}
	expectedLane := ""
	if version == 5 {
		expectedLane = lane
	}
	return len(sig) == 64 && ownerModeDecodeV3(raw, &cp, 8192) && feeVerifyV1(pin, domain, raw, sig) && cp.Version == version && cp.Lane == expectedLane && cp.CustodyLane == "" && cp.ReleaseRef == rel && cp.ReleaseEpoch == epoch && cp.Symbol == symbol && cp.WriterID == writer && cp.WriterGeneration == gen && cp.CheckpointRef == ref && cp.SourceSequence == sourceSeq && cp.BookSequence == bookSeq && cp.SourceSHA256 == source && cp.BookSHA256 == book && cp.ObservedUnix > 0 && cp.ObservedUnix <= observed && observed <= now && now < expires && expires <= cp.ExpiresUnix && cp.ExpiresUnix <= 999999999999
}
func stockAttemptOpenSignaturesV1(p OwnerModePlanV3, raw, owner, policy []byte, makers []AtomicV3MakerSignature, pins StockAttemptPinsV1) bool {
	if p.Intent.ReduceOnly || makers == nil || len(makers) != len(p.Fills) || len(makers) > 64 || !feeVerifyV1(pins.Owners[p.Intent.OwnerID], "BITDX_FUTURES_V3_OWNER_PLAN_V1\n", raw, owner) || !feeVerifyV1(pins.Policy, "BITDX_FUTURES_V3_POLICY_PLAN_V1\n", raw, policy) {
		return false
	}
	for j, x := range p.Fills {
		m := makers[j]
		if m.EffectID != x.Effect.EffectID || !feeVerifyV1(pins.Owners[x.MakerOwnerID], "BITDX_FUTURES_V3_MAKER_PLAN_V1\n"+m.EffectID+"\n"+x.MakerOwnerID+"\n", raw, m.Signature) {
			return false
		}
	}
	return true
}
func stockAttemptExitSignaturesV1(p AtomicV3ExitPlan, raw, first, second, policy, clearing, match []byte, pins StockAttemptPinsV1) bool {
	verify := func(role string, k OwnerFeeSignerPinV1, sig []byte) bool {
		return feeVerifyV1(k, "BITDX_FUTURES_V3_EXIT_V1/"+role+"\n", raw, sig)
	}
	if !verify("POLICY", pins.Policy, policy) {
		return false
	}
	if p.Kind == "CANCEL" {
		return second == nil && clearing == nil && match == nil && verify("OWNER", pins.Owners[p.First.OwnerID], first)
	}
	return p.Second != nil && p.Clearing != nil && verify("LONG", pins.Owners[p.First.OwnerID], first) && verify("SHORT", pins.Owners[p.Second.OwnerID], second) && verify("CLEARING", pins.Clearing[p.Clearing.OwnerID], clearing) && verify("MATCH", pins.Match, match)
}
func stockAttemptPreparationV1(p StockAttemptProofV1, inner OwnerModePlanV3, lease, lane string, now int64) bool {
	var d NativePlanPreparationV1
	if !ownerModeDecodeV3(p.Preparation, &d, 128<<10) || len(p.PreparationSignature) != 64 || !feeVerifyV1(p.Pins.Preparation, NativePlanPreparationDomainV1, p.Preparation, p.PreparationSignature) || d.Version != 1 || d.Lane != lane || d.SignerRef != p.Pins.Preparation.Ref || d.GrantRef != p.PreparationGrantRef || d.IntentSHA256 != p.PreparationIntentSHA256 || d.Intent != inner.Intent || d.PlanRef != inner.PlanRef || d.ApprovalRef != inner.ApprovalRef || d.ApprovalSHA256 != inner.ApprovalSHA256 || d.WriterID != inner.WriterID || d.WriterGeneration != inner.WriterGeneration || d.CheckpointRef != inner.CheckpointRef || d.SourceSequence != inner.CheckpointSequence || d.BookSequence != inner.BookSequence || d.SourceSHA256 != inner.SourceHeadSHA256 || d.BookSHA256 != inner.BookHeadSHA256 || d.LeaseSHA256 != lease || d.ObservedUnix > now || d.ExpiresUnix <= now || d.ObservedUnix != inner.ObservedUnix || d.ExpiresUnix != inner.ExpiresUnix || d.MarkSHA256 != "" || d.Fills == nil || len(d.Fills) != len(inner.Fills) {
		return false
	}
	ih, e := OwnerModeIntentDigestV3(inner.Intent)
	if e != nil || ih != d.IntentSHA256 {
		return false
	}
	if inner.Reserve != nil && d.ReserveEffectID != inner.Reserve.EffectID || inner.Reserve == nil && d.ReserveEffectID != "" || inner.Remainder != nil && d.RemainderEffectID != inner.Remainder.EffectID || inner.Remainder == nil && d.RemainderEffectID != "" {
		return false
	}
	for j, x := range inner.Fills {
		a := d.Fills[j]
		if a.EffectID != x.Effect.EffectID || a.MakerOrderID != x.MakerOrderID || a.MakerVersion != x.MakerOrderVersion || a.TradeID != x.TradeID || a.EvidenceID != x.EvidenceID || a.EvidenceSHA256 != x.EvidenceSHA256 {
			return false
		}
	}
	if lane == NativeStockPlanLaneV1 {
		if d.TakerFeeTermsSHA256 != "" {
			return false
		}
		for _, a := range d.Fills {
			if a.MakerFeeTermsSHA256 != "" {
				return false
			}
		}
	} else {
		var r AtomicFeeV5CurrentOpenRequest
		if !ownerModeDecodeV3(p.Request, &r, 2<<20) {
			return false
		}
		outer, _, e := feeCumulativePlanV5(r.Plan)
		if e != nil || d.TakerFeeTermsSHA256 != outer.TakerTermsSHA256 || len(outer.Fills) != len(d.Fills) {
			return false
		}
		for j, a := range d.Fills {
			if a.MakerFeeTermsSHA256 != outer.Fills[j].MakerTermsSHA256 {
				return false
			}
		}
	}
	return true
}

func verifyStockAttemptProofV1(p StockAttemptProofV1, lease string, millis int64) (StockAttemptProofV1, stockAttemptInfoV1, bool) {
	var z StockAttemptProofV1
	var i stockAttemptInfoV1
	fail := func() (StockAttemptProofV1, stockAttemptInfoV1, bool) { return z, i, false }
	if millis < 1000 || millis > 999999999999999 || !ownerModeDigestsV3(lease) || len(p.Request) == 0 || len(p.Request) > 2<<20 || len(p.Preparation) > 128<<10 || len(p.PreparationSignature) > 64 {
		return fail()
	}
	var ok bool
	p.Pins, ok = ownStockAttemptPinsV1(p.Pins, p.Kind)
	if !ok {
		return fail()
	}
	p.Request, p.Preparation, p.PreparationSignature = bytes.Clone(p.Request), bytes.Clone(p.Preparation), bytes.Clone(p.PreparationSignature)
	now := millis / 1000
	var open OwnerModePlanV3
	var exit AtomicV3ExitPlan
	var cp, cps []byte
	var version int
	i.kind = p.Kind
	switch p.Kind {
	case "V3_OPEN":
		version = 3
		i.lane = NativeStockPlanLaneV1
		var r AtomicV3OpenRequest
		if !ownerModeDecodeV3(p.Request, &r, 256<<10) {
			return fail()
		}
		v, e := DecodeOwnerModePlanV3(r.Plan)
		if e != nil || r.Symbol != v.Intent.Symbol || !stockAttemptOpenSignaturesV1(v, r.Plan, r.OwnerSignature, r.PolicySignature, r.Makers, p.Pins) || !stockAttemptPreparationV1(p, v, lease, i.lane, now) {
			return fail()
		}
		open, i.plan, cp, cps = v, r.Plan, r.CheckpointManifest, r.CheckpointSignature
	case "V5_OPEN":
		version = 5
		i.lane = OwnerFeeLaneV1
		var r AtomicFeeV5CurrentOpenRequest
		if !ownerModeDecodeV3(p.Request, &r, 2<<20) {
			return fail()
		}
		r, e := OwnAtomicFeeV5CurrentOpenRequest(r)
		if e != nil {
			return fail()
		}
		outer, v, e := feeCumulativePlanV5(r.Plan)
		if e != nil || r.Symbol != v.Intent.Symbol || !stockAttemptOpenSignaturesV1(v, outer.InnerPlan, r.InnerOwnerSignature, r.InnerPolicySignature, r.InnerMakers, p.Pins) || !stockAttemptPreparationV1(p, v, lease, i.lane, now) {
			return fail()
		}
		proof, e := VerifyOwnerFeeCurrentRecipientProofV1(r.Plan, r.CurrentRecipientProof, r.CurrentRecipientSignature, p.Pins.Recipient, lease, now)
		f := OwnerFeePlanProofV1{OwnerSignature: r.OuterOwnerSignature, PolicySignature: r.OuterPolicySignature, TakerTermsSignature: r.TakerTermsSignature, Makers: r.FeeMakers}
		if e != nil || !proof.VerifyPlanProof(f, p.Pins.Policy, p.Pins.Checkpoint, p.Pins.Owners, now) {
			return fail()
		}
		if _, e = proof.DecodeCheckpoint(r.CheckpointManifest); e != nil {
			return fail()
		}
		open, i.plan, cp, cps = v, r.Plan, r.CheckpointManifest, r.CheckpointSignature
		i.expires = proof.ExpiryUnix()
	case "V3_EXIT":
		version = 3
		i.lane = NativeStockPlanLaneV1
		var r AtomicV3ExitRequest
		if !ownerModeDecodeV3(p.Request, &r, 48<<10) {
			return fail()
		}
		v, e := DecodeAtomicV3ExitPlan(r.Plan)
		if e != nil || r.Symbol != v.Symbol || !stockAttemptExitSignaturesV1(v, r.Plan, r.FirstSignature, r.SecondSignature, r.PolicySignature, r.ClearingSignature, r.MatchSignature, p.Pins) {
			return fail()
		}
		exit, i.plan, cp, cps = v, r.Plan, r.CheckpointManifest, r.CheckpointSignature
	case "V5_EXIT":
		version = 5
		i.lane = OwnerFeeLaneV1
		var r AtomicFeeV5ExitRequest
		if !ownerModeDecodeV3(p.Request, &r, 512<<10) {
			return fail()
		}
		r, e := OwnAtomicFeeV5ExitRequest(r)
		if e != nil {
			return fail()
		}
		outer, e := DecodeOwnerFeeExitPlanV1(r.Plan)
		if e != nil {
			return fail()
		}
		v, e := DecodeAtomicV3ExitPlan(outer.InnerExitPlan)
		if e != nil || r.Symbol != v.Symbol || !stockAttemptExitSignaturesV1(v, outer.InnerExitPlan, r.InnerFirstSignature, r.InnerSecondSignature, r.InnerPolicySignature, r.InnerClearingSignature, r.InnerMatchSignature, p.Pins) {
			return fail()
		}
		f := OwnerFeeExitProofV1{FirstSignature: r.OuterFirstSignature, SecondSignature: r.OuterSecondSignature, PolicySignature: r.OuterPolicySignature, ClearingSignature: r.OuterClearingSignature, MatchSignature: r.OuterMatchSignature, FirstTermsSignature: r.FirstTermsSignature, SecondTermsSignature: r.SecondTermsSignature}
		if !VerifyOwnerFeeExitProofV1(r.Plan, f, OwnerFeeExitPinsV1{Owners: p.Pins.Owners, Policy: p.Pins.Policy, Clearing: p.Pins.Clearing, Match: p.Pins.Match}, now) {
			return fail()
		}
		if v.Kind == "CANCEL" {
			if p.Pins.Recipient.Ref != "" || r.CurrentRecipientProof != nil || r.CurrentRecipientSignature != nil {
				return fail()
			}
		} else {
			rec, e := VerifyOwnerFeeExitCurrentRecipientsV1(r.Plan, r.CurrentRecipientProof, r.CurrentRecipientSignature, p.Pins.Recipient, lease, now)
			if e != nil {
				return fail()
			}
			i.expires = rec.ExpiryUnix()
		}
		exit, i.plan, cp, cps = v, r.Plan, r.CheckpointManifest, r.CheckpointSignature
	default:
		return fail()
	}
	if stockAttemptIsOpenV1(i.kind) {
		i.release, i.symbol, i.writer, i.owner, i.subject = open.Intent.ReleaseRef, open.Intent.Symbol, open.WriterID, open.Intent.OwnerID, open.Intent.OrderID
		i.epoch, i.generation, i.observed = open.Intent.ReleaseEpoch, open.WriterGeneration, open.ObservedUnix
		i.head = ConditionalProtectionHeadV1{i.release, i.epoch, i.symbol, i.writer, i.generation, lease, open.CheckpointRef, open.CheckpointSequence, open.BookSequence, open.SourceHeadSHA256, open.BookHeadSHA256}
		if !stockAttemptCheckpointV1(p.Pins.Checkpoint, cp, cps, version, i.lane, i.release, i.symbol, i.writer, open.CheckpointRef, open.SourceHeadSHA256, open.BookHeadSHA256, i.epoch, i.generation, open.CheckpointSequence, open.BookSequence, open.ObservedUnix, open.ExpiresUnix, now) {
			return fail()
		}
		if i.expires == 0 {
			i.expires = open.ExpiresUnix
		} else {
			i.expires = min(i.expires, open.ExpiresUnix)
		}
	} else {
		if p.Preparation != nil || p.PreparationSignature != nil || p.PreparationGrantRef != "" || p.PreparationIntentSHA256 != "" {
			return fail()
		}
		i.release, i.symbol, i.writer, i.owner, i.subject = exit.ReleaseRef, exit.Symbol, exit.WriterID, exit.First.OwnerID, exit.ActionRef
		i.epoch, i.generation, i.observed = exit.ReleaseEpoch, exit.WriterGeneration, exit.ObservedUnix
		i.head = ConditionalProtectionHeadV1{i.release, i.epoch, i.symbol, i.writer, i.generation, lease, exit.CheckpointRef, exit.SourceSequence, exit.BookSequence, exit.SourceSHA256, exit.BookSHA256}
		if !stockAttemptCheckpointV1(p.Pins.Checkpoint, cp, cps, version, i.lane, i.release, i.symbol, i.writer, exit.CheckpointRef, exit.SourceSHA256, exit.BookSHA256, i.epoch, i.generation, exit.SourceSequence, exit.BookSequence, exit.ObservedUnix, exit.ExpiresUnix, now) {
			return fail()
		}
		if i.expires == 0 {
			i.expires = exit.ExpiresUnix
		} else {
			i.expires = min(i.expires, exit.ExpiresUnix)
		}
	}
	if !ownerModeStockV3(i.symbol) || now >= i.expires {
		return fail()
	}
	return p, i, true
}

func validStockAttemptOutcomeV1(a stockAttemptJournalAttemptV1, raw []byte) bool {
	now := a.AuthenticationMillis / 1000
	switch a.Kind {
	case "V3_OPEN":
		p, e := DecodeOwnerModePlanV3(a.Plan)
		if e != nil {
			return false
		}
		r, e := DecodeOwnerModeOutcomeV3(raw, p)
		return e == nil && r.DecisionUnix >= now
	case "V3_EXIT":
		r, e := DecodeAtomicV3ExitReceipt(raw, a.Plan)
		return e == nil && r.DecisionUnix >= now
	case "V5_OPEN":
		var q AtomicFeeV5CurrentOpenRequest
		if !ownerModeDecodeV3(a.Proof.Request, &q, 2<<20) {
			return false
		}
		v, e := VerifyOwnerFeeCurrentRecipientProofV1(a.Plan, q.CurrentRecipientProof, q.CurrentRecipientSignature, a.Proof.Pins.Recipient, a.LeaseSHA256, now)
		if e != nil {
			return false
		}
		r, e := v.DecodeOutcome(raw)
		return e == nil && r.DecisionUnix >= now
	case "V5_EXIT":
		var q AtomicFeeV5ExitRequest
		if !ownerModeDecodeV3(a.Proof.Request, &q, 512<<10) {
			return false
		}
		var current *VerifiedOwnerFeeExitRecipientsV1
		if q.CurrentRecipientProof != nil {
			v, e := VerifyOwnerFeeExitCurrentRecipientsV1(a.Plan, q.CurrentRecipientProof, q.CurrentRecipientSignature, a.Proof.Pins.Recipient, a.LeaseSHA256, now)
			if e != nil {
				return false
			}
			current = &v
		}
		r, e := DecodeOwnerFeeExitReceiptV1(raw, a.Plan, current)
		return e == nil && r.DecisionUnix >= now
	}
	return false
}
