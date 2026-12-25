package futuresv2wallet

import (
	"encoding/json"
	"time"
)

type StockAttemptPreparationV1 struct {
	Grant, Signature []byte
	Pin              NativePlanPreparationPinV1
}

func stockAttemptClientClaimV1(s *StockAttemptJournalV1, kind string, body []byte, pins StockAttemptPinsV1, prep StockAttemptPreparationV1, lease, writer string, generation int64, cp, recovery, recipient OwnerFeeSignerPinV1, states [2]NativePlanVerifiedPrestateV1) error {
	if s == nil {
		return ErrAuthority
	}
	// These roles are fixed by actual protected client construction, never
	// selected by the request carrying the original approval signatures.
	pins.Checkpoint, pins.Recovery, pins.Recipient = cp, recovery, recipient
	if stockAttemptIsOpenV1(kind) {
		if !stockAttemptSameSignerV1(pins.Preparation, OwnerFeeSignerPinV1{Ref: prep.Pin.SignerRef, Key: prep.Pin.Signer}) {
			return ErrAuthority
		}
	}
	return s.claim(StockAttemptProofV1{Kind: kind, Request: body, Preparation: prep.Grant, PreparationSignature: prep.Signature, PreparationGrantRef: prep.Pin.GrantRef, PreparationIntentSHA256: prep.Pin.IntentSHA256, Pins: pins}, lease, writer, generation, time.Now().UTC().UnixMilli(), states)
}

func (c *AtomicV3Client) HasStockAttemptJournal() bool {
	return c != nil && c.journal.Matches(NativeStockPlanLaneV1, c.release, c.symbol, c.releaseEpoch)
}
func (c *AtomicV3Client) DiscardStockAttemptPermit(planSHA string) {
	if c != nil {
		c.journal.DiscardPermit(planSHA)
	}
}
func (c *AtomicV3Client) ClaimStockOpen(l Lease, r AtomicV3OpenRequest, p StockAttemptPinsV1, prep StockAttemptPreparationV1, states [2]NativePlanVerifiedPrestateV1) error {
	if !c.HasStockAttemptJournal() || !c.bound(l) || r.Symbol != c.symbol || len(r.Plan) == 0 || len(r.Plan) > 128<<10 || len(r.OwnerSignature) != 64 || len(r.PolicySignature) != 64 || len(r.CheckpointManifest) > 8192 || len(r.CheckpointSignature) != 64 || r.Makers == nil || len(r.Makers) > 64 {
		return ErrAuthority
	}
	for _, m := range r.Makers {
		if len(m.Signature) != 64 || !ownerModeIDsV3(m.EffectID) {
			return ErrAuthority
		}
	}
	b, e := json.Marshal(r)
	if e != nil || len(b) > 256<<10 {
		return ErrAuthority
	}
	return stockAttemptClientClaimV1(c.journal, "V3_OPEN", b, p, prep, ownerModeDigestV3([]byte(l.token)), c.writer, l.epoch, OwnerFeeSignerPinV1{Ref: c.checkpointRef, Key: c.checkpointKey}, OwnerFeeSignerPinV1{Ref: c.recoveryRef, Key: c.recoveryKey}, OwnerFeeSignerPinV1{}, states)
}
func (c *AtomicV3Client) ClaimStockExit(l Lease, r AtomicV3ExitRequest, p StockAttemptPinsV1, states [2]NativePlanVerifiedPrestateV1) error {
	if !c.HasStockAttemptJournal() || !c.bound(l) || r.Symbol != c.symbol || len(r.Plan) == 0 || len(r.Plan) > 16384 || len(r.FirstSignature) != 64 || len(r.PolicySignature) != 64 || len(r.CheckpointManifest) > 8192 || len(r.CheckpointSignature) != 64 || len(r.SecondSignature) > 64 || len(r.ClearingSignature) > 64 || len(r.MatchSignature) > 64 {
		return ErrAuthority
	}
	b, e := json.Marshal(r)
	if e != nil || len(b) > 48<<10 {
		return ErrAuthority
	}
	return stockAttemptClientClaimV1(c.journal, "V3_EXIT", b, p, StockAttemptPreparationV1{}, ownerModeDigestV3([]byte(l.token)), c.writer, l.epoch, OwnerFeeSignerPinV1{Ref: c.checkpointRef, Key: c.checkpointKey}, OwnerFeeSignerPinV1{Ref: c.recoveryRef, Key: c.recoveryKey}, OwnerFeeSignerPinV1{}, states)
}
func (c *AtomicFeeV5CumulativeClient) HasStockAttemptJournal() bool {
	return c != nil && c.journal.Matches(OwnerFeeLaneV1, c.release, c.symbol, c.releaseEpoch)
}
func (c *AtomicFeeV5CumulativeClient) DiscardStockAttemptPermit(planSHA string) {
	if c != nil {
		c.journal.DiscardPermit(planSHA)
	}
}
func (c *AtomicFeeV5CumulativeClient) ClaimStockOpen(l OwnerFeeRecoveryLeaseV5, r AtomicFeeV5CurrentOpenRequest, p StockAttemptPinsV1, prep StockAttemptPreparationV1, states [2]NativePlanVerifiedPrestateV1) error {
	if !c.HasStockAttemptJournal() || !c.bound(l) || !l.MatchesCommitment(c.originalLeaseSHA) || r.Symbol != c.symbol {
		return ErrAuthority
	}
	q, e := OwnAtomicFeeV5CurrentOpenRequest(r)
	if e != nil {
		return e
	}
	b, e := json.Marshal(q)
	if e != nil || len(b) > 2<<20 {
		return ErrAuthority
	}
	return stockAttemptClientClaimV1(c.journal, "V5_OPEN", b, p, prep, ownerModeDigestV3([]byte(l.token)), c.writer, l.epoch, OwnerFeeSignerPinV1{Ref: c.checkpointRef, Key: c.checkpointKey}, OwnerFeeSignerPinV1{Ref: c.recoveryRef, Key: c.recoveryKey}, OwnerFeeSignerPinV1{Ref: c.recipientRef, Key: c.recipientKey}, states)
}
func (c *AtomicFeeV5ExitClient) HasStockAttemptJournal() bool {
	return c != nil && c.journal.Matches(OwnerFeeLaneV1, c.release, c.symbol, c.releaseEpoch)
}
func (c *AtomicFeeV5ExitClient) DiscardStockAttemptPermit(planSHA string) {
	if c != nil {
		c.journal.DiscardPermit(planSHA)
	}
}
func (c *AtomicFeeV5ExitClient) ClaimStockExit(l OwnerFeeRecoveryLeaseV5, r AtomicFeeV5ExitRequest, p StockAttemptPinsV1, states [2]NativePlanVerifiedPrestateV1) error {
	if !c.HasStockAttemptJournal() || !c.bound(l) || r.Symbol != c.symbol {
		return ErrAuthority
	}
	q, e := OwnAtomicFeeV5ExitRequest(r)
	if e != nil {
		return e
	}
	outer, e := DecodeOwnerFeeExitPlanV1(q.Plan)
	if e != nil {
		return e
	}
	i, e := DecodeAtomicV3ExitPlan(outer.InnerExitPlan)
	if e != nil || !c.kindAllowed(i.Kind) {
		return ErrAuthority
	}
	rec := OwnerFeeSignerPinV1{}
	if i.Kind != "CANCEL" {
		if !l.MatchesCommitment(c.originalLeaseSHA) {
			return ErrAuthority
		}
		rec = OwnerFeeSignerPinV1{Ref: c.recipientRef, Key: c.recipientKey}
	}
	b, e := json.Marshal(q)
	if e != nil || len(b) > 512<<10 {
		return ErrAuthority
	}
	return stockAttemptClientClaimV1(c.journal, "V5_EXIT", b, p, StockAttemptPreparationV1{}, ownerModeDigestV3([]byte(l.token)), c.writer, l.epoch, OwnerFeeSignerPinV1{Ref: c.checkpointRef, Key: c.checkpointKey}, OwnerFeeSignerPinV1{Ref: c.recoveryRef, Key: c.recoveryKey}, rec, states)
}

func (c *AtomicV3Client) MatchesRetainedStockOriginal(kind string, plan []byte) bool {
	return c != nil && c.journal.matchesRetained("V3_"+kind, plan)
}
func (c *AtomicFeeV5CumulativeClient) MatchesRetainedStockOriginal(plan []byte) bool {
	return c != nil && c.journal.matchesRetained("V5_OPEN", plan)
}
func (c *AtomicFeeV5ExitClient) MatchesRetainedStockOriginal(plan []byte) bool {
	return c != nil && c.journal.matchesRetained("V5_EXIT", plan)
}

func (c *AtomicV3Client) OwnStockExitPins(p StockAttemptPinsV1) (StockAttemptPinsV1, error) {
	if !c.HasStockAttemptJournal() {
		return StockAttemptPinsV1{}, ErrAuthority
	}
	p.Checkpoint, p.Recovery, p.Recipient = OwnerFeeSignerPinV1{Ref: c.checkpointRef, Key: c.checkpointKey}, OwnerFeeSignerPinV1{Ref: c.recoveryRef, Key: c.recoveryKey}, OwnerFeeSignerPinV1{}
	owned, ok := ownStockAttemptPinsV1(p, "V3_EXIT")
	if !ok {
		return StockAttemptPinsV1{}, ErrAuthority
	}
	return owned, nil
}
func (c *AtomicV3Client) VerifyStockExitAdmission(l Lease, r AtomicV3ExitRequest, p StockAttemptPinsV1, nowMillis int64) (AtomicV3ExitPlan, error) {
	var z AtomicV3ExitPlan
	if !c.HasStockAttemptJournal() || !c.bound(l) || r.Symbol != c.symbol || len(r.Plan) == 0 || len(r.Plan) > 16384 || len(r.FirstSignature) != 64 || len(r.PolicySignature) != 64 || len(r.CheckpointManifest) == 0 || len(r.CheckpointManifest) > 8192 || len(r.CheckpointSignature) != 64 || len(r.SecondSignature) > 64 || len(r.ClearingSignature) > 64 || len(r.MatchSignature) > 64 {
		return z, ErrAuthority
	}
	p, e := c.OwnStockExitPins(p)
	if e != nil {
		return z, e
	}
	b, e := json.Marshal(r)
	if e != nil || len(b) > 48<<10 {
		return z, ErrAuthority
	}
	_, in, ok := verifyStockAttemptProofV1(StockAttemptProofV1{Kind: "V3_EXIT", Request: b, Pins: p}, ownerModeDigestV3([]byte(l.token)), nowMillis)
	if !ok || in.release != c.release || in.epoch != c.releaseEpoch || in.symbol != c.symbol || in.writer != c.writer || in.generation != l.epoch {
		return z, ErrAuthority
	}
	return DecodeAtomicV3ExitPlan(in.plan)
}
func (c *AtomicV3Client) StockAttemptJournalConfigured() bool { return c != nil && c.journal != nil }
func (c *AtomicFeeV5CumulativeClient) StockAttemptJournalConfigured() bool {
	return c != nil && c.journal != nil
}
func (c *AtomicFeeV5ExitClient) StockAttemptJournalConfigured() bool {
	return c != nil && c.journal != nil
}

func (c *AtomicV3Client) SharesStockAttemptJournal(other *AtomicV3Client) bool {
	return c != nil && other != nil && c.journal != nil && c.journal == other.journal && c.HasStockAttemptJournal() && other.HasStockAttemptJournal()
}
func (c *AtomicV3Client) MatchesRetainedStockAttempt(v StockRetainedAttemptV1) bool {
	return c != nil && c.journal.matchesRetainedAttempt(v)
}
func (c *AtomicFeeV5CumulativeClient) MatchesRetainedStockAttempt(v StockRetainedAttemptV1) bool {
	return c != nil && c.journal.matchesRetainedAttempt(v)
}
func (c *AtomicFeeV5ExitClient) MatchesRetainedStockAttempt(v StockRetainedAttemptV1) bool {
	return c != nil && c.journal.matchesRetainedAttempt(v)
}
