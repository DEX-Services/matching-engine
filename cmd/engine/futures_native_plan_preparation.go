package main

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

// Fixed protected source roles, separately injected by the deployment.
// No user token, arbitrary SQL, fallback, generic signer or live mounting.
type standardV3NativePrestateReader interface {
	ReadStockNativePrestate(context.Context, wallet.Lease) ([]byte, error)
}
type standardBI2XNativePrestateReader interface {
	ReadBI2XNativePrestate(context.Context, wallet.BI2XAtomicRecoveryLeaseV1) ([]byte, error)
}
type standardFeeV5NativePrestateReader interface {
	ReadFeeNativePrestate(context.Context, wallet.OwnerFeeRecoveryLeaseV5) ([]byte, error)
}
type standardNativePlanReadBinding struct {
	scope futuresV2Scope
	epoch int64
	pin   wallet.NativePlanPrestatePinV1
	read  func(context.Context) ([]byte, error)
}

func nativePlanPinMatches(s futuresV2Scope, epoch int64, p wallet.NativePlanPrestatePinV1) bool {
	return !s.DrainOnly && epoch > 0 && p.ReleaseEpoch == epoch && p.ReleaseRef == s.Release && p.Symbol == s.Symbol && p.WriterID == s.Writer && p.WriterGeneration == s.Epoch && p.CheckpointRef == s.Checkpoint
}
func bindStockNativePrestate(s futuresV2Scope, epoch int64, p wallet.NativePlanPrestatePinV1, l wallet.Lease, r standardV3NativePrestateReader) (standardNativePlanReadBinding, error) {
	if !nativePlanPinMatches(s, epoch, p) || p.Version != 3 || p.Lane != wallet.NativeStockPlanLaneV1 || !standardV3RecoveryReaderPresent(r) || !l.Matches(s.Symbol, s.Writer, s.Epoch) || !l.MatchesCommitment(p.LeaseSHA256) {
		return standardNativePlanReadBinding{}, errV2LaneAuthority
	}
	if len(p.CheckpointSigner) != 32 {
		return standardNativePlanReadBinding{}, errV2LaneAuthority
	}
	p.CheckpointSigner = bytes.Clone(p.CheckpointSigner)
	return standardNativePlanReadBinding{s, epoch, p, func(ctx context.Context) ([]byte, error) { return r.ReadStockNativePrestate(ctx, l) }}, nil
}
func bindBI2XNativePrestate(s futuresV2Scope, epoch int64, p wallet.NativePlanPrestatePinV1, l wallet.BI2XAtomicRecoveryLeaseV1, r standardBI2XNativePrestateReader) (standardNativePlanReadBinding, error) {
	if !nativePlanPinMatches(s, epoch, p) || p.Version != 4 || p.Lane != wallet.BI2XAtomicCustodyLaneV1 || !standardV3RecoveryReaderPresent(r) || !l.Matches(s.Symbol, s.Writer, s.Epoch) || !l.MatchesCommitment(p.LeaseSHA256) {
		return standardNativePlanReadBinding{}, errV2LaneAuthority
	}
	if len(p.CheckpointSigner) != 32 {
		return standardNativePlanReadBinding{}, errV2LaneAuthority
	}
	p.CheckpointSigner = bytes.Clone(p.CheckpointSigner)
	return standardNativePlanReadBinding{s, epoch, p, func(ctx context.Context) ([]byte, error) { return r.ReadBI2XNativePrestate(ctx, l) }}, nil
}
func bindFeeNativePrestate(s futuresV2Scope, epoch int64, p wallet.NativePlanPrestatePinV1, l wallet.OwnerFeeRecoveryLeaseV5, r standardFeeV5NativePrestateReader) (standardNativePlanReadBinding, error) {
	if !nativePlanPinMatches(s, epoch, p) || p.Version != 5 || p.Lane != wallet.OwnerFeeLaneV1 || !standardV3RecoveryReaderPresent(r) || !l.Matches(s.Symbol, s.Writer, s.Epoch) || !l.MatchesCommitment(p.LeaseSHA256) {
		return standardNativePlanReadBinding{}, errV2LaneAuthority
	}
	if len(p.CheckpointSigner) != 32 {
		return standardNativePlanReadBinding{}, errV2LaneAuthority
	}
	p.CheckpointSigner = bytes.Clone(p.CheckpointSigner)
	return standardNativePlanReadBinding{s, epoch, p, func(ctx context.Context) ([]byte, error) { return r.ReadFeeNativePrestate(ctx, l) }}, nil
}

type standardNativePlanPreparationInput struct {
	checkpoint, checkpointSignature, grant, grantSignature []byte
	preparationPin                                         wallet.NativePlanPreparationPinV1
	feeTerms                                               wallet.NativePlanPreparationTermsV1
	mark                                                   *wallet.NativePlanPreparationMarkV1
	observation                                            *standardBI2XAtomicObservation
}

// Return canonical proposal bytes only. There is no settlement or positive
// receipt, no authority to submit, no plan signing and no historical outcome
// fallback. Every read must obtain current role-verified native source.
func (b standardNativePlanReadBinding) prepare(ctx context.Context, in standardNativePlanPreparationInput) ([]byte, error) {
	return b.prepareRecipientMode(ctx, in, false)
}

// Separate explicit fee current-recipient proposal; no current recipient
// signature is minted here. Only the actual protected V5 source can later
// support the independent current posting-recipient signer.
func (b standardNativePlanReadBinding) prepareCurrentFeeRecipient(ctx context.Context, in standardNativePlanPreparationInput) ([]byte, error) {
	if b.pin.Version != 5 || b.pin.Lane != wallet.OwnerFeeLaneV1 {
		return nil, errV2LaneAuthority
	}
	return b.prepareRecipientMode(ctx, in, true)
}
func (b standardNativePlanReadBinding) prepareRecipientMode(ctx context.Context, in standardNativePlanPreparationInput, current bool) ([]byte, error) {
	return b.prepareMode(ctx, in, current, false, nil)
}

// This proof is supplied only after independent final admission. It must
// match the exact newly prepared plan and both complete current reads.
type standardFeeCumulativeFinalProof struct {
	plan, proof, signature []byte
	signer                 wallet.OwnerFeeSignerPinV1
}

func (b standardNativePlanReadBinding) prepareCumulativeFee(ctx context.Context, in standardNativePlanPreparationInput, final *standardFeeCumulativeFinalProof) ([]byte, error) {
	if b.pin.Version != 5 || b.pin.Lane != wallet.OwnerFeeLaneV1 {
		return nil, errV2LaneAuthority
	}
	return b.prepareMode(ctx, in, true, true, final)
}
func (b standardNativePlanReadBinding) prepareMode(ctx context.Context, in standardNativePlanPreparationInput, current, cumulative bool, final *standardFeeCumulativeFinalProof, capture ...*[2]wallet.NativePlanVerifiedPrestateV1) ([]byte, error) {
	return b.prepareModeRaw(ctx, in, current, cumulative, final, nil, capture...)
}

// Only the actual bounded V4 native preparation can retain the two full
// raw source readers. A caller cannot supply replacement read bytes.
func (b standardNativePlanReadBinding) prepareBI2XZeroCapture(ctx context.Context, in standardNativePlanPreparationInput, raw *[2][]byte) ([]byte, error) {
	if b.pin.Version != 4 || b.pin.Lane != wallet.BI2XAtomicCustodyLaneV1 || raw == nil {
		return nil, errV2LaneAuthority
	}
	*raw = [2][]byte{}
	return b.prepareModeRaw(ctx, in, false, false, nil, raw)
}
func (b standardNativePlanReadBinding) prepareModeRaw(ctx context.Context, in standardNativePlanPreparationInput, current, cumulative bool, final *standardFeeCumulativeFinalProof, captureRaw *[2][]byte, capture ...*[2]wallet.NativePlanVerifiedPrestateV1) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || b.read == nil || !nativePlanPinMatches(b.scope, b.epoch, b.pin) || len(b.pin.CheckpointSigner) != 32 || len(in.preparationPin.Signer) != 32 || len(in.checkpoint) == 0 || len(in.checkpoint) > 8192 || len(in.checkpointSignature) != 64 || len(in.grant) == 0 || len(in.grant) > 128<<10 || len(in.grantSignature) != 64 || len(in.feeTerms.Taker) > 8192 || len(in.feeTerms.Makers) > wallet.OwnerModeMaxFillsV3 {
		return nil, errV2LaneAuthority
	}
	for _, m := range in.feeTerms.Makers {
		if len(m) > 8192 {
			return nil, errV2LaneAuthority
		}
	}
	if b.pin.Version == 4 {
		if in.mark == nil || in.observation == nil || len(in.mark.Signature) != 64 {
			return nil, errV2LaneAuthority
		}
		mark := *in.mark
		mark.Signature = bytes.Clone(mark.Signature)
		ob := in.observation
		ob.mu.Lock()
		if ob.used || len(ob.readerLease) == 0 || len(ob.readerLease) > 8192 || len(ob.pin.MarkSigner) != 32 {
			ob.mu.Unlock()
			return nil, errV2LaneAuthority
		}
		mark.MarkSignerRef, mark.HostRef, mark.ReaderPolicySHA256 = ob.pin.MarkSignerRef, ob.pin.HostRef, ob.pin.ReaderPolicySHA256
		mark.MarkSigner, mark.Observation = bytes.Clone(ob.pin.MarkSigner), ob.observation
		ob.mu.Unlock()
		in.mark = &mark
	} else if in.mark != nil || in.observation != nil {
		return nil, errV2LaneAuthority
	}
	b.pin.CheckpointSigner = bytes.Clone(b.pin.CheckpointSigner)
	in.preparationPin.Signer = bytes.Clone(in.preparationPin.Signer)
	in.checkpoint, in.checkpointSignature, in.grant, in.grantSignature = bytes.Clone(in.checkpoint), bytes.Clone(in.checkpointSignature), bytes.Clone(in.grant), bytes.Clone(in.grantSignature)
	in.feeTerms.Taker = bytes.Clone(in.feeTerms.Taker)
	makers := make([][]byte, len(in.feeTerms.Makers))
	for j, m := range in.feeTerms.Makers {
		makers[j] = bytes.Clone(m)
	}
	in.feeTerms.Makers = makers
	if final != nil {
		if !cumulative || len(final.plan) == 0 || len(final.plan) > 1<<20 || len(final.proof) == 0 || len(final.proof) > 262144 || len(final.signature) != 64 || len(final.signer.Key) != 32 {
			return nil, errV2LaneAuthority
		}
		f := *final
		f.plan, f.proof, f.signature = bytes.Clone(f.plan), bytes.Clone(f.proof), bytes.Clone(f.signature)
		f.signer.Key = bytes.Clone(f.signer.Key)
		final = &f
	}
	// Untrusted hints can only shorten the existing bounded read budget.
	var cp, grant struct {
		ExpiresUnix int64 `json:"expiresUnix"`
	}
	if json.Unmarshal(in.checkpoint, &cp) != nil || json.Unmarshal(in.grant, &grant) != nil || cp.ExpiresUnix < 1 || grant.ExpiresUnix < 1 {
		return nil, errV2LaneAuthority
	}
	expiry := min(b.pin.ExpiresUnix, cp.ExpiresUnix, grant.ExpiresUnix)
	if in.mark != nil {
		expiry = min(expiry, in.mark.Mark.ExpiresMillis/1000)
	}
	if final != nil {
		var hint struct {
			ExpiresUnix int64 `json:"expiresUnix"`
		}
		if json.Unmarshal(final.proof, &hint) != nil || hint.ExpiresUnix < 1 {
			return nil, errV2LaneAuthority
		}
		expiry = min(expiry, hint.ExpiresUnix)
	}
	bounded, finish := context.WithTimeout(ctx, 12*time.Second)
	defer finish()
	checked, stop := context.WithDeadline(bounded, time.Unix(expiry, 0))
	defer stop()
	read := func() (wallet.NativePlanVerifiedPrestateV1, []byte, error) {
		var zero wallet.NativePlanVerifiedPrestateV1
		if checked.Err() != nil {
			return zero, nil, wallet.ErrUnknown
		}
		once, done := context.WithTimeout(checked, 5*time.Second)
		defer done()
		raw, e := b.read(once)
		if e != nil || once.Err() != nil || len(raw) == 0 || len(raw) > 4<<20 {
			return zero, nil, wallet.ErrUnknown
		}
		raw = bytes.Clone(raw)
		var v wallet.NativePlanVerifiedPrestateV1
		if cumulative {
			v, e = wallet.VerifyNativeFeeCumulativePrestateV1(b.pin, raw, in.checkpoint, in.checkpointSignature, time.Now().UTC().Unix())
		} else {
			v, e = wallet.VerifyNativePlanPrestateV1(b.pin, raw, in.checkpoint, in.checkpointSignature, time.Now().UTC().Unix())
		}
		if e != nil || once.Err() != nil {
			return zero, nil, wallet.ErrUnknown
		}
		return v, raw, nil
	}
	v, raw, e := read()
	if e != nil {
		return nil, e
	}
	now := time.Now().UTC()
	if in.mark != nil {
		in.mark.NowMillis = now.UnixMilli()
	}
	prepare := func(v wallet.NativePlanVerifiedPrestateV1, now time.Time) (wallet.NativePlanPreparedV1, error) {
		if cumulative {
			p, e := wallet.PrepareNativeOwnerFeeCumulativeV1(v, in.preparationPin, in.grant, in.grantSignature, in.feeTerms, now.Unix())
			if e != nil {
				return p, e
			}
			if final != nil {
				if !bytes.Equal(p.Raw, final.plan) {
					return wallet.NativePlanPreparedV1{}, errV2LaneAuthority
				}
				if _, e = wallet.VerifyOwnerFeeRecipientsAgainstCumulativePrestateV1(v, final.plan, final.proof, final.signature, final.signer, now.Unix()); e != nil {
					return wallet.NativePlanPreparedV1{}, e
				}
			}
			return p, nil
		}
		if current {
			return wallet.PrepareNativeOwnerFeeCurrentRecipientV1(v, in.preparationPin, in.grant, in.grantSignature, in.feeTerms, now.Unix())
		}
		return wallet.PrepareNativeOwnerModeV1(v, in.preparationPin, in.grant, in.grantSignature, in.feeTerms, in.mark, now.Unix())
	}
	plan, e := prepare(v, now)
	if e != nil || checked.Err() != nil {
		return nil, wallet.ErrUnknown
	}
	rows, ok := v.CurrentBook(time.Now().UTC().Unix())
	if !ok {
		return nil, wallet.ErrUnknown
	}
	ref, e := restoreVerifiedStandardV3Book(b.scope.Symbol, rows)
	if e != nil {
		return nil, e
	}
	defer ref.Stop() // private, no settlement, never installed into live lane
	compare := func() bool {
		now := time.Now().UTC().Unix()
		if b.pin.Version == 4 {
			marked, e := wallet.DecodeBI2XAtomicPlanV1(plan.Raw)
			if e != nil || checkBI2XAtomicOpeningMirror(ref, b.scope, b.epoch, marked, now) != nil {
				return false
			}
			// Same actual protected sample, never re-fetch or consume here. Native
			// dispatch must claim it exactly once later, after final approvals.
			ob := in.observation
			ob.mu.Lock()
			defer ob.mu.Unlock()
			return !ob.used && len(ob.readerLease) > 0 && len(ob.readerLease) <= 8192 && ob.verifyMarkedPlan(marked) == nil
		}
		return checkStandardV2OwnerModeMirror(ref, b.scope, b.epoch, plan.Core, now) == nil
	}
	if !compare() || checked.Err() != nil {
		return nil, wallet.ErrUnknown
	}
	again, second, e := read()
	if e != nil || !bytes.Equal(raw, second) {
		return nil, wallet.ErrUnknown
	}
	now = time.Now().UTC()
	if in.mark != nil {
		in.mark.NowMillis = now.UnixMilli()
	}
	same, e := prepare(again, now)
	if e != nil || !bytes.Equal(plan.Raw, same.Raw) || checked.Err() != nil || !compare() || checked.Err() != nil {
		return nil, wallet.ErrUnknown
	}
	if len(capture) == 1 && capture[0] != nil {
		*capture[0] = [2]wallet.NativePlanVerifiedPrestateV1{v, again}
	}
	if captureRaw != nil {
		*captureRaw = [2][]byte{bytes.Clone(raw), bytes.Clone(second)}
	}
	return bytes.Clone(plan.Raw), nil
}
