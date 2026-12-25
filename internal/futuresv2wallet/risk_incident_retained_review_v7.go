package futuresv2wallet

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"time"
)

// Explicit versioned canonical retained evidence DTO, never serialize or
// accept an opaque verifier-produced Deferred result. All proof pins are
// independently authenticated by the separately configured approved
// provider; a digest computed from native readback is not that authority.
type RiskIncidentRetainedDeferredProofV7 struct {
	Original        []byte                          `json:"original"`
	Pin             RiskDeferredOriginalReviewPinV7 `json:"pin"`
	Ledger          RiskNativeLedgerPinV1           `json:"ledger"`
	ThroughSequence int64                           `json:"throughSequence"`
}
type RiskIncidentRetainedEntryProofV7 struct {
	EffectID                    string                               `json:"effectId"`
	Receipt                     RiskNativeEffectPinV1                `json:"receipt"`
	Approval                    RiskDeferredOriginalApprovalPinV7    `json:"approval"`
	Composition                 RiskDeferredOriginalApprovalPinV7    `json:"composition"`
	CheckpointRosterSHA256      string                               `json:"checkpointRosterSha256"`
	CheckpointRosterProofSHA256 string                               `json:"checkpointRosterProofSha256"`
	Operation                   *RiskDeferredOriginalApprovalPinV7   `json:"operation"`
	Coverage                    *RiskDeferredOriginalApprovalPinV7   `json:"coverage"`
	PairedPrice                 *RiskPairedPinV2                     `json:"pairedPrice"`
	Funded                      *RiskNativeFundedReadPinV7           `json:"funded"`
	Deferred                    *RiskIncidentRetainedDeferredProofV7 `json:"deferred"`
	Marker                      *RiskIncidentMarkerReviewPinV7       `json:"marker"`
	Disbursements               RiskIncidentDisbursementsPinV7       `json:"disbursements"`
}
type RiskIncidentRetainedReviewProofV7 struct {
	Version                            int                                `json:"version"`
	Scope                              RiskIncidentOriginalReadScopeV7    `json:"scope"`
	OriginalReadSHA256                 string                             `json:"originalReadSha256"`
	IndependentReadApprovalProofSHA256 string                             `json:"independentReadApprovalProofSha256"`
	IndependentReadProofSHA256         string                             `json:"independentReadProofSha256"`
	IndependentCurrentHeadsProofSHA256 string                             `json:"independentCurrentHeadsProofSha256"`
	NamespaceSHA256                    string                             `json:"namespaceSha256"`
	Start                              RiskDeferredOriginalApprovalPinV7  `json:"start"`
	CurrentHeads                       []RiskIncidentCurrentHeadProofV7   `json:"currentHeads"`
	Ledger                             RiskNativeLedgerPinV1              `json:"ledger"`
	Entries                            []RiskIncidentRetainedEntryProofV7 `json:"entries"`
	Payables                           []RiskNativePayableOriginalPinV7   `json:"payables"`
	PayableRoster                      RiskNativePayableRosterPinV7       `json:"payableRoster"`
}

func retainedIncidentDTOShapeV7(v RiskIncidentRetainedReviewProofV7) bool {
	if v.Version != 7 || !v.Scope.Valid() || len(v.Entries) != int(v.Scope.ExpectedSequence) || len(v.CurrentHeads) != len(v.Scope.CheckpointRoster) || len(v.Payables) > 8192 || !ownerModeDigestsV3(v.OriginalReadSHA256, v.IndependentReadApprovalProofSHA256, v.IndependentReadProofSHA256, v.IndependentCurrentHeadsProofSHA256, v.NamespaceSHA256) {
		return false
	}
	total := 0
	for i, x := range v.Entries {
		if !ownerModeIDsV3(x.EffectID) || len(x.Disbursements.Rows) > 8192 || len(x.Disbursements.ActualPostCustody) > 4096 || len(x.Disbursements.ActualPostClearing) > 4096 {
			return false
		}
		total += len(x.Disbursements.Rows) + len(x.Disbursements.ActualPostCustody) + len(x.Disbursements.ActualPostClearing)
		if total > 32768 {
			return false
		}
		if x.Marker != nil && len(x.Marker.Plan.ActualFundedOriginalSHA256) > 8192 {
			return false
		}
		if d := x.Deferred; d != nil {
			if x.Funded != nil || len(d.Original) == 0 || len(d.Original) > RiskDeferredOriginalReadbackMaxV7 || d.ThroughSequence <= int64(i) || d.ThroughSequence > int64(len(v.Entries)) || d.Ledger.Start != v.Ledger.Start || !d.Pin.Scope.Valid() || d.Pin.Scope.EffectID != x.EffectID || d.Pin.CurrentLedgerProofSHA256 != d.Ledger.CurrentIndependentLedgerProofSHA256 {
				return false
			}
		}
	}
	return true
}

// Produce canonical transport data only, not signing or authenticating
// a proof. Protected approval/independent expected digest must be external.
func EncodeRiskIncidentRetainedReviewProofV7(v RiskIncidentRetainedReviewProofV7) ([]byte, error) {
	if !retainedIncidentDTOShapeV7(v) {
		return nil, ErrRiskIncidentRetainedObservationV7
	}
	raw, e := json.Marshal(v)
	if e != nil || len(raw) > RiskIncidentRetainedProofMaxV7 {
		return nil, ErrRiskIncidentRetainedObservationV7
	}
	return raw, nil
}
func DecodeRiskIncidentRetainedReviewProofV7(raw []byte) (RiskIncidentRetainedReviewProofV7, error) {
	var z RiskIncidentRetainedReviewProofV7
	if len(raw) == 0 || len(raw) > RiskIncidentRetainedProofMaxV7 || !ownerModeDecodeV3(bytes.Clone(raw), &z, RiskIncidentRetainedProofMaxV7) || !retainedIncidentDTOShapeV7(z) {
		return RiskIncidentRetainedReviewProofV7{}, ErrRiskIncidentRetainedObservationV7
	}
	return z, nil
}

func retainedDeferredScopeV7(d RiskDeferredOriginalReadScopeV7, s RiskIncidentOriginalReadScopeV7) bool {
	// Fixed separately authenticated CURRENT recovery permission. Do not
	// make an expired old writer/read permission current. Retain its exact
	// original financial evidence; only a valid current read horizon.
	return d.ReleaseRef == s.ReleaseRef && d.ReleaseEpoch == s.ReleaseEpoch && d.Lane == s.Lane && d.Symbol == s.Symbol && d.IncidentID == s.IncidentID && d.WriterID == s.WriterID && d.WriterGeneration == s.WriterGeneration && d.LeaseSHA256 == s.LeaseSHA256 && d.ExpiresUnix >= s.ExpiresUnix
}

// Actual retained provider handoff composed with the existing strict
// original native incident verifier. Rehydrate each needed opaque deferred
// original only from actual independently retained raw + its real ledger
// prefix proof. No optimistic, default or caller-chosen economics.
func VerifyRiskIncidentRetainedObservationV7(ctx context.Context, raw []byte, p RiskIncidentRetainedObservationPinV7) (RiskIncidentVerifiedOriginalV7, error) {
	var z RiskIncidentVerifiedOriginalV7
	fail := ErrRiskIncidentRetainedObservationV7
	p, ok := OwnRiskIncidentRetainedObservationPinV7(p)
	if !ok || ctx == nil || ctx.Err() != nil || time.Now().UTC().Unix() >= p.ExpiresUnix {
		return z, fail
	}
	checked, end := context.WithDeadline(ctx, time.Unix(p.ExpiresUnix, 0))
	defer end()
	observation, e := DecodeRiskIncidentRetainedObservationV7(raw, p, time.Now().UTC().Unix())
	if e != nil || checked.Err() != nil {
		return z, fail
	}
	v, e := DecodeRiskIncidentRetainedReviewProofV7(observation.RetainedProofOriginal)
	if e != nil || checked.Err() != nil || !reflect.DeepEqual(v.Scope, p.Scope) || v.OriginalReadSHA256 != p.OriginalReadSHA256 {
		return z, fail
	}
	native, e := DecodeRiskIncidentOriginalReadbackV7(observation.NativeOriginal, p.Scope)
	if e != nil || checked.Err() != nil || len(native.Originals) != len(v.Entries) {
		return z, fail
	}
	entries := make([]RiskNativeEffectInputV1, len(native.Originals))
	review := RiskIncidentOriginalReviewPinV7{Scope: v.Scope, OriginalReadSHA256: v.OriginalReadSHA256, IndependentReadApprovalProofSHA256: v.IndependentReadApprovalProofSHA256, IndependentReadProofSHA256: v.IndependentReadProofSHA256, IndependentCurrentHeadsProofSHA256: v.IndependentCurrentHeadsProofSHA256, NamespaceSHA256: v.NamespaceSHA256, Start: v.Start, CurrentHeads: v.CurrentHeads, Ledger: v.Ledger, Entries: make([]RiskIncidentEntryReviewPinV7, len(v.Entries)), Payables: v.Payables, PayableRoster: v.PayableRoster}
	for j, x := range native.Originals {
		q := v.Entries[j]
		if q.EffectID != x.EffectID || (x.DeferredTimingSHA256 != nil) != (q.Deferred != nil) {
			return z, fail
		}
		entries[j] = RiskNativeEffectInputV1{x.OriginalReceipt, x.NativeFacts, x.CurrentRank, q.Receipt}
		review.Entries[j] = RiskIncidentEntryReviewPinV7{EffectID: q.EffectID, Receipt: q.Receipt, Approval: q.Approval, Composition: q.Composition, CheckpointRosterSHA256: q.CheckpointRosterSHA256, CheckpointRosterProofSHA256: q.CheckpointRosterProofSHA256, Operation: q.Operation, Coverage: q.Coverage, PairedPrice: q.PairedPrice, Funded: q.Funded, Marker: q.Marker, Disbursements: q.Disbursements}
	}
	for j, q := range v.Entries {
		if checked.Err() != nil || time.Now().UTC().Unix() >= p.ExpiresUnix {
			return z, fail
		}
		if d := q.Deferred; d != nil {
			if !retainedDeferredScopeV7(d.Pin.Scope, p.Scope) || d.Pin.NamespaceSHA256 != v.NamespaceSHA256 || d.Ledger.Start != v.Ledger.Start || d.ThroughSequence <= int64(j) || d.ThroughSequence > int64(len(entries)) {
				return z, fail
			}
			actual, e := VerifyRiskDeferredOriginalV7(native.StartOriginal, entries[:int(d.ThroughSequence)], d.Ledger, j, d.Original, d.Pin)
			if e != nil || checked.Err() != nil || !actual.valid || actual.sharedSHA != riskIncidentSharedEntrySHA7(native.Originals[j]) || actual.timingSHA != *native.Originals[j].DeferredTimingSHA256 {
				return z, fail
			}
			review.Entries[j].Deferred = &actual
		}
	}
	if checked.Err() != nil {
		return z, fail
	}
	result, e := VerifyRiskIncidentOriginalV7(checked, observation.NativeOriginal, review)
	if e != nil || checked.Err() != nil || time.Now().UTC().Unix() >= p.ExpiresUnix {
		return z, fail
	}
	return result, nil
}
