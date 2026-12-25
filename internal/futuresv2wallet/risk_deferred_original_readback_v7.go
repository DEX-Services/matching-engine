package futuresv2wallet

import (
	"bytes"
	"encoding/json"
)

const RiskDeferredOriginalReadbackMaxV7 = 8 << 20
const RiskDeferredOriginalReadPathV7 = "/internal/v7/futures/risk/deferred/original"

// Expected exact independently configured read-only scope, not a grant,
// signed current head or current balance. OriginalPlanSHA256 is the actual
// original paired-plan digest, never the new deferred payable plan digest.
type RiskDeferredOriginalReadScopeV7 struct {
	ReleaseRef         string `json:"releaseRef"`
	ReleaseEpoch       int64  `json:"releaseEpoch"`
	Lane               string `json:"lane"`
	Symbol             string `json:"symbol"`
	WriterID           string `json:"writerId"`
	WriterGeneration   int64  `json:"writerGeneration"`
	LeaseSHA256        string `json:"leaseSha256"`
	IncidentID         string `json:"incidentId"`
	EffectID           string `json:"effectId"`
	OriginalPlanSHA256 string `json:"originalPlanSha256"`
	ExpiresUnix        int64  `json:"expiresUnix"`
}

func (s RiskDeferredOriginalReadScopeV7) Valid() bool {
	return s.ReleaseEpoch > 0 && s.WriterGeneration > 0 && s.ExpiresUnix > 0 && s.ExpiresUnix <= 999999999999 && ownerModeIDsV3(s.ReleaseRef, s.WriterID, s.IncidentID, s.EffectID) && ownerModeDigestsV3(s.LeaseSHA256, s.OriginalPlanSHA256) && ((s.Lane == "STOCK_NINE" && ownerModeStockV3(s.Symbol)) || (s.Lane == "BI2X_ONLY" && s.Symbol == "BI2X-BI2XUSD"))
}

type RiskDeferredOriginalReadRequestV7 struct {
	Symbol     string `json:"symbol"`
	IncidentID string `json:"incidentId"`
	EffectID   string `json:"effectId"`
}

// Exact native 49-column row, with original bytea content retained byte for
// byte. Only the two independently proven zero-claim alternatives may be nil.
// This raw projection is NOT signed current risk or financial authority.
type RiskDeferredOriginalReadbackV7 struct {
	FundedOriginal                         []byte `json:"fundedOriginal"`
	FundedPlanOriginal                     []byte `json:"fundedPlanOriginal"`
	FundedSignerRef                        string `json:"fundedSignerRef"`
	FundedKeyDigest                        []byte `json:"fundedKeyDigest"`
	FundedSignature                        []byte `json:"fundedSignature"`
	WillingConsentOriginal                 []byte `json:"willingConsentOriginal"`
	WillingKeyDigest                       []byte `json:"willingKeyDigest"`
	WillingSignature                       []byte `json:"willingSignature"`
	PairedPlanOriginal                     []byte `json:"pairedPlanOriginal"`
	PairedProofDigest                      []byte `json:"pairedProofDigest"`
	PairedSignerRef                        string `json:"pairedSignerRef"`
	PairedKeyDigest                        []byte `json:"pairedKeyDigest"`
	PairedSignature                        []byte `json:"pairedSignature"`
	PayablePlanOriginal                    []byte `json:"payablePlanOriginal"`
	PayableSignerRef                       string `json:"payableSignerRef"`
	PayableKeyDigest                       []byte `json:"payableKeyDigest"`
	PayableSignature                       []byte `json:"payableSignature"`
	BeneficiaryConsentOriginal             []byte `json:"beneficiaryConsentOriginal"`
	BeneficiaryKeyDigest                   []byte `json:"beneficiaryKeyDigest"`
	BeneficiarySignature                   []byte `json:"beneficiarySignature"`
	TimingPostingOriginal                  []byte `json:"timingPostingOriginal"`
	DebtorCashOriginal                     []byte `json:"debtorCashOriginal"`
	WillingCashOriginal                    []byte `json:"willingCashOriginal"`
	BeneficiaryClaimOriginal               []byte `json:"beneficiaryClaimOriginal"`
	ClearingClaimOriginal                  []byte `json:"clearingClaimOriginal"`
	ReceiptOriginal                        []byte `json:"receiptOriginal"`
	NativeFactsOriginal                    []byte `json:"nativeFactsOriginal"`
	SameXidWitnessOriginal                 []byte `json:"sameXidWitnessOriginal"`
	SourceWitnessOriginal                  []byte `json:"sourceWitnessOriginal"`
	PreSourceOriginal                      []byte `json:"preSourceOriginal"`
	PreBookOriginal                        []byte `json:"preBookOriginal"`
	PostSourceOriginal                     []byte `json:"postSourceOriginal"`
	PostBookOriginal                       []byte `json:"postBookOriginal"`
	OutboxOriginal                         []byte `json:"outboxOriginal"`
	SettlementApprovalOriginal             []byte `json:"settlementApprovalOriginal"`
	SettlementSignerRef                    string `json:"settlementSignerRef"`
	SettlementKeyDigest                    []byte `json:"settlementKeyDigest"`
	SettlementSignature                    []byte `json:"settlementSignature"`
	CompositionApprovalOriginal            []byte `json:"compositionApprovalOriginal"`
	CompositionSignerRef                   string `json:"compositionSignerRef"`
	CompositionKeyDigest                   []byte `json:"compositionKeyDigest"`
	CompositionSignature                   []byte `json:"compositionSignature"`
	CompositionCheckpointRosterOriginal    []byte `json:"compositionCheckpointRosterOriginal"`
	CompositionCheckpointRosterProofDigest []byte `json:"compositionCheckpointRosterProofDigest"`
	ClearingFundingRef                     string `json:"clearingFundingRef"`
	ClearingFundingDigest                  []byte `json:"clearingFundingDigest"`
	ClearingCustodySourceDigest            []byte `json:"clearingCustodySourceDigest"`
	ClearingFundingApprovalRef             string `json:"clearingFundingApprovalRef"`
	ClearingFundedRaw                      string `json:"clearingFundedRaw"`
}
type riskDeferredOriginalEventV7 struct {
	Version                   int    `json:"version"`
	EffectID                  string `json:"effectId"`
	IncidentID                string `json:"incidentId"`
	Lane                      string `json:"lane"`
	ReleaseRef                string `json:"releaseRef"`
	ReleaseEpoch              int64  `json:"releaseEpoch"`
	Symbol                    string `json:"symbol"`
	Kind                      string `json:"kind"`
	DispatchNo                int64  `json:"dispatchNo"`
	GrantRef                  string `json:"grantRef"`
	GrantGeneration           int64  `json:"grantGeneration"`
	OriginalReceiptSHA256     string `json:"originalReceiptSha256"`
	ActualSourceWitnessSHA256 string `json:"actualSourceWitnessSha256"`
	ActualPostSourceSHA256    string `json:"actualPostSourceSha256"`
	ActualPostBookSHA256      string `json:"actualPostBookSha256"`
	OriginalPlanSHA256        string `json:"originalPlanSha256"`
	OriginalCompositionSHA256 string `json:"originalCompositionSha256"`
	NativeTxID                string `json:"nativeTxID"`
}

func checkRiskDeferredOriginalReadbackV7(r RiskDeferredOriginalReadbackV7, s RiskDeferredOriginalReadScopeV7) bool {
	if !s.Valid() || !ownerModeIDsV3(r.FundedSignerRef, r.PairedSignerRef, r.PayableSignerRef, r.SettlementSignerRef, r.CompositionSignerRef, r.ClearingFundingRef, r.ClearingFundingApprovalRef) {
		return false
	}
	for _, d := range [][]byte{r.FundedKeyDigest, r.WillingKeyDigest, r.PairedProofDigest, r.PairedKeyDigest, r.PayableKeyDigest, r.BeneficiaryKeyDigest, r.SettlementKeyDigest, r.CompositionKeyDigest, r.CompositionCheckpointRosterProofDigest, r.ClearingFundingDigest, r.ClearingCustodySourceDigest} {
		if len(d) != 32 || bytes.Equal(d, make([]byte, 32)) {
			return false
		}
	}
	for _, sig := range [][]byte{r.FundedSignature, r.WillingSignature, r.PairedSignature, r.PayableSignature, r.BeneficiarySignature, r.SettlementSignature, r.CompositionSignature} {
		if len(sig) != 64 {
			return false
		}
	}
	for _, x := range []struct {
		b   []byte
		max int
	}{
		{r.FundedOriginal, 65536}, {r.FundedPlanOriginal, 32768}, {r.WillingConsentOriginal, 16384}, {r.PairedPlanOriginal, 32768}, {r.PayablePlanOriginal, 16384}, {r.BeneficiaryConsentOriginal, 16384}, {r.TimingPostingOriginal, 16384}, {r.DebtorCashOriginal, 16384}, {r.WillingCashOriginal, 16384}, {r.ReceiptOriginal, 32768}, {r.NativeFactsOriginal, 65536}, {r.SameXidWitnessOriginal, 8192}, {r.SourceWitnessOriginal, 65536}, {r.PreSourceOriginal, 2097152}, {r.PreBookOriginal, 524288}, {r.PostSourceOriginal, 2097152}, {r.PostBookOriginal, 524288}, {r.OutboxOriginal, 16384}, {r.SettlementApprovalOriginal, 16384}, {r.CompositionApprovalOriginal, 32768}, {r.CompositionCheckpointRosterOriginal, 65536},
	} {
		if len(x.b) == 0 || len(x.b) > x.max {
			return false
		}
	}
	for _, x := range [][]byte{r.BeneficiaryClaimOriginal, r.ClearingClaimOriginal} {
		if x != nil && (len(x) == 0 || len(x) > 16384) {
			return false
		}
	}
	if r.BeneficiaryClaimOriginal == nil && r.ClearingClaimOriginal == nil {
		return false
	}
	funding, ok := rnAmount(r.ClearingFundedRaw)
	if !ok || funding.Sign() <= 0 {
		return false
	}
	var ev riskDeferredOriginalEventV7
	if !rnDecodeV1(r.OutboxOriginal, &ev, 16384) || ev.Version != 7 || ev.EffectID != s.EffectID || ev.IncidentID != s.IncidentID || ev.ReleaseRef != s.ReleaseRef || ev.ReleaseEpoch != s.ReleaseEpoch || ev.Symbol != s.Symbol || ev.Lane != s.Lane || ev.Kind != "LIQUIDATION" || ev.DispatchNo <= 0 || ev.GrantGeneration <= 0 || !ownerModeIDsV3(ev.GrantRef) || ev.OriginalPlanSHA256 != s.OriginalPlanSHA256 ||
		ev.OriginalPlanSHA256 != ownerModeDigestV3(r.PairedPlanOriginal) || ev.OriginalCompositionSHA256 != ownerModeDigestV3(r.CompositionApprovalOriginal) || ev.OriginalReceiptSHA256 != ownerModeDigestV3(r.ReceiptOriginal) || ev.ActualSourceWitnessSHA256 != ownerModeDigestV3(r.SourceWitnessOriginal) || ev.ActualPostSourceSHA256 != ownerModeDigestV3(r.PostSourceOriginal) || ev.ActualPostBookSHA256 != ownerModeDigestV3(r.PostBookOriginal) {
		return false
	}
	tx, ok := rnAmount(ev.NativeTxID)
	if !ok || tx.Sign() <= 0 {
		return false
	}
	var receipt RiskNativeReceiptV1
	var facts RiskNativeFactsV1
	if !rnDecodeV1(r.ReceiptOriginal, &receipt, 32768) || !rnDecodeV1(r.NativeFactsOriginal, &facts, 65536) || receipt.Version != 1 || facts.Version != 1 || receipt.EffectID != s.EffectID || facts.EffectID != s.EffectID || receipt.Kind != "LIQUIDATION" || facts.Kind != "LIQUIDATION" || receipt.Sequence <= 0 || facts.NativeTxID != ev.NativeTxID ||
		!rnScope(receipt.Scope) || receipt.Scope != facts.Scope || receipt.Scope.IncidentID != s.IncidentID || receipt.Scope.ReleaseRef != s.ReleaseRef || receipt.Scope.ReleaseEpoch != s.ReleaseEpoch || receipt.Scope.Symbol != s.Symbol || receipt.Scope.Lane != s.Lane || receipt.Scope.Mode != "ISOLATED" || receipt.NativeFactsSHA256 != ownerModeDigestV3(r.NativeFactsOriginal) {
		return false
	}
	return true
}

// Thin original readback: closed outer JSON, bounded native exact bytes,
// original scope/event/receipt identities only. Full current signed head,
// original approval signatures, before/after conservation, actual payable
// arithmetic and source/witness verification remain independent consumers.
func DecodeRiskDeferredOriginalReadbackV7(raw []byte, s RiskDeferredOriginalReadScopeV7) (RiskDeferredOriginalReadbackV7, error) {
	var z RiskDeferredOriginalReadbackV7
	if len(raw) == 0 || len(raw) > RiskDeferredOriginalReadbackMaxV7 || !s.Valid() {
		return z, ErrRiskNativeIncidentV1
	}
	raw = bytes.Clone(raw)
	var r RiskDeferredOriginalReadbackV7
	if !ownerModeDecodeV3(raw, &r, RiskDeferredOriginalReadbackMaxV7) || !checkRiskDeferredOriginalReadbackV7(r, s) {
		return z, ErrRiskNativeIncidentV1
	}
	return r, nil
}
func EncodeRiskDeferredOriginalReadbackV7(r RiskDeferredOriginalReadbackV7, s RiskDeferredOriginalReadScopeV7) ([]byte, error) {
	if !checkRiskDeferredOriginalReadbackV7(r, s) {
		return nil, ErrRiskNativeIncidentV1
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > RiskDeferredOriginalReadbackMaxV7 {
		return nil, ErrRiskNativeIncidentV1
	}
	if _, e = DecodeRiskDeferredOriginalReadbackV7(raw, s); e != nil {
		return nil, e
	}
	return raw, nil
}
