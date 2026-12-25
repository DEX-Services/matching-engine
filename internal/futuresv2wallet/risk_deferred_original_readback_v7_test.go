package futuresv2wallet

import (
	"bytes"
	"testing"
)

func TestRiskDeferredOriginalReadbackV7ClosedRawScope(t *testing.T) {
	var r RiskDeferredOriginalReadbackV7
	r.FundedOriginal = []byte("{}")
	r.FundedPlanOriginal = []byte("{}")
	r.FundedSignerRef = "funded-signer-ref"
	r.FundedKeyDigest = bytes.Repeat([]byte{1}, 32)
	r.FundedSignature = bytes.Repeat([]byte{2}, 64)
	r.WillingConsentOriginal = []byte("{}")
	r.WillingKeyDigest = bytes.Repeat([]byte{1}, 32)
	r.WillingSignature = bytes.Repeat([]byte{2}, 64)
	r.PairedPlanOriginal = []byte("{}")
	r.PairedProofDigest = bytes.Repeat([]byte{1}, 32)
	r.PairedSignerRef = "paired-signer-ref"
	r.PairedKeyDigest = bytes.Repeat([]byte{1}, 32)
	r.PairedSignature = bytes.Repeat([]byte{2}, 64)
	r.PayablePlanOriginal = []byte("{}")
	r.PayableSignerRef = "payable-signer-ref"
	r.PayableKeyDigest = bytes.Repeat([]byte{1}, 32)
	r.PayableSignature = bytes.Repeat([]byte{2}, 64)
	r.BeneficiaryConsentOriginal = []byte("{}")
	r.BeneficiaryKeyDigest = bytes.Repeat([]byte{1}, 32)
	r.BeneficiarySignature = bytes.Repeat([]byte{2}, 64)
	r.TimingPostingOriginal = []byte("{}")
	r.DebtorCashOriginal = []byte("{}")
	r.WillingCashOriginal = []byte("{}")
	r.ReceiptOriginal = []byte("{}")
	r.NativeFactsOriginal = []byte("{}")
	r.SameXidWitnessOriginal = []byte("{}")
	r.SourceWitnessOriginal = []byte("{}")
	r.PreSourceOriginal = []byte("{}")
	r.PreBookOriginal = []byte("{}")
	r.PostSourceOriginal = []byte("{}")
	r.PostBookOriginal = []byte("{}")
	r.OutboxOriginal = []byte("{}")
	r.SettlementApprovalOriginal = []byte("{}")
	r.SettlementSignerRef = "settlement-signer-ref"
	r.SettlementKeyDigest = bytes.Repeat([]byte{1}, 32)
	r.SettlementSignature = bytes.Repeat([]byte{2}, 64)
	r.CompositionApprovalOriginal = []byte("{}")
	r.CompositionSignerRef = "composition-signer-ref"
	r.CompositionKeyDigest = bytes.Repeat([]byte{1}, 32)
	r.CompositionSignature = bytes.Repeat([]byte{2}, 64)
	r.CompositionCheckpointRosterOriginal = []byte("{}")
	r.CompositionCheckpointRosterProofDigest = bytes.Repeat([]byte{1}, 32)
	r.ClearingFundingRef = "clearing-funding-ref"
	r.ClearingFundingDigest = bytes.Repeat([]byte{1}, 32)
	r.ClearingCustodySourceDigest = bytes.Repeat([]byte{1}, 32)
	r.ClearingFundingApprovalRef = "clearing-funding-approval-ref"
	r.ClearingFundedRaw = "100"
	r.BeneficiaryClaimOriginal = []byte("{}")
	s := RiskDeferredOriginalReadScopeV7{ReleaseRef: "release", ReleaseEpoch: 3, Lane: "STOCK_NINE", Symbol: "BTC-BI2XUSD", WriterID: "writer", WriterGeneration: 2, LeaseSHA256: rnTestHash("current-read-lease"), IncidentID: "incident", EffectID: "effect", OriginalPlanSHA256: ownerModeDigestV3(r.PairedPlanOriginal), ExpiresUnix: 100}
	originalScope := RiskNativeScopeV1{IncidentID: s.IncidentID, ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, Lane: s.Lane, Asset: "BI2XUSD", Symbol: s.Symbol, DebtorOwner: "owner", DebtorLotID: "lot", DebtorSide: "LONG", Mode: "ISOLATED", PolicyRef: "policy", PolicySHA256: rnTestHash("policy")}
	r.NativeFactsOriginal = rnTestJSON(t, RiskNativeFactsV1{Version: 1, Scope: originalScope, Kind: "LIQUIDATION", EffectID: s.EffectID, NativeTxID: "77"})
	r.ReceiptOriginal = rnTestJSON(t, RiskNativeReceiptV1{Version: 1, Scope: originalScope, Kind: "LIQUIDATION", EffectID: s.EffectID, Sequence: 1, NativeFactsSHA256: ownerModeDigestV3(r.NativeFactsOriginal)})
	ev := riskDeferredOriginalEventV7{Version: 7, EffectID: s.EffectID, IncidentID: s.IncidentID, Lane: s.Lane, ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, Symbol: s.Symbol, Kind: "LIQUIDATION", DispatchNo: 1, GrantRef: "grant", GrantGeneration: 2, OriginalReceiptSHA256: ownerModeDigestV3(r.ReceiptOriginal), ActualSourceWitnessSHA256: ownerModeDigestV3(r.SourceWitnessOriginal), ActualPostSourceSHA256: ownerModeDigestV3(r.PostSourceOriginal), ActualPostBookSHA256: ownerModeDigestV3(r.PostBookOriginal), OriginalPlanSHA256: s.OriginalPlanSHA256, OriginalCompositionSHA256: ownerModeDigestV3(r.CompositionApprovalOriginal), NativeTxID: "77"}
	r.OutboxOriginal = rnTestJSON(t, ev)
	raw, e := EncodeRiskDeferredOriginalReadbackV7(r, s)
	if e != nil {
		t.Fatal("exact thin native fixture shape (not verified economics)", e)
	}
	z, e := DecodeRiskDeferredOriginalReadbackV7(raw, s)
	if e != nil || !bytes.Equal(z.PreSourceOriginal, r.PreSourceOriginal) || z.ClearingClaimOriginal != nil {
		t.Fatal("raw original bytes/nullable claim", e)
	}
	wrong := s
	wrong.EffectID = "other"
	if _, e = DecodeRiskDeferredOriginalReadbackV7(raw, wrong); e == nil {
		t.Fatal("foreign original effect")
	}
	r.OutboxOriginal = bytes.ReplaceAll(r.OutboxOriginal, []byte("nativeTxID"), []byte("nativeTxId"))
	if _, e = EncodeRiskDeferredOriginalReadbackV7(r, s); e == nil {
		t.Fatal("wrong nativeTxID case")
	}
	r.OutboxOriginal = rnTestJSON(t, ev)
	r.BeneficiaryClaimOriginal = nil
	if _, e = EncodeRiskDeferredOriginalReadbackV7(r, s); e == nil {
		t.Fatal("missing both original claims")
	}
}
