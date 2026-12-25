package futuresv2wallet

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math"
	"reflect"
	"time"
)

// Independently authenticated original approval proof pins, not signatures
// synthesized from raw native digests. The actual native schema retains
// key DIGESTS; no independently specified executable V7 signature domain
// or signer provider is presumed here. Individual proof digests and the
// whole raw read must come from independently authenticated evidence.
type RiskDeferredOriginalApprovalPinV7 struct{ SignerRef, OriginalSHA256, KeySHA256, SignatureSHA256, IndependentProofSHA256 string }
type RiskDeferredOriginalReviewPinV7 struct {
	Scope                                                                                                                                                          RiskDeferredOriginalReadScopeV7
	OriginalReadSHA256, IndependentOriginalReadProofSHA256, IndependentCurrentRecoveryProofSHA256, CurrentLedgerProofSHA256, IndependentClearingFundingProofSHA256 string
	Funded, Willing, Paired, Payable, Beneficiary, Settlement, Composition                                                                                         RiskDeferredOriginalApprovalPinV7
	PairedPrice                                                                                                                                                    RiskPairedPinV2
	CompositionCheckpointRosterSHA256, CompositionCheckpointRosterProofSHA256, NamespaceSHA256                                                                     string
	NamespaceRef                                                                                                                                                   string
	ClearingFundingRef, ClearingFundingSHA256, ClearingCustodySourceSHA256, ClearingFundingApprovalRef, ClearingFundedRaw                                          string
}
type RiskNativeVerifiedDeferredOriginalV7 struct {
	scope                                 RiskNativeScopeV1
	effect, receipt, facts, witness, read string
	beneficiaryClaim, clearingClaim       string
	fundedSHA, timingSHA, sharedSHA       string
	atoms                                 RiskDeferredShortfallAtomsV1
	valid                                 bool
}

func (v RiskNativeVerifiedDeferredOriginalV7) OriginalCashSplit() (RiskDeferredShortfallAtomsV1, bool) {
	return v.atoms, v.valid
}
func (p RiskDeferredOriginalApprovalPinV7) matches(ref string, raw, key, sig []byte) bool {
	return p.SignerRef == ref && ownerModeDigestsV3(p.OriginalSHA256, p.KeySHA256, p.SignatureSHA256, p.IndependentProofSHA256) && p.OriginalSHA256 == ownerModeDigestV3(raw) && p.KeySHA256 == hex.EncodeToString(key) && p.SignatureSHA256 == ownerModeDigestV3(sig)
}

type riskDeferredTimingV7 struct {
	Version                                                                                                                                                                                                                                                                                                                               int
	EffectID, Lane, ReleaseRef, Symbol, ClearingOwner, CustodyRef, FundingRef, FundingSHA256, ApprovalSHA256                                                                                                                                                                                                                              string
	ReleaseEpoch, BeforeVersion, AfterVersion                                                                                                                                                                                                                                                                                             int64
	BeforeSHA256, AfterSHA256, ActualLossRaw, ActualPaidRaw, GrossOppositeProfitRaw, ActualOppositeCreditRaw, DeferredPayableRaw, BeneficiaryPayableRaw, ClearingReceivableRaw, ClearingActualCreditRaw, OrdinaryTimingGapRaw, ActualClearingNetRaw, PrincipalBeforeRaw, PrincipalAfterRaw, SurplusBeforeRaw, SurplusAfterRaw, NativeTxID string
}
type riskDeferredFundedPairV7 struct {
	Debtor, Eligible, Willing                                                                                *RiskNativeReductionV1
	Coverage                                                                                                 *RiskNativeCoverageV1
	Payables                                                                                                 []riskPayableOriginalV2
	ActualTradingLossRaw, DebtorTradingPaidRaw, TradingDeficitAddedRaw, TradingCoveredRaw, UnpaidFeeAddedRaw string
	QuantityRaw, ExecutionPriceRaw                                                                           int64
	ActualPlanDigest                                                                                         string
	Timing                                                                                                   riskDeferredTimingV7
}
type riskDeferredCashV7 struct {
	EffectID  string              `json:"effectId"`
	Leg       string              `json:"leg"`
	Before    RiskNativeCustodyV1 `json:"custodyBefore"`
	After     RiskNativeCustodyV1 `json:"custodyAfter"`
	Debit     string              `json:"tradingDebitRaw"`
	Credit    string              `json:"tradingCreditRaw"`
	Gross     string              `json:"grossProfitRaw,omitempty"`
	Deferred  string              `json:"deferredPayableRaw,omitempty"`
	FeePaid   string              `json:"feePaidRaw"`
	FeeUnpaid string              `json:"feeUnpaidRaw"`
	Coverage  string              `json:"coverageDebitRaw"`
	TxID      string              `json:"txId"`
}
type riskDeferredXIDV7 struct {
	EffectID              string `json:"effectId"`
	OriginalReceiptSHA256 string `json:"originalReceiptSha256"`
	NativeFactsSHA256     string `json:"nativeFactsSha256"`
	SourceWitnessSHA256   string `json:"actualNativeSourceWitnessSha256"`
	TxID                  string `json:"txId"`
}
type riskDeferredCompositionApprovalV7 struct {
	Version                                                                                                                                           int
	EffectID, PairedPlanSHA256, CheckpointRosterSHA256, CheckpointRosterProofSHA256, PublicationRef, PublicationSHA256, NamespaceRef, NamespaceSHA256 string
	ExpiresMS                                                                                                                                         int64
}
type riskIncidentFundedCompositionApprovalV8 struct {
	Version                                                                                                                                                                int
	EffectID, OperationPlanSHA256, FundedPlanSHA256, CheckpointRosterSHA256, CheckpointRosterProofSHA256, PublicationRef, PublicationSHA256, NamespaceRef, NamespaceSHA256 string
	ExpiresMS                                                                                                                                                              int64
}
type riskIncidentMarkerCompositionApprovalV9 struct {
	Version                                                                                                                                                                        int
	EffectID, MarkerPlanSHA256, TerminalMatchingProofSHA256, CheckpointRosterSHA256, CheckpointRosterProofSHA256, PublicationRef, PublicationSHA256, NamespaceRef, NamespaceSHA256 string
	ExpiresMS                                                                                                                                                                      int64
}

// Native per-operation closed composition schemas. Never interpret a funded
// V8 or terminal V9 original as a balanced paired V7 admission.
func riskIncidentCompositionClosedV7(raw []byte, version int, effect, operation, extra, roster, rosterProof, publication, namespace, namespaceSHA string, decisionMS int64) bool {
	match := func(v int, id, op, add, rs, rp, pub, pubSHA, ns, nsSHA string, expires int64) bool {
		return v == version && id == effect && op == operation && add == extra && rs == roster && rp == rosterProof && pub == publication && ns == namespace && nsSHA == namespaceSHA && ownerModeIDsV3(pub, ns) && ownerModeDigestsV3(pubSHA, nsSHA) && expires > decisionMS
	}
	switch version {
	case 7:
		var q riskDeferredCompositionApprovalV7
		return riskNativeExactReadV7(raw, &q, 32768, "Version", "EffectID", "PairedPlanSHA256", "CheckpointRosterSHA256", "CheckpointRosterProofSHA256", "PublicationRef", "PublicationSHA256", "NamespaceRef", "NamespaceSHA256", "ExpiresMS") && match(q.Version, q.EffectID, q.PairedPlanSHA256, "", q.CheckpointRosterSHA256, q.CheckpointRosterProofSHA256, q.PublicationRef, q.PublicationSHA256, q.NamespaceRef, q.NamespaceSHA256, q.ExpiresMS)
	case 8:
		var q riskIncidentFundedCompositionApprovalV8
		return riskNativeExactReadV7(raw, &q, 32768, "Version", "EffectID", "OperationPlanSHA256", "FundedPlanSHA256", "CheckpointRosterSHA256", "CheckpointRosterProofSHA256", "PublicationRef", "PublicationSHA256", "NamespaceRef", "NamespaceSHA256", "ExpiresMS") && match(q.Version, q.EffectID, q.OperationPlanSHA256, q.FundedPlanSHA256, q.CheckpointRosterSHA256, q.CheckpointRosterProofSHA256, q.PublicationRef, q.PublicationSHA256, q.NamespaceRef, q.NamespaceSHA256, q.ExpiresMS)
	case 9:
		var q riskIncidentMarkerCompositionApprovalV9
		return riskNativeExactReadV7(raw, &q, 32768, "Version", "EffectID", "MarkerPlanSHA256", "TerminalMatchingProofSHA256", "CheckpointRosterSHA256", "CheckpointRosterProofSHA256", "PublicationRef", "PublicationSHA256", "NamespaceRef", "NamespaceSHA256", "ExpiresMS") && match(q.Version, q.EffectID, q.MarkerPlanSHA256, q.TerminalMatchingProofSHA256, q.CheckpointRosterSHA256, q.CheckpointRosterProofSHA256, q.PublicationRef, q.PublicationSHA256, q.NamespaceRef, q.NamespaceSHA256, q.ExpiresMS)
	}
	return false
}

type riskDeferredCheckpointRosterV7 struct{ Symbol, CheckpointRef, ManifestSHA256 string }
type riskDeferredWitnessHeadV7 struct {
	Symbol             string `json:"symbol"`
	WriterID           string `json:"writerId"`
	Generation         int64  `json:"generation"`
	LeaseSHA256        string `json:"leaseSha256"`
	PreCheckpointRef   string `json:"preCheckpointRef"`
	PreSourceSequence  int64  `json:"preSourceSequence"`
	PreSourceSHA256    string `json:"preSourceSha256"`
	PreBookSequence    int64  `json:"preBookSequence"`
	PreBookSHA256      string `json:"preBookSha256"`
	PostSourceSequence int64  `json:"postSourceSequence"`
	PostSourceSHA256   string `json:"postSourceSha256"`
	PostBookSequence   int64  `json:"postBookSequence"`
	PostBookSHA256     string `json:"postBookSha256"`
	PreDispatch        int64  `json:"preDispatch"`
	PostDispatch       int64  `json:"postDispatch"`
}
type riskDeferredWitnessV7 struct {
	Version      int                         `json:"version"`
	EffectID     string                      `json:"effectId"`
	IncidentID   string                      `json:"incidentId"`
	Lane         string                      `json:"lane"`
	ReleaseRef   string                      `json:"releaseRef"`
	ReleaseEpoch int64                       `json:"releaseEpoch"`
	NativeTxID   string                      `json:"nativeTxID"`
	Heads        []riskDeferredWitnessHeadV7 `json:"heads"`
}
type riskDeferredPhysicalFactV7 struct {
	EffectID   string `json:"effectId"`
	IncidentID string `json:"incidentId"`
	Kind       string `json:"kind"`
	FactKind   string `json:"factKind"`
	Leg        string `json:"leg"`
	SHA256     string `json:"sha256"`
}
type riskDeferredClearingHeadV7 struct {
	Symbol        string `json:"symbol"`
	OwnerID       string `json:"ownerId"`
	CustodyRef    string `json:"custodyRef"`
	CustodySHA256 string `json:"custodySha256"`
	Version       int64  `json:"version"`
}
type riskDeferredSourceV7 struct {
	Version                  int                          `json:"version"`
	Lane                     string                       `json:"lane"`
	ReleaseRef               string                       `json:"releaseRef"`
	ReleaseEpoch             int64                        `json:"releaseEpoch"`
	Symbol                   string                       `json:"symbol"`
	SourceSequence           int64                        `json:"sourceSequence"`
	BookSequence             int64                        `json:"bookSequence"`
	BookSHA256               string                       `json:"bookSha256"`
	DispatchSequence         int64                        `json:"dispatchSequence"`
	Custody                  []RiskNativeCustodyV1        `json:"custody"`
	Positions                []RiskNativeLotV1            `json:"positions"`
	OldOriginals             []json.RawMessage            `json:"oldOriginals"`
	PairedPhysicalComponents []json.RawMessage            `json:"pairedPhysicalComponents"`
	Physical                 []riskDeferredPhysicalFactV7 `json:"actualRiskPhysicalFacts"`
	Clearing                 []riskDeferredClearingHeadV7 `json:"separateClearing"`
	Reserves                 []json.RawMessage            `json:"separateRiskReserves"`
	Sinks                    []json.RawMessage            `json:"separateDeficitCreditSinks"`
}

func riskDeferredSourceOriginalV7(raw, book []byte, s RiskNativeScopeV1, h RiskNativeHeadV1, dispatch int64) (riskDeferredSourceV7, bool) {
	var x riskDeferredSourceV7
	if ownerModeDigestV3(raw) != h.SourceSHA256 || ownerModeDigestV3(book) != h.BookSHA256 || !riskNativeExactReadV7(raw, &x, 2097152, "version", "lane", "releaseRef", "releaseEpoch", "symbol", "sourceSequence", "bookSequence", "bookSha256", "dispatchSequence", "custody", "positions", "oldOriginals", "pairedPhysicalComponents", "actualRiskPhysicalFacts", "separateClearing", "separateRiskReserves", "separateDeficitCreditSinks") {
		return x, false
	}
	return x, x.Version == 7 && x.Lane == s.Lane && x.ReleaseRef == s.ReleaseRef && x.ReleaseEpoch == s.ReleaseEpoch && x.Symbol == s.Symbol && x.SourceSequence == h.SourceSequence && x.BookSequence == h.BookSequence && x.BookSHA256 == h.BookSHA256 && x.DispatchSequence == dispatch && x.Custody != nil && len(x.Custody) <= 4096 && x.Positions != nil && len(x.Positions) <= 1024 && x.Physical != nil && len(x.Physical) <= 32768 && x.Clearing != nil && x.OldOriginals != nil && x.PairedPhysicalComponents != nil && x.Reserves != nil && x.Sinks != nil
}
func riskDeferredCustodyLotV7(x riskDeferredSourceV7, lot RiskNativeLotV1) bool {
	n, m := 0, 0
	for _, c := range x.Custody {
		if c.OwnerID == lot.OwnerID {
			if c != lot.Custody {
				return false
			}
			n++
		}
	}
	for _, l := range x.Positions {
		if l.ID == lot.ID {
			if l != lot {
				return false
			}
			m++
		}
	}
	return n == 1 && m == 1
}
func riskDeferredClearingV7(x riskDeferredSourceV7, s RiskNativeScopeV1, t riskDeferredTimingV7, after bool) bool {
	n := 0
	v, d := t.BeforeVersion, t.BeforeSHA256
	if after {
		v, d = t.AfterVersion, t.AfterSHA256
	}
	for _, c := range x.Clearing {
		if c.Symbol == s.Symbol {
			if c.OwnerID != t.ClearingOwner || c.CustodyRef != t.CustodyRef || c.Version != v || c.CustodySHA256 != d {
				return false
			}
			n++
		}
	}
	return n == 1
}
func riskDeferredPhysicalV7(pre, post riskDeferredSourceV7, s RiskNativeScopeV1, effect string, want map[string]string) bool {
	for _, f := range pre.Physical {
		if f.EffectID == effect {
			return false
		}
	}
	seen := map[string]bool{}
	sink := false
	for _, f := range post.Physical {
		if f.EffectID != effect {
			continue
		}
		k := f.FactKind + "\x00" + f.Leg
		if seen[k] || f.Kind != "LIQUIDATION" || f.IncidentID != s.IncidentID || !ownerModeDigestsV3(f.SHA256) {
			return false
		}
		if f.FactKind == "PAYABLE_SINK_CURRENT" && f.Leg == "SINK" {
			if sink {
				return false
			}
			sink = true
			continue
		}
		expect, ok := want[k]
		if !ok || expect != "" && expect != f.SHA256 {
			return false
		}
		seen[k] = true
	}
	return len(seen) == len(want)
}
func riskDeferredClaimV7(raw []byte, kind string, plan riskPayablePlanReadV7, planSHA string, s RiskNativeScopeV1, f RiskNativeFactsV1, w RiskNativeReductionV1, t riskDeferredTimingV7, posting []byte) (riskPayableOriginalV2, bool) {
	var o riskPayableOriginalV2
	gross, cash, amount, owner, cust, fund, dig, post := plan.GrossProfitRaw, plan.ImmediateCreditRaw, plan.BeneficiaryPayableRaw, w.After.OwnerID, w.After.Custody.CustodyRef, w.After.Custody.FundingEvidenceRef, w.After.Custody.FundingSHA256, w.NativeCashPostingSHA256
	if kind == "CLEARING" {
		gross, cash, amount, owner, cust, fund, dig, post = plan.ClearingGrossRaw, plan.ClearingActualCreditRaw, plan.ClearingReceivableRaw, t.ClearingOwner, t.CustodyRef, t.FundingRef, t.FundingSHA256, ownerModeDigestV3(posting)
	}
	if amount == "0" {
		return o, raw == nil
	}
	if raw == nil || !rnDecodeV1(raw, &o, 16384) {
		return o, false
	}
	return o, o == (riskPayableOriginalV2{Version: 2, PayableRef: "payable-v7-" + ownerModeDigestV3([]byte(f.EffectID+"\n"+kind)), EffectID: f.EffectID, IncidentID: s.IncidentID, Lane: s.Lane, ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, Symbol: s.Symbol, Asset: s.Asset, RecipientKind: kind, RecipientOwner: owner, SourceLotID: w.Before.ID, CustodyRef: cust, FundingRef: fund, FundingSHA256: dig, PlanSHA256: planSHA, InitialCashPostingSHA256: post, GrossClaimRaw: gross, ImmediateCreditRaw: cash, DeferredPayableRaw: amount, Nonspendable: true, NativeTxID: f.NativeTxID})
}

// Consumes actual original receipt chain and supplemental native bytes. The
// signature/clearing/current proof pins MUST already be independently
// authenticated by the protected role; this source checks their exact
// correspondence and proves original initial cash/liability conservation,
// not current clearing availability or a new order/reserve authority.
func VerifyRiskDeferredOriginalV7(start []byte, entries []RiskNativeEffectInputV1, ledger RiskNativeLedgerPinV1, index int, raw []byte, p RiskDeferredOriginalReviewPinV7) (RiskNativeVerifiedDeferredOriginalV7, error) {
	var z RiskNativeVerifiedDeferredOriginalV7
	fail := ErrRiskDeferredPayableV1
	if index < 0 || index >= len(entries) || len(raw) == 0 || len(raw) > RiskDeferredOriginalReadbackMaxV7 || !p.Scope.Valid() || time.Now().UTC().Unix() >= p.Scope.ExpiresUnix || !ownerModeDigestsV3(p.OriginalReadSHA256, p.IndependentOriginalReadProofSHA256, p.IndependentCurrentRecoveryProofSHA256, p.CurrentLedgerProofSHA256, p.IndependentClearingFundingProofSHA256, p.CompositionCheckpointRosterSHA256, p.CompositionCheckpointRosterProofSHA256, p.NamespaceSHA256, p.ClearingFundingSHA256, p.ClearingCustodySourceSHA256) || !ownerModeIDsV3(p.NamespaceRef, p.ClearingFundingRef, p.ClearingFundingApprovalRef) || p.CurrentLedgerProofSHA256 != ledger.CurrentIndependentLedgerProofSHA256 {
		return z, fail
	}
	raw = bytes.Clone(raw)
	start, entries, ok := ownRiskNativeReviewLedgerV7(start, entries)
	if !ok || ownerModeDigestV3(raw) != p.OriginalReadSHA256 {
		return z, fail
	}
	if _, e := VerifyRiskNativeIncidentLedgerV1(start, entries, ledger); e != nil {
		return z, e
	}
	read, e := DecodeRiskDeferredOriginalReadbackV7(raw, p.Scope)
	if e != nil {
		return z, e
	}
	x := entries[index]
	if !bytes.Equal(x.OriginalReceipt, read.ReceiptOriginal) || !bytes.Equal(x.NativeFacts, read.NativeFactsOriginal) || ownerModeDigestV3(read.SameXidWitnessOriginal) != x.Pin.SameXIDWitnessSHA256 || !p.Funded.matches(read.FundedSignerRef, read.FundedPlanOriginal, read.FundedKeyDigest, read.FundedSignature) || !p.Willing.matches("", read.WillingConsentOriginal, read.WillingKeyDigest, read.WillingSignature) || !p.Paired.matches(read.PairedSignerRef, read.PairedPlanOriginal, read.PairedKeyDigest, read.PairedSignature) || !p.Payable.matches(read.PayableSignerRef, read.PayablePlanOriginal, read.PayableKeyDigest, read.PayableSignature) || !p.Beneficiary.matches("", read.BeneficiaryConsentOriginal, read.BeneficiaryKeyDigest, read.BeneficiarySignature) || !p.Settlement.matches(read.SettlementSignerRef, read.SettlementApprovalOriginal, read.SettlementKeyDigest, read.SettlementSignature) || !p.Composition.matches(read.CompositionSignerRef, read.CompositionApprovalOriginal, read.CompositionKeyDigest, read.CompositionSignature) || p.Funded.KeySHA256 == p.Willing.KeySHA256 || p.Payable.KeySHA256 == p.Beneficiary.KeySHA256 || p.CompositionCheckpointRosterSHA256 != ownerModeDigestV3(read.CompositionCheckpointRosterOriginal) || p.CompositionCheckpointRosterProofSHA256 != hex.EncodeToString(read.CompositionCheckpointRosterProofDigest) || p.ClearingFundingRef != read.ClearingFundingRef || p.ClearingFundingSHA256 != hex.EncodeToString(read.ClearingFundingDigest) || p.ClearingCustodySourceSHA256 != hex.EncodeToString(read.ClearingCustodySourceDigest) || p.ClearingFundingApprovalRef != read.ClearingFundingApprovalRef || p.ClearingFundedRaw != read.ClearingFundedRaw {
		return z, fail
	}
	var r RiskNativeReceiptV1
	var f RiskNativeFactsV1
	var initial RiskNativeStartV1
	var pair RiskPairedPlanV2
	var funded riskFundedPlanReadV7
	var consent riskFundedWillingConsentV7
	var pay riskPayablePlanReadV7
	var beneficiary riskPayableConsentReadV7
	var comp riskDeferredFundedPairV7
	var t riskDeferredTimingV7
	var ev riskDeferredOriginalEventV7
	var xid riskDeferredXIDV7
	var witness riskDeferredWitnessV7
	var checkpointRoster []riskDeferredCheckpointRosterV7
	if !rnDecodeV1(x.OriginalReceipt, &r, 32768) || !rnDecodeV1(x.NativeFacts, &f, 65536) || !rnDecodeV1(start, &initial, riskNativeDocV1) || !rnDecodeV1(read.PairedPlanOriginal, &pair, 32768) || !rnDecodeV1(read.FundedPlanOriginal, &funded, 32768) || !rnDecodeV1(read.WillingConsentOriginal, &consent, 16384) || !rnDecodeV1(read.PayablePlanOriginal, &pay, 16384) || !rnDecodeV1(read.BeneficiaryConsentOriginal, &beneficiary, 16384) || !riskNativeExactReadV7(read.FundedOriginal, &comp, 65536, "Debtor", "Eligible", "Willing", "Coverage", "Payables", "ActualTradingLossRaw", "DebtorTradingPaidRaw", "TradingDeficitAddedRaw", "TradingCoveredRaw", "UnpaidFeeAddedRaw", "QuantityRaw", "ExecutionPriceRaw", "ActualPlanDigest", "Timing") || !riskNativeExactReadV7(read.TimingPostingOriginal, &t, 16384, "Version", "EffectID", "Lane", "ReleaseRef", "ReleaseEpoch", "Symbol", "ClearingOwner", "CustodyRef", "FundingRef", "FundingSHA256", "ApprovalSHA256", "BeforeVersion", "AfterVersion", "BeforeSHA256", "AfterSHA256", "ActualLossRaw", "ActualPaidRaw", "GrossOppositeProfitRaw", "ActualOppositeCreditRaw", "DeferredPayableRaw", "BeneficiaryPayableRaw", "ClearingReceivableRaw", "ClearingActualCreditRaw", "OrdinaryTimingGapRaw", "ActualClearingNetRaw", "PrincipalBeforeRaw", "PrincipalAfterRaw", "SurplusBeforeRaw", "SurplusAfterRaw", "NativeTxID") || !rnDecodeV1(read.OutboxOriginal, &ev, 16384) || !rnDecodeV1(read.SameXidWitnessOriginal, &xid, 8192) || !riskNativeExactReadV7(read.SourceWitnessOriginal, &witness, 65536, "version", "effectId", "incidentId", "lane", "releaseRef", "releaseEpoch", "nativeTxID", "heads") || !rnDecodeV1(read.CompositionCheckpointRosterOriginal, &checkpointRoster, 65536) {
		return z, fail
	}
	s := r.Scope
	if r.Kind != "LIQUIDATION" || r.EffectID != p.Scope.EffectID || r.TradingDeficitAddedRaw == "0" || r.TradingCoveredRaw != "0" || f.Coverage != nil || f.Eligible != nil || f.Debtor == nil || comp.Debtor == nil || comp.Willing == nil || comp.Eligible != nil || comp.Coverage != nil || !reflect.DeepEqual(comp.Debtor, f.Debtor) || comp.Timing != t || comp.ActualTradingLossRaw != r.ActualTradingLossRaw || comp.DebtorTradingPaidRaw != r.DebtorTradingPaidRaw || comp.TradingDeficitAddedRaw != r.TradingDeficitAddedRaw || comp.TradingCoveredRaw != "0" || comp.UnpaidFeeAddedRaw != r.UnpaidFeeAddedRaw || comp.QuantityRaw != r.QuantityRaw || comp.ExecutionPriceRaw != r.ExecutionPriceRaw || comp.ActualPlanDigest != p.Paired.OriginalSHA256 || p.Settlement.OriginalSHA256 != f.IndependentSettlementApprovalSHA256 || p.PairedPrice.OriginalPlanSHA256 != p.Paired.OriginalSHA256 || p.PairedPrice.IndependentPlanProofSHA256 != hex.EncodeToString(read.PairedProofDigest) || p.PairedPrice.DecisionMS != r.DecisionMS || p.PairedPrice.ApprovalSHA256 != p.Settlement.OriginalSHA256 || p.PairedPrice.PricePolicySHA256 != f.ExecutionPricePolicySHA256 || p.PairedPrice.PriceProofSHA256 != f.ExecutionPriceProofSHA256 || p.PairedPrice.PriceBoundsSHA256 != f.ExecutionPriceBoundsSHA256 || pair.Head != f.BeforeHead || pair.EffectID != r.EffectID || pair.Kind != r.Kind || pair.Debtor != f.Debtor.Before || pair.Opposite != comp.Willing.Before || pair.QuantityRaw != r.QuantityRaw || pair.ExecutionPriceRaw != r.ExecutionPriceRaw || pair.PriceMode != f.ExecutionPriceMode || pair.PriceTickRaw != f.ExecutionPriceTickRaw || pair.PriceMinRaw != f.ExecutionPriceMinRaw || pair.PriceMaxRaw != f.ExecutionPriceMaxRaw || pair.DebtorEntryRateRaw8 != f.EffectiveBankruptcyRateRaw8 || pair.OppositeFeeClass != "EXPLICIT_ZERO" || pair.OppositeEntryRateRaw8 != 0 {
		return z, fail
	}
	d, w := *comp.Debtor, *comp.Willing
	if w.QuantityRaw != r.QuantityRaw || !rnReduction(s, w) || w.Before.ID == initial.Debtor.ID || w.Before.OwnerID == d.Before.OwnerID || w.Before.Custody.CustodyRef == d.Before.Custody.CustodyRef || w.Before.Custody.FundingEvidenceRef == d.Before.Custody.FundingEvidenceRef || w.Before.Custody.FundingSHA256 == d.Before.Custody.FundingSHA256 {
		return z, fail
	}
	for _, v := range initial.Starts {
		if v.Lot.ID == w.Before.ID {
			return z, fail
		}
	}
	if funded.Version != 1 || funded.EffectID != r.EffectID || funded.Kind != r.Kind || funded.OperationPlanSHA256 != p.Paired.OriginalSHA256 || funded.CoverageAmountRaw != "0" || funded.CoveragePlanSHA256 != "" || funded.ExpiresMS <= r.DecisionMS || funded.WillingOwner != w.Before.OwnerID || funded.WillingLot != w.Before.ID || funded.WillingConsentSHA256 != p.Willing.OriginalSHA256 || funded.WillingConsentKeySHA256 != p.Willing.KeySHA256 || funded.WillingConsentSignatureSHA256 != p.Willing.SignatureSHA256 || consent != (riskFundedWillingConsentV7{Version: 1, EffectID: r.EffectID, OperationPlanSHA256: p.Paired.OriginalSHA256, Scope: s, Head: f.BeforeHead, OwnerID: w.Before.OwnerID, LotID: w.Before.ID, Before: w.Before, QuantityRaw: r.QuantityRaw, ExecutionPriceRaw: r.ExecutionPriceRaw, FeeClass: "EXPLICIT_ZERO", FeePolicySHA256: pair.OppositeFeePolicySHA256, ExpiresMS: funded.ExpiresMS}) || pay.riskPayableConsentReadV7 != beneficiary || pay.BeneficiaryConsentSHA256 != p.Beneficiary.OriginalSHA256 || pay.FundedPlanSHA256 != p.Funded.OriginalSHA256 || pay.PairedPlanSHA256 != p.Paired.OriginalSHA256 || pay.WillingConsentSHA256 != p.Willing.OriginalSHA256 || pay.Head != f.BeforeHead || pay.BeneficiaryOwner != w.Before.OwnerID || pay.BeneficiaryLotID != w.Before.ID || !riskPayableProposedSplitV7(pay, r) {
		return z, fail
	}
	atoms, e := CalculateRiskPairedAtomsV2(read.PairedPlanOriginal, p.PairedPrice)
	if e != nil || atoms.TradingDeficitRaw != r.TradingDeficitAddedRaw || atoms.Debtor.TradingDebitRaw != r.DebtorTradingPaidRaw || atoms.UnpaidFeeRaw != r.UnpaidFeeAddedRaw || atoms.Opposite.TradingCreditRaw != pay.GrossProfitRaw || d.FeePaidRaw != "0" || w.FeePaidRaw != "0" || w.FeeUnpaidRaw != "0" || d.CoverageDebitRaw != "0" || w.CoverageDebitRaw != "0" || w.TradingDebitRaw != "0" || w.TradingCreditRaw != pay.ImmediateCreditRaw || d.EntryReleasedRaw != atoms.Debtor.EntryReleasedRaw || d.RiskReleasedRaw != atoms.Debtor.RiskReleasedRaw || d.PositionFeeReleasedRaw != atoms.Debtor.FeeReleasedRaw || w.EntryReleasedRaw != atoms.Opposite.EntryReleasedRaw || w.RiskReleasedRaw != atoms.Opposite.RiskReleasedRaw || w.PositionFeeReleasedRaw != atoms.Opposite.FeeReleasedRaw || d.After.Custody.TotalRaw != atoms.Debtor.NextTotalRaw || d.After.Custody.HeldRaw != atoms.Debtor.NextHeldRaw || w.After.Custody.HeldRaw != atoms.Opposite.NextHeldRaw {
		return z, fail
	}
	if t.Version != 1 || t.EffectID != r.EffectID || t.Lane != s.Lane || t.ReleaseRef != s.ReleaseRef || t.ReleaseEpoch != s.ReleaseEpoch || t.Symbol != s.Symbol || t.NativeTxID != f.NativeTxID || t.CustodyRef != funded.ClearingRef || t.FundingSHA256 != funded.ClearingFundingSHA256 || t.FundingSHA256 != p.ClearingFundingSHA256 || t.FundingRef != p.ClearingFundingRef || funded.ClearingApprovalRef != p.ClearingFundingApprovalRef || t.ApprovalSHA256 != funded.ClearingApprovalSHA256 || t.BeforeVersion != funded.ClearingVersion || t.BeforeVersion <= 0 || t.BeforeVersion == math.MaxInt64 || t.AfterVersion != t.BeforeVersion+1 || t.BeforeSHA256 != funded.ClearingBeforeSHA256 || t.BeforeSHA256 == t.AfterSHA256 || !ownerModeIDsV3(t.ClearingOwner) || !ownerModeDigestsV3(t.AfterSHA256) || t.ActualLossRaw != r.ActualTradingLossRaw || t.ActualPaidRaw != r.DebtorTradingPaidRaw || t.GrossOppositeProfitRaw != pay.GrossProfitRaw || t.DeferredPayableRaw != r.TradingDeficitAddedRaw {
		return z, fail
	}
	for _, l := range []RiskNativeLotV1{d.Before, w.Before} {
		if t.ClearingOwner == l.OwnerID || t.CustodyRef == l.Custody.CustodyRef || t.FundingRef == l.Custody.FundingEvidenceRef || t.FundingSHA256 == l.Custody.FundingSHA256 {
			return z, fail
		}
	}
	for _, v := range initial.Starts {
		l := v.Lot
		if t.ClearingOwner == l.OwnerID || t.CustodyRef == l.Custody.CustodyRef || t.FundingRef == l.Custody.FundingEvidenceRef || t.FundingSHA256 == l.Custody.FundingSHA256 {
			return z, fail
		}
	}
	if initial.Reserve != nil && (t.ClearingOwner == initial.Reserve.OwnerID || t.CustodyRef == initial.Reserve.Ref || t.FundingRef == initial.Reserve.FundingEvidenceRef || t.FundingSHA256 == initial.Reserve.FundingSHA256) {
		return z, fail
	}
	split, e := CalculateRiskDeferredShortfallV1(RiskDeferredShortfallV1{ActualLossRaw: r.ActualTradingLossRaw, ActualDebtorPaidRaw: r.DebtorTradingPaidRaw, GrossBeneficiaryProfitRaw: pay.GrossProfitRaw, PaidFeeRaw: "0", UnpaidFeeRaw: r.UnpaidFeeAddedRaw, ClearingFundedRaw: p.ClearingFundedRaw, ClearingPrincipalRaw: t.PrincipalBeforeRaw, ClearingSurplusRaw: t.SurplusBeforeRaw})
	if e != nil || split.ActualImmediateCreditRaw != t.ActualOppositeCreditRaw || split.ActualImmediateCreditRaw != pay.ImmediateCreditRaw || split.DeferredPayableRaw != t.BeneficiaryPayableRaw || split.DeferredPayableRaw != pay.BeneficiaryPayableRaw || split.ClearingReceivableRaw != t.ClearingReceivableRaw || split.ClearingReceivableRaw != pay.ClearingReceivableRaw || split.ClearingCashCreditRaw != t.ClearingActualCreditRaw || split.ClearingCashCreditRaw != pay.ClearingActualCreditRaw || split.OrdinaryTimingGapRaw != t.OrdinaryTimingGapRaw || split.ActualClearingNetRaw != t.ActualClearingNetRaw || split.ClearingPrincipalAfterRaw != t.PrincipalAfterRaw || split.ClearingSurplusAfterRaw != t.SurplusAfterRaw {
		return z, fail
	}
	// Independently stored actual custody before/after plus clearing principal
	// and surplus must conserve spendable cash, excluding the new liabilities.
	beforeD, bd := rnAmount(d.Before.Custody.TotalRaw)
	beforeW, bw := rnAmount(w.Before.Custody.TotalRaw)
	afterD, ad := rnAmount(d.After.Custody.TotalRaw)
	afterW, aw := rnAmount(w.After.Custody.TotalRaw)
	bp, bpok := rnAmount(t.PrincipalBeforeRaw)
	bs, bsok := rnAmount(t.SurplusBeforeRaw)
	ap, apok := rnAmount(t.PrincipalAfterRaw)
	as, asok := rnAmount(t.SurplusAfterRaw)
	if !bd || !bw || !ad || !aw || !bpok || !bsok || !apok || !asok || rnAdd(rnAdd(beforeD, beforeW), rnAdd(bp, bs)).Cmp(rnAdd(rnAdd(afterD, afterW), rnAdd(ap, as))) != 0 {
		return z, fail
	}
	// Physical cash originals bind actual reductions, not calculated credit.
	for _, leg := range []struct {
		raw             []byte
		name            string
		reduction       RiskNativeReductionV1
		gross, deferred string
	}{{read.DebtorCashOriginal, "DEBTOR", d, "", ""}, {read.WillingCashOriginal, "WILLING", w, pay.GrossProfitRaw, pay.BeneficiaryPayableRaw}} {
		var c riskDeferredCashV7
		keys := []string{"effectId", "leg", "custodyBefore", "custodyAfter", "tradingDebitRaw", "tradingCreditRaw", "feePaidRaw", "feeUnpaidRaw", "coverageDebitRaw", "txId"}
		if leg.name == "WILLING" {
			keys = append(keys, "grossProfitRaw", "deferredPayableRaw")
		}
		if !riskNativeExactReadV7(leg.raw, &c, 16384, keys...) || ownerModeDigestV3(leg.raw) != leg.reduction.NativeCashPostingSHA256 || c != (riskDeferredCashV7{r.EffectID, leg.name, leg.reduction.Before.Custody, leg.reduction.After.Custody, leg.reduction.TradingDebitRaw, leg.reduction.TradingCreditRaw, leg.gross, leg.deferred, leg.reduction.FeePaidRaw, leg.reduction.FeeUnpaidRaw, leg.reduction.CoverageDebitRaw, f.NativeTxID}) {
			return z, fail
		}
	}
	// Independent original source/witness/Book identity, both explicit physical
	// owners and actual separately funded clearing. No reconstructed balance.
	if ownerModeDigestV3(read.SourceWitnessOriginal) != f.NativeSourceWitnessSHA256 || xid != (riskDeferredXIDV7{r.EffectID, x.Pin.OriginalReceiptSHA256, x.Pin.NativeFactsSHA256, f.NativeSourceWitnessSHA256, f.NativeTxID}) || witness.Version != 7 || witness.EffectID != r.EffectID || witness.IncidentID != s.IncidentID || witness.Lane != s.Lane || witness.ReleaseRef != s.ReleaseRef || witness.ReleaseEpoch != s.ReleaseEpoch || witness.NativeTxID != f.NativeTxID || !bytes.Equal(read.PreBookOriginal, read.PostBookOriginal) {
		return z, fail
	}
	expected := 1
	if s.Lane == "STOCK_NINE" {
		expected = 9
	}
	if len(witness.Heads) != expected || len(checkpointRoster) != expected || !riskIncidentCompositionClosedV7(read.CompositionApprovalOriginal, 8, r.EffectID, p.Paired.OriginalSHA256, p.Funded.OriginalSHA256, p.CompositionCheckpointRosterSHA256, p.CompositionCheckpointRosterProofSHA256, ev.GrantRef, p.NamespaceRef, p.NamespaceSHA256, r.DecisionMS) {
		return z, fail
	}
	var head riskDeferredWitnessHeadV7
	checkpoints := map[string]riskDeferredCheckpointRosterV7{}
	for _, q := range checkpointRoster {
		if !ownerModeIDsV3(q.Symbol, q.CheckpointRef) || !ownerModeDigestsV3(q.ManifestSHA256) || checkpoints[q.Symbol].Symbol != "" {
			return z, fail
		}
		checkpoints[q.Symbol] = q
	}
	last := ""
	for _, h := range witness.Heads {
		if h.Symbol <= last || checkpoints[h.Symbol].CheckpointRef != h.PreCheckpointRef || !ownerModeIDsV3(h.WriterID, h.PreCheckpointRef) || h.Generation <= 0 || !ownerModeDigestsV3(h.LeaseSHA256, h.PreSourceSHA256, h.PostSourceSHA256, h.PreBookSHA256, h.PostBookSHA256) || h.PreSourceSequence <= 0 || h.PreSourceSequence == math.MaxInt64 || h.PostSourceSequence != h.PreSourceSequence+1 || h.PreSourceSHA256 == h.PostSourceSHA256 || h.PreBookSequence <= 0 || h.PostBookSequence != h.PreBookSequence || h.PreBookSHA256 != h.PostBookSHA256 || h.PreDispatch < 0 || h.PreDispatch == math.MaxInt64 || !(s.Lane == "STOCK_NINE" && ownerModeStockV3(h.Symbol) || s.Lane == "BI2X_ONLY" && h.Symbol == s.Symbol) {
			return z, fail
		}
		last = h.Symbol
		if h.Symbol == s.Symbol {
			head = h
			if h.PostDispatch != h.PreDispatch+1 {
				return z, fail
			}
		} else if h.PostDispatch != h.PreDispatch {
			return z, fail
		}
	}
	b, a := f.BeforeHead, f.AfterHead
	if head.Symbol != s.Symbol || head.WriterID != b.WriterID || head.Generation != b.Generation || head.LeaseSHA256 != b.LeaseSHA256 || head.PreCheckpointRef != b.CheckpointRef || head.PreSourceSequence != b.SourceSequence || head.PreBookSequence != b.BookSequence || head.PreSourceSHA256 != b.SourceSHA256 || head.PreBookSHA256 != b.BookSHA256 || head.PostSourceSequence != a.SourceSequence || head.PostBookSequence != a.BookSequence || head.PostSourceSHA256 != a.SourceSHA256 || head.PostBookSHA256 != a.BookSHA256 || head.PostDispatch != ev.DispatchNo {
		return z, fail
	}
	pre, ok := riskDeferredSourceOriginalV7(read.PreSourceOriginal, read.PreBookOriginal, s, b, head.PreDispatch)
	post, good := riskDeferredSourceOriginalV7(read.PostSourceOriginal, read.PostBookOriginal, s, a, head.PostDispatch)
	if !ok || !good || !riskDeferredCustodyLotV7(pre, d.Before) || !riskDeferredCustodyLotV7(pre, w.Before) || !riskDeferredCustodyLotV7(post, d.After) || !riskDeferredCustodyLotV7(post, w.After) || !riskDeferredClearingV7(pre, s, t, false) || !riskDeferredClearingV7(post, s, t, true) {
		return z, fail
	}
	benefit, bok := riskDeferredClaimV7(read.BeneficiaryClaimOriginal, "BENEFICIARY", pay, p.Payable.OriginalSHA256, s, f, w, t, read.TimingPostingOriginal)
	clearing, cok := riskDeferredClaimV7(read.ClearingClaimOriginal, "CLEARING", pay, p.Payable.OriginalSHA256, s, f, w, t, read.TimingPostingOriginal)
	if !bok || !cok {
		return z, fail
	}
	claims := []riskPayableOriginalV2{}
	physical := map[string]string{"CASH\x00DEBTOR": d.NativeCashPostingSHA256, "CASH\x00WILLING": w.NativeCashPostingSHA256, "LOT\x00DEBTOR": d.NativeLotSliceSHA256, "LOT\x00WILLING": w.NativeLotSliceSHA256, "FUNDED_COMPONENT\x00FUNDED": ownerModeDigestV3(read.FundedOriginal), "PAYABLE_TIMING\x00CLEARING": ownerModeDigestV3(read.TimingPostingOriginal)}
	if read.BeneficiaryClaimOriginal != nil {
		claims = append(claims, benefit)
		z.beneficiaryClaim = ownerModeDigestV3(read.BeneficiaryClaimOriginal)
		physical["DEFERRED_PAYABLE\x00"+benefit.PayableRef] = z.beneficiaryClaim
		physical["PAYABLE_BALANCE\x00"+benefit.PayableRef] = ""
	}
	if read.ClearingClaimOriginal != nil {
		claims = append(claims, clearing)
		z.clearingClaim = ownerModeDigestV3(read.ClearingClaimOriginal)
		physical["DEFERRED_PAYABLE\x00"+clearing.PayableRef] = z.clearingClaim
		physical["PAYABLE_BALANCE\x00"+clearing.PayableRef] = ""
	}
	if !reflect.DeepEqual(claims, comp.Payables) || !riskDeferredPhysicalV7(pre, post, s, r.EffectID, physical) {
		return RiskNativeVerifiedDeferredOriginalV7{}, fail
	}
	if time.Now().UTC().Unix() >= p.Scope.ExpiresUnix {
		return RiskNativeVerifiedDeferredOriginalV7{}, fail
	}
	z.fundedSHA, z.timingSHA, z.sharedSHA = ownerModeDigestV3(read.FundedOriginal), ownerModeDigestV3(read.TimingPostingOriginal), riskIncidentSharedDeferredSHA7(read)
	z.scope, z.effect, z.receipt, z.facts, z.witness, z.read, z.atoms, z.valid = s, r.EffectID, x.Pin.OriginalReceiptSHA256, x.Pin.NativeFactsSHA256, x.Pin.SameXIDWitnessSHA256, p.OriginalReadSHA256, split, true
	return z, nil
}

// Stronger combined payable review. Every actual loss with an initial
// deferred liability must match the actual original cash proof and exact
// current roster claim originals before later coverage/allocation applies.
func ReviewRiskNativePayablesWithDeferredOriginalsV7(start []byte, entries []RiskNativeEffectInputV1, ledger RiskNativeLedgerPinV1, originals []RiskNativePayableOriginalInputV7, payments []RiskNativePayableDisbursementEffectV7, pin RiskNativePayableRosterPinV7, initial []RiskNativeVerifiedDeferredOriginalV7) (RiskNativePayableReviewV7, error) {
	var z RiskNativePayableReviewV7
	fail := ErrRiskDeferredPayableV1
	if len(initial) > riskNativeEffectsV1 {
		return z, fail
	}
	start, entries, ok := ownRiskNativeReviewLedgerV7(start, entries)
	if !ok {
		return z, fail
	}
	originals, payments, ok = ownRiskNativePayableReadsV7(originals, payments)
	if !ok {
		return z, fail
	}
	initial = append([]RiskNativeVerifiedDeferredOriginalV7(nil), initial...)
	byEffect := map[string]RiskNativeVerifiedDeferredOriginalV7{}
	for _, v := range initial {
		if !v.valid || v.scope != pin.Scope || byEffect[v.effect].valid {
			return z, fail
		}
		byEffect[v.effect] = v
	}
	count := 0
	wantClaims := map[string]bool{}
	for _, x := range entries {
		var r RiskNativeReceiptV1
		if !rnDecodeV1(x.OriginalReceipt, &r, 32768) {
			return z, fail
		}
		if r.Kind == "LIQUIDATION" && r.TradingDeficitAddedRaw != "0" {
			v := byEffect[r.EffectID]
			if !v.valid || v.receipt != x.Pin.OriginalReceiptSHA256 || v.facts != x.Pin.NativeFactsSHA256 || v.witness != x.Pin.SameXIDWitnessSHA256 {
				return z, fail
			}
			count++
			for _, d := range []string{v.beneficiaryClaim, v.clearingClaim} {
				if d != "" {
					if wantClaims[d] {
						return z, fail
					}
					wantClaims[d] = true
				}
			}
		}
	}
	if count != len(initial) || len(wantClaims) != len(originals) {
		return z, fail
	}
	for _, o := range originals {
		if !wantClaims[ownerModeDigestV3(o.Read.OriginalBytes)] {
			return z, fail
		}
		delete(wantClaims, ownerModeDigestV3(o.Read.OriginalBytes))
	}
	if len(wantClaims) != 0 {
		return z, fail
	}
	return ReviewRiskNativePayablesV7(start, entries, ledger, originals, payments, pin)
}
