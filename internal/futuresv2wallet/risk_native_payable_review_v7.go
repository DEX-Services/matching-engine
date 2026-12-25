package futuresv2wallet

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math"
	"math/big"
	"sort"
)

// Exact fixed native reader projections from the independently committed
// deferred V7 source. They return actual stored originals and native key
// DIGESTS, not an authority issuer or a generic wallet lookup.
type RiskNativePayableOriginalReadV7 struct {
	PayableRef                                                                                                                   string
	OriginalBytes, PayablePlanBytes, PayableKey, PayableSignature, BeneficiaryConsentBytes, BeneficiaryKey, BeneficiarySignature []byte
	CurrentTotalRaw, CurrentPaidRaw, CurrentOutstandingRaw                                                                       string
	CurrentRevision                                                                                                              int64
	OriginalReceiptDigest, SourceWitnessDigest                                                                                   []byte
}
type RiskNativePayableOriginalPinV7 struct {
	OriginalSHA256, PayablePlanSHA256, PayableKeySHA256, PayableSignatureSHA256, BeneficiaryConsentSHA256, BeneficiaryKeySHA256, BeneficiarySignatureSHA256 string
	OriginalReceiptSHA256, SourceWitnessSHA256, IndependentReadProofSHA256                                                                                  string
	CurrentTotalRaw, CurrentPaidRaw, CurrentOutstandingRaw                                                                                                  string
	CurrentRevision                                                                                                                                         int64
}
type RiskNativePayableOriginalInputV7 struct {
	Read RiskNativePayableOriginalReadV7
	Pin  RiskNativePayableOriginalPinV7
}
type riskPayableOriginalV2 struct {
	Version                                                                                                                                                                                       int
	PayableRef, EffectID, IncidentID, Lane, ReleaseRef                                                                                                                                            string
	ReleaseEpoch                                                                                                                                                                                  int64
	Symbol, Asset, RecipientKind, RecipientOwner, SourceLotID, CustodyRef, FundingRef, FundingSHA256, PlanSHA256, InitialCashPostingSHA256, GrossClaimRaw, ImmediateCreditRaw, DeferredPayableRaw string
	Nonspendable                                                                                                                                                                                  bool
	NativeTxID                                                                                                                                                                                    string
}
type riskPayableConsentReadV7 struct {
	Version                                                                                                                                                                                                                                                                     int
	EffectID, IncidentID                                                                                                                                                                                                                                                        string
	Scope                                                                                                                                                                                                                                                                       RiskNativeScopeV1
	Head                                                                                                                                                                                                                                                                        RiskNativeHeadV1
	FundedPlanSHA256, PairedPlanSHA256, WillingConsentSHA256, BeneficiaryOwner, BeneficiaryLotID, ActualLossRaw, ActualPaidRaw, GrossProfitRaw, ImmediateCreditRaw, BeneficiaryPayableRaw, ClearingReceivableRaw, ClearingGrossRaw, ClearingActualCreditRaw, DeferredPayableRaw string
	Nonspendable                                                                                                                                                                                                                                                                bool
	ExpiresMS                                                                                                                                                                                                                                                                   int64
}
type riskPayablePlanReadV7 struct {
	riskPayableConsentReadV7
	BeneficiaryConsentSHA256 string
}
type riskPayableImmutableProofV7 struct{ PlanSHA, PlanKeySHA, PlanSignatureSHA, ConsentSHA, ConsentKeySHA, ConsentSignatureSHA string }
type riskPayableClaimV7 struct {
	proof                     riskPayableImmutableProofV7
	original                  riskPayableOriginalV2
	plan                      riskPayablePlanReadV7
	balance                   RiskPayableBalanceV1
	current                   RiskPayableBalanceV1
	currentRevision, revision int64
}

// Verify signed/admitted plan arithmetic and original immutable claim shape
// against the actual independent receipt's loss/debit/deficit. This does
// not verify the original physical willing-wallet credit or clearing pool
// timing posting: the native claim reader does not return those raw bytes.
func riskPayableProposedSplitV7(p riskPayablePlanReadV7, r RiskNativeReceiptV1) bool {
	if p.Version != 1 || p.EffectID != r.EffectID || p.IncidentID != r.Scope.IncidentID || p.Scope != r.Scope || !p.Nonspendable || p.ExpiresMS <= r.DecisionMS || p.ActualLossRaw != r.ActualTradingLossRaw || p.ActualPaidRaw != r.DebtorTradingPaidRaw || p.DeferredPayableRaw != r.TradingDeficitAddedRaw || !ownerModeDigestsV3(p.FundedPlanSHA256, p.PairedPlanSHA256, p.WillingConsentSHA256, p.BeneficiaryConsentSHA256) || !ownerModeIDsV3(p.BeneficiaryOwner, p.BeneficiaryLotID) || p.BeneficiaryOwner == r.Scope.DebtorOwner || p.BeneficiaryLotID == r.Scope.DebtorLotID {
		return false
	}
	l, lok := rnAmount(p.ActualLossRaw)
	d, dok := rnAmount(p.ActualPaidRaw)
	c, cok := rnAmount(p.GrossProfitRaw)
	if !lok || !dok || !cok || l.Sign() <= 0 || d.Cmp(l) >= 0 {
		return false
	}
	bp, cr, cash, clearCash, clearGross := rnI(0), rnI(0), rnI(0), rnI(0), rnI(0)
	if c.Cmp(l) >= 0 {
		cash = rnAdd(d, rnSub(c, l))
		bp = rnSub(c, cash)
	} else {
		cash = rnMinV1(c, d)
		bp = rnSub(c, cash)
		clearGross = rnSub(l, c)
		clearCash = rnMinV1(clearGross, rnSub(d, cash))
		cr = rnSub(clearGross, clearCash)
	}
	return p.ImmediateCreditRaw == cash.String() && p.BeneficiaryPayableRaw == bp.String() && p.ClearingReceivableRaw == cr.String() && p.ClearingGrossRaw == clearGross.String() && p.ClearingActualCreditRaw == clearCash.String() && rnAdd(bp, cr).String() == p.DeferredPayableRaw
}
func riskNativePayableOriginalBoundsV7(x RiskNativePayableOriginalReadV7) bool {
	return len(x.OriginalBytes) > 0 && len(x.OriginalBytes) <= 16384 && len(x.PayablePlanBytes) > 0 && len(x.PayablePlanBytes) <= 16384 && len(x.PayableKey) == 32 && len(x.PayableSignature) == 64 && len(x.BeneficiaryConsentBytes) > 0 && len(x.BeneficiaryConsentBytes) <= 16384 && len(x.BeneficiaryKey) == 32 && len(x.BeneficiarySignature) == 64 && len(x.OriginalReceiptDigest) == 32 && len(x.SourceWitnessDigest) == 32
}
func riskNativePayableOriginalV7(x RiskNativePayableOriginalReadV7, p RiskNativePayableOriginalPinV7, r RiskNativeReceiptV1, f RiskNativeFactsV1, entry RiskNativeEffectPinV1, start RiskNativeStartV1) (riskPayableClaimV7, bool) {
	var z riskPayableClaimV7
	if !riskNativePayableOriginalBoundsV7(x) || r.Kind != "LIQUIDATION" || f.Debtor == nil || f.Debtor.FeePaidRaw != "0" || r.TradingDeficitAddedRaw == "0" || !ownerModeDigestsV3(p.OriginalSHA256, p.PayablePlanSHA256, p.PayableKeySHA256, p.PayableSignatureSHA256, p.BeneficiaryConsentSHA256, p.BeneficiaryKeySHA256, p.BeneficiarySignatureSHA256, p.OriginalReceiptSHA256, p.SourceWitnessSHA256, p.IndependentReadProofSHA256) || p.PayableKeySHA256 == p.BeneficiaryKeySHA256 || p.OriginalReceiptSHA256 != entry.OriginalReceiptSHA256 || p.SourceWitnessSHA256 != f.NativeSourceWitnessSHA256 ||
		ownerModeDigestV3(x.OriginalBytes) != p.OriginalSHA256 || ownerModeDigestV3(x.PayablePlanBytes) != p.PayablePlanSHA256 || hex.EncodeToString(x.PayableKey) != p.PayableKeySHA256 || ownerModeDigestV3(x.PayableSignature) != p.PayableSignatureSHA256 || ownerModeDigestV3(x.BeneficiaryConsentBytes) != p.BeneficiaryConsentSHA256 || hex.EncodeToString(x.BeneficiaryKey) != p.BeneficiaryKeySHA256 || ownerModeDigestV3(x.BeneficiarySignature) != p.BeneficiarySignatureSHA256 || hex.EncodeToString(x.OriginalReceiptDigest) != p.OriginalReceiptSHA256 || hex.EncodeToString(x.SourceWitnessDigest) != p.SourceWitnessSHA256 ||
		x.CurrentTotalRaw != p.CurrentTotalRaw || x.CurrentPaidRaw != p.CurrentPaidRaw || x.CurrentOutstandingRaw != p.CurrentOutstandingRaw || x.CurrentRevision != p.CurrentRevision || x.CurrentRevision < 1 {
		return z, false
	}
	var orig riskPayableOriginalV2
	var plan riskPayablePlanReadV7
	var consent riskPayableConsentReadV7
	if !rnDecodeV1(x.OriginalBytes, &orig, 16384) || !rnDecodeV1(x.PayablePlanBytes, &plan, 16384) || !rnDecodeV1(x.BeneficiaryConsentBytes, &consent, 16384) || plan.riskPayableConsentReadV7 != consent || plan.BeneficiaryConsentSHA256 != p.BeneficiaryConsentSHA256 || plan.Head != f.BeforeHead || plan.ExpiresMS > f.BeforeHead.ExpiresMS || !riskPayableProposedSplitV7(plan, r) {
		return z, false
	}
	for _, s := range start.Starts {
		if s.Lot.ID == plan.BeneficiaryLotID {
			return z, false
		}
	}
	s := r.Scope
	expectedRef := "payable-v7-" + ownerModeDigestV3([]byte(r.EffectID+"\n"+orig.RecipientKind))
	if orig.Version != 2 || orig.PayableRef != x.PayableRef || orig.PayableRef != expectedRef || orig.EffectID != r.EffectID || orig.IncidentID != s.IncidentID || orig.Lane != s.Lane || orig.ReleaseRef != s.ReleaseRef || orig.ReleaseEpoch != s.ReleaseEpoch || orig.Symbol != s.Symbol || orig.Asset != s.Asset || orig.SourceLotID != plan.BeneficiaryLotID || orig.PlanSHA256 != p.PayablePlanSHA256 || !orig.Nonspendable || orig.NativeTxID != f.NativeTxID || !ownerModeIDsV3(orig.RecipientOwner, orig.CustodyRef, orig.FundingRef) || orig.RecipientOwner == s.DebtorOwner || !ownerModeDigestsV3(orig.InitialCashPostingSHA256, orig.FundingSHA256) {
		return z, false
	}
	if orig.RecipientKind == "BENEFICIARY" {
		if orig.RecipientOwner != plan.BeneficiaryOwner || orig.GrossClaimRaw != plan.GrossProfitRaw || orig.ImmediateCreditRaw != plan.ImmediateCreditRaw || orig.DeferredPayableRaw != plan.BeneficiaryPayableRaw {
			return z, false
		}
	} else if orig.RecipientKind == "CLEARING" {
		if orig.RecipientOwner == plan.BeneficiaryOwner || orig.GrossClaimRaw != plan.ClearingGrossRaw || orig.ImmediateCreditRaw != plan.ClearingActualCreditRaw || orig.DeferredPayableRaw != plan.ClearingReceivableRaw {
			return z, false
		}
	} else {
		return z, false
	}
	total, tok := rnAmount(x.CurrentTotalRaw)
	paid, pok := rnAmount(x.CurrentPaidRaw)
	out, ook := rnAmount(x.CurrentOutstandingRaw)
	if !tok || !pok || !ook || total.Sign() <= 0 || total.String() != orig.DeferredPayableRaw || rnAdd(paid, out).Cmp(total) != 0 {
		return z, false
	}
	base := RiskPayableBalanceV1{PayableRef: orig.PayableRef, OriginalSHA256: p.OriginalSHA256, IncidentID: s.IncidentID, Lane: s.Lane, Symbol: s.Symbol, Asset: s.Asset, OwnerID: orig.RecipientOwner, CustodyRef: orig.CustodyRef, FundingRef: orig.FundingRef, FundingSHA256: orig.FundingSHA256, RecipientKind: orig.RecipientKind, TotalRaw: total.String(), PaidRaw: "0", OutstandingRaw: total.String()}
	current := base
	current.PaidRaw, current.OutstandingRaw = paid.String(), out.String()
	return riskPayableClaimV7{original: orig, plan: plan, proof: riskPayableImmutableProofV7{p.PayablePlanSHA256, p.PayableKeySHA256, p.PayableSignatureSHA256, p.BeneficiaryConsentSHA256, p.BeneficiaryKeySHA256, p.BeneficiarySignatureSHA256}, balance: base, current: current, currentRevision: x.CurrentRevision, revision: 1}, true
}

// Exact nine-column native disbursement reader. The allocation, coverage,
// sink debit and original recipient posting bytes are retained once per
// actual effect; the native reader repeats the first three on each row.
type RiskNativePayableDisbursementReadV7 struct {
	AllocationOriginal, AllocationKey, AllocationSignature, CoverageOriginal, SinkDebitOriginal, BeneficiaryPostingOriginal, ClearingCollectionOriginal, ReceiptDigest, SourceWitnessDigest []byte
}
type RiskNativePayableDisbursementPinV7 struct {
	AllocationSHA256, AllocationKeySHA256, AllocationSignatureSHA256, CoverageSHA256, SinkDebitSHA256, PostingSHA256, ClearingCollectionSHA256, ReceiptSHA256, SourceWitnessSHA256, IndependentReadProofSHA256, SameXIDProofSHA256 string
}
type RiskNativePayableDisbursementInputV7 struct {
	Read RiskNativePayableDisbursementReadV7
	Pin  RiskNativePayableDisbursementPinV7
}
type RiskNativePayableClearingCustodyV7 struct {
	RiskNativeCustodyV1
	PrincipalRaw, SurplusRaw, FundedRaw string
}
type RiskNativePayableDisbursementEffectV7 struct {
	EffectID string
	Rows     []RiskNativePayableDisbursementInputV7
	// Exact actual same-XID original post-source recipient rows independently
	// authenticated from native source evidence, not inferred from postings.
	ActualPostCustody           []RiskNativeCustodyV1
	ActualPostClearing          []RiskNativePayableClearingCustodyV7
	ActualPostSourceProofSHA256 string
}
type riskPayableAllocationItemV7 struct {
	PayableRef, OriginalSHA256, OwnerID, CustodyRef, AmountRaw, ExpectedPaidRaw string
	PayableRevision, CustodyVersionBefore                                       int64
	CustodySHA256Before, FundingSHA256, RecipientKind                           string
}
type riskPayableAllocationOriginalV7 struct {
	Version                                                                                             int
	EffectID, IncidentID, Lane, Asset, Symbol, CoveragePlanSHA256, CoverageAmountRaw, SinkPaidBeforeRaw string
	SinkPaidVersion                                                                                     int64
	Allocations                                                                                         []riskPayableAllocationItemV7
	ExpiresMS                                                                                           int64
}
type riskPayableCoverageOriginalV7 struct {
	EffectID                 string `json:"effectId"`
	IncidentID               string `json:"incidentId"`
	DeficitLedgerRef         string `json:"deficitLedgerRef"`
	CoveragePlanSHA256       string `json:"coveragePlanSha256"`
	ActualDebitPostingSHA256 string `json:"actualDebitPostingSha256"`
	DestinationBeforeSHA256  string `json:"destinationBeforeSha256"`
	DestinationAfterSHA256   string `json:"destinationAfterSha256"`
	DestinationBeforeVersion int64  `json:"destinationBeforeVersion"`
	DestinationAfterVersion  int64  `json:"destinationAfterVersion"`
	ActualCreditBeforeRaw    string `json:"actualCreditBeforeRaw"`
	ActualCreditAfterRaw     string `json:"actualCreditAfterRaw"`
	ActualAmountRaw          string `json:"actualAmountRaw"`
	NativeTxID               string `json:"nativeTxID"`
}
type riskPayableDebitItemV7 struct{ PayableRef, PostingSHA256, AmountRaw string }
type riskPayableSinkDebitV7 struct {
	Version                                                                                                  int
	EffectID, IncidentID, ActualCoverageSHA256, AllocationPlanSHA256, AmountRaw, PaidBeforeRaw, PaidAfterRaw string
	BeforeRevision, AfterRevision                                                                            int64
	Disbursements                                                                                            []riskPayableDebitItemV7
	NativeTxID                                                                                               string
}
type riskPayablePostingReadV7 struct {
	Version                                                                                               int
	EffectID, IncidentID, PayableRef, PayableOriginalSHA256, AllocationPlanSHA256, CoverageOriginalSHA256 string
	Ordinal                                                                                               int64
	RecipientKind, AmountRaw, PaidBeforeRaw, PaidAfterRaw                                                 string
	BeforeCustody, AfterCustody                                                                           json.RawMessage
	NativeTxID                                                                                            string
}
type riskPayableClearingCollectionV7 struct {
	Version                                         int
	CollectionKind, EffectID, PayableRef, AmountRaw string
	Before, After                                   RiskNativePayableClearingCustodyV7
	NativeTxID                                      string
}

func riskPayableReadDigestV7(raw []byte, digest string, max int) bool {
	return len(raw) > 0 && len(raw) <= max && ownerModeDigestsV3(digest) && ownerModeDigestV3(raw) == digest
}
func riskPayableDisbursementBoundV7(r RiskNativePayableDisbursementReadV7) bool {
	return len(r.AllocationOriginal) > 0 && len(r.AllocationOriginal) <= 4<<20 && len(r.AllocationKey) == 32 && len(r.AllocationSignature) == 64 && len(r.CoverageOriginal) > 0 && len(r.CoverageOriginal) <= 16384 && len(r.SinkDebitOriginal) > 0 && len(r.SinkDebitOriginal) <= 16384 && len(r.BeneficiaryPostingOriginal) > 0 && len(r.BeneficiaryPostingOriginal) <= 16384 && len(r.ClearingCollectionOriginal) <= 16384 && len(r.ReceiptDigest) == 32 && len(r.SourceWitnessDigest) == 32
}
func riskPayableDisbursementPinsV7(x RiskNativePayableDisbursementInputV7, entry RiskNativeEffectPinV1, f RiskNativeFactsV1) bool {
	r, p := x.Read, x.Pin
	return riskPayableDisbursementBoundV7(r) && ownerModeDigestsV3(p.AllocationKeySHA256, p.AllocationSignatureSHA256, p.ReceiptSHA256, p.SourceWitnessSHA256, p.IndependentReadProofSHA256, p.SameXIDProofSHA256) && p.SameXIDProofSHA256 == entry.SameXIDWitnessSHA256 && p.ReceiptSHA256 == entry.OriginalReceiptSHA256 && p.SourceWitnessSHA256 == f.NativeSourceWitnessSHA256 &&
		riskPayableReadDigestV7(r.AllocationOriginal, p.AllocationSHA256, 4<<20) && hex.EncodeToString(r.AllocationKey) == p.AllocationKeySHA256 && ownerModeDigestV3(r.AllocationSignature) == p.AllocationSignatureSHA256 && riskPayableReadDigestV7(r.CoverageOriginal, p.CoverageSHA256, 16384) && riskPayableReadDigestV7(r.SinkDebitOriginal, p.SinkDebitSHA256, 16384) && riskPayableReadDigestV7(r.BeneficiaryPostingOriginal, p.PostingSHA256, 16384) && hex.EncodeToString(r.ReceiptDigest) == p.ReceiptSHA256 && hex.EncodeToString(r.SourceWitnessDigest) == p.SourceWitnessSHA256 && ((r.ClearingCollectionOriginal == nil && p.ClearingCollectionSHA256 == "") || riskPayableReadDigestV7(r.ClearingCollectionOriginal, p.ClearingCollectionSHA256, 16384))
}
func riskPayableWalletCreditExactV7(before, after RiskNativeCustodyV1, amount string) bool {
	a, ok := rnAmount(amount)
	b, bok := rnAmount(before.TotalRaw)
	c, cok := rnAmount(after.TotalRaw)
	return ok && bok && cok && a.Sign() > 0 && rnCustody(before) && rnCustody(after) && rnSameCustody(before, after) && before.Version < math.MaxInt64 && after.Version == before.Version+1 && after.CustodySHA256 != before.CustodySHA256 && before.HeldRaw == after.HeldRaw && rnAdd(b, a).Cmp(c) == 0
}
func riskPayableClearingCreditExactV7(before, after RiskNativePayableClearingCustodyV7, amount string) bool {
	if !riskPayableWalletCreditExactV7(before.RiskNativeCustodyV1, after.RiskNativeCustodyV1, amount) || before.HeldRaw != "0" || after.HeldRaw != "0" || before.FundedRaw != after.FundedRaw {
		return false
	}
	a, e := CalculateRiskPayableClearingCashV1(before.FundedRaw, before.PrincipalRaw, before.SurplusRaw, amount)
	bp, bpok := rnAmount(before.PrincipalRaw)
	bs, bsok := rnAmount(before.SurplusRaw)
	ap, apok := rnAmount(after.PrincipalRaw)
	as, asok := rnAmount(after.SurplusRaw)
	return e == nil && bpok && bsok && apok && asok && rnAdd(bp, bs).String() == before.TotalRaw && rnAdd(ap, as).String() == after.TotalRaw && a.PrincipalAfterRaw == after.PrincipalRaw && a.SurplusAfterRaw == after.SurplusRaw
}
func riskPayableCustodyIdentityV7(c RiskNativeCustodyV1, a riskPayableAllocationItemV7, b RiskPayableBalanceV1) bool {
	return c.OwnerID == a.OwnerID && c.CustodyRef == a.CustodyRef && c.FundingEvidenceRef == b.FundingRef && c.FundingSHA256 == b.FundingSHA256 && c.FundingSHA256 == a.FundingSHA256 && c.Version == a.CustodyVersionBefore && c.CustodySHA256 == a.CustodySHA256Before
}

// Exact original coverage credit -> actual sink debit -> approved ordered
// per-claim actual original postings and independently authenticated
// post-source. Only actual paid/collected atoms consume claim balances.
func applyRiskNativePayableDisbursementV7(g RiskNativePayableDisbursementEffectV7, r RiskNativeReceiptV1, f RiskNativeFactsV1, entry RiskNativeEffectPinV1, claims map[string]*riskPayableClaimV7, sinkPaid string, sinkRevision int64) (string, int64, bool) {
	if g.EffectID != r.EffectID || r.Kind != "ADL" && r.Kind != "RESERVE" || f.Coverage == nil || len(g.Rows) == 0 || len(g.Rows) > 8192 || len(g.ActualPostCustody) > 8192 || len(g.ActualPostClearing) > 1 || !ownerModeDigestsV3(g.ActualPostSourceProofSHA256) {
		return "", 0, false
	}
	first := g.Rows[0]
	if !riskPayableDisbursementPinsV7(first, entry, f) {
		return "", 0, false
	}
	var plan riskPayableAllocationOriginalV7
	var coverage riskPayableCoverageOriginalV7
	var debit riskPayableSinkDebitV7
	if !rnDecodeV1(first.Read.AllocationOriginal, &plan, 4<<20) || !rnDecodeV1(first.Read.CoverageOriginal, &coverage, 16384) || !rnDecodeV1(first.Read.SinkDebitOriginal, &debit, 16384) || plan.Version != 1 || plan.EffectID != r.EffectID || plan.IncidentID != r.Scope.IncidentID || plan.Lane != r.Scope.Lane || plan.Asset != r.Scope.Asset || plan.Symbol != r.Scope.Symbol || plan.ExpiresMS <= r.DecisionMS || plan.ExpiresMS > f.BeforeHead.ExpiresMS || plan.CoverageAmountRaw != r.TradingCoveredRaw || plan.SinkPaidBeforeRaw != sinkPaid || plan.SinkPaidVersion != sinkRevision || len(plan.Allocations) != len(g.Rows) || len(debit.Disbursements) != len(g.Rows) || !ownerModeDigestsV3(plan.CoveragePlanSHA256) ||
		coverage.EffectID != r.EffectID || coverage.IncidentID != r.Scope.IncidentID || coverage.DeficitLedgerRef != f.Coverage.DeficitLedgerRef || coverage.CoveragePlanSHA256 != plan.CoveragePlanSHA256 || coverage.ActualAmountRaw != r.TradingCoveredRaw || coverage.ActualCreditBeforeRaw != f.Coverage.CreditBeforeRaw || coverage.ActualCreditAfterRaw != f.Coverage.CreditAfterRaw || coverage.ActualCreditBeforeRaw != sinkPaid || coverage.NativeTxID != f.NativeTxID || first.Pin.CoverageSHA256 != f.Coverage.PostingSHA256 || coverage.DestinationBeforeVersion < 1 || coverage.DestinationBeforeVersion == math.MaxInt64 || coverage.DestinationAfterVersion != coverage.DestinationBeforeVersion+1 || !ownerModeDigestsV3(coverage.DestinationBeforeSHA256, coverage.DestinationAfterSHA256, coverage.ActualDebitPostingSHA256) || coverage.DestinationAfterSHA256 == coverage.DestinationBeforeSHA256 ||
		debit.Version != 1 || debit.EffectID != r.EffectID || debit.IncidentID != r.Scope.IncidentID || debit.ActualCoverageSHA256 != first.Pin.CoverageSHA256 || debit.AllocationPlanSHA256 != first.Pin.AllocationSHA256 || debit.AmountRaw != r.TradingCoveredRaw || debit.PaidBeforeRaw != sinkPaid || debit.PaidAfterRaw != coverage.ActualCreditAfterRaw || debit.BeforeRevision != sinkRevision || sinkRevision < 1 || sinkRevision == math.MaxInt64 || debit.AfterRevision != sinkRevision+1 || debit.NativeTxID != f.NativeTxID {
		return "", 0, false
	}
	if r.Kind == "ADL" && (f.Eligible == nil || coverage.ActualDebitPostingSHA256 != f.Eligible.NativeCashPostingSHA256) {
		return "", 0, false
	}
	// For reserve the actual debit witness is tied to its independently
	// authenticated native coverage original and source; the generic receipt
	// has no independently reconstructible native reserve cash posting bytes.
	rows := make([]RiskPayableBalanceV1, 0, len(claims))
	out := new(big.Int)
	for _, c := range claims {
		rows = append(rows, c.balance)
		q, ok := rnAmount(c.balance.OutstandingRaw)
		if !ok {
			return "", 0, false
		}
		out.Add(out, q)
	}
	if out.String() != r.DeficitBeforeRaw {
		return "", 0, false
	}
	allocations := make([]RiskPayableAllocationV1, len(plan.Allocations))
	for j, a := range plan.Allocations {
		allocations[j] = RiskPayableAllocationV1{PayableRef: a.PayableRef, OriginalSHA256: a.OriginalSHA256, OwnerID: a.OwnerID, CustodyRef: a.CustodyRef, AmountRaw: a.AmountRaw, ExpectedPaidRaw: a.ExpectedPaidRaw, RecipientKind: a.RecipientKind}
	}
	result, e := CalculateRiskPayableAllocationsV1(rows, allocations, r.TradingCoveredRaw, out.String())
	if e != nil {
		return "", 0, false
	}
	finalCustody := map[string]RiskNativeCustodyV1{}
	for _, c := range g.ActualPostCustody {
		if !rnCustody(c) || finalCustody[c.OwnerID].OwnerID != "" {
			return "", 0, false
		}
		finalCustody[c.OwnerID] = c
	}
	finalClearing := map[string]RiskNativePayableClearingCustodyV7{}
	for _, c := range g.ActualPostClearing {
		if !rnCustody(c.RiskNativeCustodyV1) || finalClearing[c.OwnerID].OwnerID != "" {
			return "", 0, false
		}
		finalClearing[c.OwnerID] = c
	}
	tails := map[string]RiskNativeCustodyV1{}
	clearTails := map[string]RiskNativePayableClearingCustodyV7{}
	ownerChain := []RiskPayableWalletCreditInputV1{}
	seenPosting := map[string]bool{}
	for j, x := range g.Rows {
		if !riskPayableDisbursementPinsV7(x, entry, f) || x.Pin.AllocationSHA256 != first.Pin.AllocationSHA256 || x.Pin.AllocationKeySHA256 != first.Pin.AllocationKeySHA256 || x.Pin.AllocationSignatureSHA256 != first.Pin.AllocationSignatureSHA256 || x.Pin.CoverageSHA256 != first.Pin.CoverageSHA256 || x.Pin.SinkDebitSHA256 != first.Pin.SinkDebitSHA256 || seenPosting[x.Pin.PostingSHA256] {
			return "", 0, false
		}
		seenPosting[x.Pin.PostingSHA256] = true
		a, q := plan.Allocations[j], result[j]
		claim, ok := claims[a.PayableRef]
		if !ok || claim.revision != a.PayableRevision || claim.revision == math.MaxInt64 || a.OwnerID == r.Scope.DebtorOwner {
			return "", 0, false
		}
		var post riskPayablePostingReadV7
		if !rnDecodeV1(x.Read.BeneficiaryPostingOriginal, &post, 16384) || post.Version != 1 || post.EffectID != r.EffectID || post.IncidentID != r.Scope.IncidentID || post.PayableRef != a.PayableRef || post.PayableOriginalSHA256 != a.OriginalSHA256 || post.AllocationPlanSHA256 != first.Pin.AllocationSHA256 || post.CoverageOriginalSHA256 != first.Pin.CoverageSHA256 || post.Ordinal != int64(j+1) || post.RecipientKind != a.RecipientKind || post.AmountRaw != a.AmountRaw || post.PaidBeforeRaw != claim.balance.PaidRaw || post.PaidAfterRaw != q.PaidAfterRaw || post.NativeTxID != f.NativeTxID || debit.Disbursements[j] != (riskPayableDebitItemV7{a.PayableRef, x.Pin.PostingSHA256, a.AmountRaw}) {
			return "", 0, false
		}
		if a.RecipientKind == "BENEFICIARY" {
			if x.Read.ClearingCollectionOriginal != nil {
				return "", 0, false
			}
			var before, after RiskNativeCustodyV1
			if !rnDecodeV1(post.BeforeCustody, &before, 16384) || !rnDecodeV1(post.AfterCustody, &after, 16384) || !riskPayableCustodyIdentityV7(before, a, claim.balance) || !riskPayableWalletCreditExactV7(before, after, a.AmountRaw) {
				return "", 0, false
			}
			if prior, exists := tails[a.OwnerID]; exists && prior != before {
				return "", 0, false
			}
			tails[a.OwnerID] = after
			if r.Kind == "ADL" && f.Eligible != nil && a.OwnerID == f.Eligible.Before.OwnerID {
				ownerChain = append(ownerChain, RiskPayableWalletCreditInputV1{Original: bytes.Clone(x.Read.BeneficiaryPostingOriginal), Pin: RiskPayableWalletCreditPinV1{ActualOriginalSHA256: x.Pin.PostingSHA256, ActualSameXIDProofSHA256: x.Pin.SameXIDProofSHA256, CurrentIndependentSourceProofSHA256: g.ActualPostSourceProofSHA256}})
			}
		} else if a.RecipientKind == "CLEARING" {
			var c riskPayableClearingCollectionV7
			var before, after RiskNativePayableClearingCustodyV7
			if !rnDecodeV1(x.Read.ClearingCollectionOriginal, &c, 16384) || !rnDecodeV1(post.BeforeCustody, &before, 16384) || !rnDecodeV1(post.AfterCustody, &after, 16384) || c.Version != 1 || c.CollectionKind != "CLEARING_RECEIVABLE" || c.EffectID != r.EffectID || c.PayableRef != a.PayableRef || c.AmountRaw != a.AmountRaw || c.NativeTxID != f.NativeTxID || c.Before != before || c.After != after || !riskPayableCustodyIdentityV7(before.RiskNativeCustodyV1, a, claim.balance) || !riskPayableClearingCreditExactV7(before, after, a.AmountRaw) {
				return "", 0, false
			}
			if prior, exists := clearTails[a.OwnerID]; exists && prior != before {
				return "", 0, false
			}
			clearTails[a.OwnerID] = after
		} else {
			return "", 0, false
		}
		claim.balance.PaidRaw, claim.balance.OutstandingRaw = q.PaidAfterRaw, q.OutstandingAfterRaw
		claim.revision++
	}
	if len(tails) != len(finalCustody) || len(clearTails) != len(finalClearing) {
		return "", 0, false
	}
	for owner, after := range tails {
		if finalCustody[owner] != after {
			return "", 0, false
		}
	}
	for owner, after := range clearTails {
		if finalClearing[owner] != after {
			return "", 0, false
		}
	}
	if len(ownerChain) > 0 {
		after, ok := finalCustody[f.Eligible.Before.OwnerID]
		if !ok {
			return "", 0, false
		}
		if _, e = VerifyRiskPayableWalletCreditTailV1(r.EffectID, r.Scope.IncidentID, f.NativeTxID, f.Eligible.After.Custody, after, ownerChain); e != nil {
			return "", 0, false
		}
	}
	return debit.PaidAfterRaw, debit.AfterRevision, true
}

// Independently authenticated current complete original claim roster and
// exact actual native receipt chain. The pin is an external trust input,
// not a generated signature or proof that an absent claim is paid.
type RiskNativePayableRosterPinV7 struct {
	Scope                               RiskNativeScopeV1
	IndependentCurrentRosterProofSHA256 string
	ActualPaidRaw, ActualOutstandingRaw string
}
type RiskNativePayableReviewV7 struct {
	scope    RiskNativeScopeV1
	balances []RiskPayableBalanceV1
	status   RiskPayableDischargeStatusV1
	valid    bool
}

func (v RiskNativePayableReviewV7) Claims() ([]RiskPayableBalanceV1, bool) {
	if !v.valid {
		return nil, false
	}
	return append([]RiskPayableBalanceV1{}, v.balances...), true
}

// This is solely the exact payable component of independently authenticated
// original/paid/outstanding accounting. Not cash available, retirement,
// cross-epoch transfer or original physical timing proof.
func (v RiskNativePayableReviewV7) ObservedPayableStatus() (RiskPayableDischargeStatusV1, bool) {
	return v.status, v.valid
}
func ownRiskNativePayableReadsV7(originals []RiskNativePayableOriginalInputV7, payments []RiskNativePayableDisbursementEffectV7) ([]RiskNativePayableOriginalInputV7, []RiskNativePayableDisbursementEffectV7, bool) {
	if len(originals) > 8192 || len(payments) > riskNativeEffectsV1 {
		return nil, nil, false
	}
	budget := int64(0)
	charge := func(b ...[]byte) bool {
		for _, x := range b {
			budget += int64(len(x))
			if budget > 64<<20 {
				return false
			}
		}
		return true
	}
	o := make([]RiskNativePayableOriginalInputV7, len(originals))
	for j, x := range originals {
		r := x.Read
		if !riskNativePayableOriginalBoundsV7(r) || !charge(r.OriginalBytes, r.PayablePlanBytes, r.PayableKey, r.PayableSignature, r.BeneficiaryConsentBytes, r.BeneficiaryKey, r.BeneficiarySignature, r.OriginalReceiptDigest, r.SourceWitnessDigest) {
			return nil, nil, false
		}
		r.OriginalBytes, r.PayablePlanBytes, r.PayableKey, r.PayableSignature = bytes.Clone(r.OriginalBytes), bytes.Clone(r.PayablePlanBytes), bytes.Clone(r.PayableKey), bytes.Clone(r.PayableSignature)
		r.BeneficiaryConsentBytes, r.BeneficiaryKey, r.BeneficiarySignature, r.OriginalReceiptDigest, r.SourceWitnessDigest = bytes.Clone(r.BeneficiaryConsentBytes), bytes.Clone(r.BeneficiaryKey), bytes.Clone(r.BeneficiarySignature), bytes.Clone(r.OriginalReceiptDigest), bytes.Clone(r.SourceWitnessDigest)
		o[j] = RiskNativePayableOriginalInputV7{Read: r, Pin: x.Pin}
	}
	p := make([]RiskNativePayableDisbursementEffectV7, len(payments))
	for j, x := range payments {
		if len(x.Rows) == 0 || len(x.Rows) > 8192 || len(x.ActualPostCustody) > 8192 || len(x.ActualPostClearing) > 1 {
			return nil, nil, false
		}
		g := RiskNativePayableDisbursementEffectV7{EffectID: x.EffectID, Rows: make([]RiskNativePayableDisbursementInputV7, len(x.Rows)), ActualPostCustody: append([]RiskNativeCustodyV1{}, x.ActualPostCustody...), ActualPostClearing: append([]RiskNativePayableClearingCustodyV7{}, x.ActualPostClearing...), ActualPostSourceProofSHA256: x.ActualPostSourceProofSHA256}
		for k, y := range x.Rows {
			r := y.Read
			if !riskPayableDisbursementBoundV7(r) || !charge(r.AllocationOriginal, r.AllocationKey, r.AllocationSignature, r.CoverageOriginal, r.SinkDebitOriginal, r.BeneficiaryPostingOriginal, r.ClearingCollectionOriginal, r.ReceiptDigest, r.SourceWitnessDigest) {
				return nil, nil, false
			}
			r.AllocationOriginal, r.AllocationKey, r.AllocationSignature, r.CoverageOriginal, r.SinkDebitOriginal = bytes.Clone(r.AllocationOriginal), bytes.Clone(r.AllocationKey), bytes.Clone(r.AllocationSignature), bytes.Clone(r.CoverageOriginal), bytes.Clone(r.SinkDebitOriginal)
			r.BeneficiaryPostingOriginal, r.ClearingCollectionOriginal, r.ReceiptDigest, r.SourceWitnessDigest = bytes.Clone(r.BeneficiaryPostingOriginal), bytes.Clone(r.ClearingCollectionOriginal), bytes.Clone(r.ReceiptDigest), bytes.Clone(r.SourceWitnessDigest)
			g.Rows[k] = RiskNativePayableDisbursementInputV7{Read: r, Pin: y.Pin}
		}
		p[j] = g
	}
	return o, p, true
}

// Complete current payable review from two actual fixed original read
// contracts and the independently verified ordered native incident ledger.
// Reconstruct paid revisions from actual original payment effects only,
// never the current balance's paid claim or a proposed allocation.
// Each original initial cash/timing confirmation is a DISTINCT source
// prerequisite: these claim/readback rows lack deferred actual funded-pair
// and timing posting bytes. Do not use this to declare native funded
// settlement or release a lane, even when zero claim balance is observed.
func ReviewRiskNativePayablesV7(startRaw []byte, entries []RiskNativeEffectInputV1, ledger RiskNativeLedgerPinV1, originals []RiskNativePayableOriginalInputV7, payments []RiskNativePayableDisbursementEffectV7, pin RiskNativePayableRosterPinV7) (RiskNativePayableReviewV7, error) {
	var z RiskNativePayableReviewV7
	fail := ErrRiskDeferredPayableV1
	if !ownerModeDigestsV3(pin.IndependentCurrentRosterProofSHA256) || pin.Scope != ledger.Start.Scope || pin.Scope.Mode != "ISOLATED" {
		return z, fail
	}
	startRaw, entries, ok := ownRiskNativeReviewLedgerV7(startRaw, entries)
	if !ok {
		return z, fail
	}
	originals, payments, ok = ownRiskNativePayableReadsV7(originals, payments)
	if !ok {
		return z, fail
	}
	actual, e := VerifyRiskNativeIncidentLedgerV1(startRaw, entries, ledger)
	if e != nil {
		return z, e
	}
	var start RiskNativeStartV1
	if !rnDecodeV1(startRaw, &start, riskNativeDocV1) {
		return z, fail
	}
	type ledgerItem struct {
		r   RiskNativeReceiptV1
		f   RiskNativeFactsV1
		pin RiskNativeEffectPinV1
	}
	ordered := make([]ledgerItem, len(entries))
	byEffect := map[string]ledgerItem{}
	for j, x := range entries {
		var r RiskNativeReceiptV1
		var f RiskNativeFactsV1
		if !rnDecodeV1(x.OriginalReceipt, &r, 32768) || !rnDecodeV1(x.NativeFacts, &f, 65536) {
			return z, fail
		}
		item := ledgerItem{r, f, x.Pin}
		ordered[j] = item
		byEffect[r.EffectID] = item
	}
	claimsByEffect := map[string][]*riskPayableClaimV7{}
	allClaims := map[string]*riskPayableClaimV7{}
	last := ""
	for _, x := range originals {
		var o riskPayableOriginalV2
		if !rnDecodeV1(x.Read.OriginalBytes, &o, 16384) || x.Read.PayableRef <= last {
			return z, fail
		}
		last = x.Read.PayableRef
		item, ok := byEffect[o.EffectID]
		if !ok {
			return z, fail
		}
		claim, ok := riskNativePayableOriginalV7(x.Read, x.Pin, item.r, item.f, item.pin, start)
		if !ok {
			return z, fail
		}
		if _, exists := allClaims[o.PayableRef]; exists {
			return z, fail
		}
		if item.f.Debtor == nil || claim.balance.OwnerID == item.f.Debtor.Before.OwnerID || claim.balance.CustodyRef == item.f.Debtor.Before.Custody.CustodyRef || claim.balance.FundingRef == item.f.Debtor.Before.Custody.FundingEvidenceRef || claim.balance.FundingSHA256 == item.f.Debtor.Before.Custody.FundingSHA256 {
			return z, fail
		}
		allClaims[o.PayableRef] = &claim
		claimsByEffect[o.EffectID] = append(claimsByEffect[o.EffectID], &claim)
	}
	payByEffect := map[string]RiskNativePayableDisbursementEffectV7{}
	for _, g := range payments {
		if _, ok := byEffect[g.EffectID]; !ok {
			return z, fail
		}
		if _, dup := payByEffect[g.EffectID]; dup {
			return z, fail
		}
		payByEffect[g.EffectID] = g
	}
	active := map[string]*riskPayableClaimV7{}
	paid, rev := "0", int64(1)
	for _, item := range ordered {
		r, f, x := item.r, item.f, item.pin
		created := claimsByEffect[r.EffectID]
		if r.Kind == "LIQUIDATION" && r.TradingDeficitAddedRaw != "0" {
			if len(created) < 1 || len(created) > 2 {
				return z, fail
			}
			plan := created[0].plan
			seen := map[string]bool{}
			total := new(big.Int)
			var first *riskPayableClaimV7
			for _, c := range created {
				if c.plan != plan || c.proof != created[0].proof || seen[c.original.RecipientKind] {
					return z, fail
				}
				seen[c.original.RecipientKind] = true
				n, ok := rnAmount(c.balance.TotalRaw)
				if !ok {
					return z, fail
				}
				total.Add(total, n)
				if first != nil && (first.balance.OwnerID == c.balance.OwnerID || first.balance.CustodyRef == c.balance.CustodyRef || first.balance.FundingRef == c.balance.FundingRef || first.balance.FundingSHA256 == c.balance.FundingSHA256) {
					return z, fail
				}
				first = c
				active[c.balance.PayableRef] = c
			}
			if total.String() != r.TradingDeficitAddedRaw || seen["BENEFICIARY"] != (plan.BeneficiaryPayableRaw != "0") || seen["CLEARING"] != (plan.ClearingReceivableRaw != "0") {
				return z, fail
			}
		} else if len(created) != 0 {
			return z, fail
		}
		group, has := payByEffect[r.EffectID]
		if r.TradingCoveredRaw != "0" {
			if !has {
				return z, fail
			}
			paid, rev, ok = applyRiskNativePayableDisbursementV7(group, r, f, x, active, paid, rev)
			if !ok {
				return z, fail
			}
		} else if has {
			return z, fail
		}
		remaining := new(big.Int)
		for _, c := range active {
			n, ok := rnAmount(c.balance.OutstandingRaw)
			if !ok {
				return z, fail
			}
			remaining.Add(remaining, n)
		}
		if remaining.String() != r.DeficitAfterRaw {
			return z, fail
		}
	}
	if len(active) != len(allClaims) || paid != pin.ActualPaidRaw || actual.TradingDeficitRaw != pin.ActualOutstandingRaw {
		return z, fail
	}
	rows := make([]RiskPayableBalanceV1, 0, len(active))
	for _, c := range active {
		if c.revision != c.currentRevision || c.balance != c.current {
			return z, fail
		}
		rows = append(rows, c.balance)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].PayableRef < rows[j].PayableRef })
	status, e := RiskPayableDischargeStatusForV1(rows, actual.RemainingQtyRaw, paid, actual.TradingDeficitRaw, pin.IndependentCurrentRosterProofSHA256)
	if e != nil {
		return z, e
	}
	return RiskNativePayableReviewV7{scope: actual.Scope, balances: rows, status: status, valid: true}, nil
}
