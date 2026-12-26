package futuresv2wallet

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"math"
	"math/big"
	"reflect"
	"time"
)

// All original/approval and current checkpoint pins must be independently
// authenticated by the configured protected proof provider. No V7 signature
// domain or issuer has been established by the raw native source itself.
type RiskIncidentCurrentHeadProofV7 struct {
	Symbol, NamespaceRef, WriterID, LeaseSHA256, SourceSHA256, BookSHA256 string
	WriterGeneration, SourceSequence, BookSequence, DispatchNo            int64
	Approval                                                              RiskDeferredOriginalApprovalPinV7
}
type RiskIncidentMarkerReviewPinV7 struct {
	PriorLedger, ThroughMarkerLedger RiskNativeLedgerPinV1
	Plan                             RiskLiquidationCompletePinV1
	Original                         RiskNativeTerminalOriginalPinV7
}
type RiskIncidentDisbursementsPinV7 struct {
	Rows                        []RiskNativePayableDisbursementPinV7
	ActualPostCustody           []RiskNativeCustodyV1
	ActualPostClearing          []RiskNativePayableClearingCustodyV7
	ActualPostSourceProofSHA256 string
}
type RiskIncidentEntryReviewPinV7 struct {
	EffectID                                            string
	Receipt                                             RiskNativeEffectPinV1
	Approval, Composition                               RiskDeferredOriginalApprovalPinV7
	CheckpointRosterSHA256, CheckpointRosterProofSHA256 string
	Operation, Coverage                                 *RiskDeferredOriginalApprovalPinV7
	PairedPrice                                         *RiskPairedPinV2
	Funded                                              *RiskNativeFundedReadPinV7
	Deferred                                            *RiskNativeVerifiedDeferredOriginalV7
	Marker                                              *RiskIncidentMarkerReviewPinV7
	Disbursements                                       RiskIncidentDisbursementsPinV7
}
type RiskIncidentOriginalReviewPinV7 struct {
	Scope                                                                                                                                   RiskIncidentOriginalReadScopeV7
	OriginalReadSHA256, IndependentReadApprovalProofSHA256, IndependentReadProofSHA256, IndependentCurrentHeadsProofSHA256, NamespaceSHA256 string
	Start                                                                                                                                   RiskDeferredOriginalApprovalPinV7
	CurrentHeads                                                                                                                            []RiskIncidentCurrentHeadProofV7
	Ledger                                                                                                                                  RiskNativeLedgerPinV1
	Entries                                                                                                                                 []RiskIncidentEntryReviewPinV7
	Payables                                                                                                                                []RiskNativePayableOriginalPinV7
	PayableRoster                                                                                                                           RiskNativePayableRosterPinV7
}
type RiskIncidentVerifiedOriginalV7 struct {
	actual      RiskNativeMatcherActualV7
	payables    RiskNativePayableReviewV7
	originalSHA string
	expires     int64
	valid       bool
}

func (v RiskIncidentVerifiedOriginalV7) ActualIncident() (RiskNativeMatcherActualV7, bool) {
	return v.actual, v.valid && time.Now().UTC().Unix() < v.expires
}
func (v RiskIncidentVerifiedOriginalV7) Payables() (RiskNativePayableReviewV7, bool) {
	return v.payables, v.valid && time.Now().UTC().Unix() < v.expires
}

func ownIncidentReviewPinV7(p RiskIncidentOriginalReviewPinV7) (RiskIncidentOriginalReviewPinV7, bool) {
	var z RiskIncidentOriginalReviewPinV7
	scope, ok := OwnRiskIncidentOriginalReadScopeV7(p.Scope)
	if !ok || len(p.CurrentHeads) != len(scope.CheckpointRoster) || len(p.Entries) != int(scope.ExpectedSequence) || len(p.Payables) > 8192 {
		return z, false
	}
	p.Scope = scope
	p.CurrentHeads = append([]RiskIncidentCurrentHeadProofV7{}, p.CurrentHeads...)
	p.Payables = append([]RiskNativePayableOriginalPinV7{}, p.Payables...)
	p.Entries = append([]RiskIncidentEntryReviewPinV7{}, p.Entries...)
	n := 0
	for j := range p.Entries {
		x := &p.Entries[j]
		if len(x.Disbursements.Rows) > 8192 || len(x.Disbursements.ActualPostCustody) > 4096 || len(x.Disbursements.ActualPostClearing) > 4096 {
			return z, false
		}
		n += len(x.Disbursements.Rows) + len(x.Disbursements.ActualPostCustody) + len(x.Disbursements.ActualPostClearing)
		if n > 32768 {
			return z, false
		}
		x.Disbursements.Rows = append([]RiskNativePayableDisbursementPinV7{}, x.Disbursements.Rows...)
		x.Disbursements.ActualPostCustody = append([]RiskNativeCustodyV1{}, x.Disbursements.ActualPostCustody...)
		x.Disbursements.ActualPostClearing = append([]RiskNativePayableClearingCustodyV7{}, x.Disbursements.ActualPostClearing...)
		if x.Operation != nil {
			q := *x.Operation
			x.Operation = &q
		}
		if x.Coverage != nil {
			q := *x.Coverage
			x.Coverage = &q
		}
		if x.PairedPrice != nil {
			q := *x.PairedPrice
			x.PairedPrice = &q
		}
		if x.Funded != nil {
			q := *x.Funded
			x.Funded = &q
		}
		if x.Deferred != nil {
			q := *x.Deferred
			x.Deferred = &q
		}
		if x.Marker != nil {
			q := *x.Marker
			if len(q.Plan.ActualFundedOriginalSHA256) > 8192 {
				return z, false
			}
			q.Plan.ActualFundedOriginalSHA256 = append([]string{}, q.Plan.ActualFundedOriginalSHA256...)
			x.Marker = &q
		}
	}
	return p, true
}

// Shared immutable bytes exactly as stored by both native readers, never
// a manufactured receipt or substituted independently admitted evidence.
func riskIncidentSharedEntrySHA7(x RiskIncidentOriginalEntryV7) string {
	v := RiskIncidentOriginalEntryV7{OriginalReceipt: x.OriginalReceipt, NativeFacts: x.NativeFacts, SameXIDWitness: x.SameXIDWitness, SourceWitness: x.SourceWitness, ApprovalOriginal: x.ApprovalOriginal, ApprovalSignerRef: x.ApprovalSignerRef, ApprovalKeyDigest: x.ApprovalKeyDigest, ApprovalSignature: x.ApprovalSignature, PreSource: x.PreSource, PreBook: x.PreBook, PostSource: x.PostSource, PostBook: x.PostBook, Outbox: x.Outbox, Funded: x.Funded, Operation: x.Operation, Composition: x.Composition}
	raw, e := json.Marshal(v)
	if e != nil {
		return ""
	}
	return ownerModeDigestV3(raw)
}
func riskIncidentSharedDeferredSHA7(x RiskDeferredOriginalReadbackV7) string {
	f := &RiskNativeFundedReadV7{OriginalBytes: x.FundedOriginal, FundedPlanBytes: x.FundedPlanOriginal, FundedPlanSigner: x.FundedSignerRef, FundedPlanKey: x.FundedKeyDigest, FundedPlanSignature: x.FundedSignature, WillingConsentBytes: x.WillingConsentOriginal, WillingConsentKey: x.WillingKeyDigest, WillingConsentSignature: x.WillingSignature, OriginalReceiptDigest: sha256RawRiskIncidentV7(x.ReceiptOriginal), SourceWitnessDigest: sha256RawRiskIncidentV7(x.SourceWitnessOriginal)}
	o := &RiskIncidentOperationReadV7{x.PairedPlanOriginal, x.PairedProofDigest, x.PairedSignerRef, x.PairedKeyDigest, x.PairedSignature}
	c := RiskIncidentCompositionReadV7{x.CompositionApprovalOriginal, x.CompositionSignerRef, x.CompositionKeyDigest, x.CompositionSignature, x.CompositionCheckpointRosterOriginal, x.CompositionCheckpointRosterProofDigest}
	return riskIncidentSharedEntrySHA7(RiskIncidentOriginalEntryV7{OriginalReceipt: x.ReceiptOriginal, NativeFacts: x.NativeFactsOriginal, SameXIDWitness: x.SameXidWitnessOriginal, SourceWitness: x.SourceWitnessOriginal, ApprovalOriginal: x.SettlementApprovalOriginal, ApprovalSignerRef: x.SettlementSignerRef, ApprovalKeyDigest: x.SettlementKeyDigest, ApprovalSignature: x.SettlementSignature, PreSource: x.PreSourceOriginal, PreBook: x.PreBookOriginal, PostSource: x.PostSourceOriginal, PostBook: x.PostBookOriginal, Outbox: x.OutboxOriginal, Funded: f, Operation: o, Composition: c})
}
func riskIncidentCurrentProofV7(v RiskIncidentOriginalReadbackV7, p RiskIncidentOriginalReviewPinV7, scope RiskNativeScopeV1, now int64) (RiskIncidentCurrentCheckpointReadV7, bool) {
	var target RiskIncidentCurrentCheckpointReadV7
	for k, h := range v.CurrentHeads {
		q := p.CurrentHeads[k]
		var m riskIncidentCheckpointManifestV7
		if !q.Approval.matches(h.SignerRef, h.Manifest, h.SignerKeyDigest, h.Signature) || !riskNativeExactReadV7(h.Manifest, &m, 8192, "Version", "NamespaceRef", "Lane", "ReleaseRef", "ReleaseEpoch", "Symbol", "CheckpointRef", "WriterID", "Generation", "LeaseSHA256", "SourceSequence", "SourceSHA256", "BookSequence", "BookSHA256", "IssuedMS", "ExpiresMS", "PriorCheckpointRef") || m.IssuedMS > now || m.ExpiresMS <= now || q.NamespaceRef != m.NamespaceRef || q.Symbol != h.Symbol || q.WriterID != h.WriterID || q.WriterGeneration != h.WriterGeneration || q.LeaseSHA256 != h.LeaseSHA256 || q.SourceSequence != h.SourceSequence || q.BookSequence != h.BookSequence || q.SourceSHA256 != h.SourceSHA256 || q.BookSHA256 != h.BookSHA256 || q.DispatchNo != h.DispatchNo {
			return target, false
		}
		if h.Symbol == scope.Symbol {
			target = h
		}
	}
	if target.Symbol == "" {
		return target, false
	}
	_, ok := riskDeferredSourceOriginalV7(v.CurrentSource, v.CurrentBook, scope, RiskNativeHeadV1{SourceSHA256: target.SourceSHA256, BookSHA256: target.BookSHA256, SourceSequence: target.SourceSequence, BookSequence: target.BookSequence}, target.DispatchNo)
	return target, ok
}
func riskIncidentWitnessOriginalV7(e RiskIncidentOriginalEntryV7, s RiskNativeScopeV1, f RiskNativeFactsV1, r RiskNativeReceiptV1, p RiskIncidentEntryReviewPinV7, namespace, namespaceSHA string) ([]riskDeferredWitnessHeadV7, riskDeferredSourceV7, bool) {
	var z riskDeferredSourceV7
	var w riskDeferredWitnessV7
	var ev riskDeferredOriginalEventV7
	var roster []riskDeferredCheckpointRosterV7
	if !riskNativeExactReadV7(e.SourceWitness, &w, 65536, "version", "effectId", "incidentId", "lane", "releaseRef", "releaseEpoch", "nativeTxID", "heads") || !rnDecodeV1(e.Outbox, &ev, 16384) || !rnDecodeV1(e.Composition.CheckpointRosterOriginal, &roster, 65536) || !p.Composition.matches(e.Composition.SignerRef, e.Composition.ApprovalOriginal, e.Composition.KeyDigest, e.Composition.Signature) || p.CheckpointRosterSHA256 != ownerModeDigestV3(e.Composition.CheckpointRosterOriginal) || p.CheckpointRosterProofSHA256 != hex.EncodeToString(e.Composition.CheckpointRosterProofDigest) || w.Version != 7 || w.EffectID != r.EffectID || w.IncidentID != s.IncidentID || w.Lane != s.Lane || w.ReleaseRef != s.ReleaseRef || w.ReleaseEpoch != s.ReleaseEpoch || w.NativeTxID != f.NativeTxID || !bytes.Equal(e.PreBook, e.PostBook) {
		return nil, z, false
	}
	version, extra := 7, ""
	if e.Funded != nil {
		version, extra = 8, ownerModeDigestV3(e.Funded.FundedPlanBytes)
	} else if e.Marker != nil {
		version, extra = 9, ownerModeDigestV3(e.Marker.TerminalProof)
	} else if e.Paired == nil {
		return nil, z, false
	}
	if !riskIncidentCompositionClosedV7(e.Composition.ApprovalOriginal, version, r.EffectID, ev.OriginalPlanSHA256, extra, p.CheckpointRosterSHA256, p.CheckpointRosterProofSHA256, ev.GrantRef, namespace, namespaceSHA, r.DecisionMS) {
		return nil, z, false
	}
	count := 1
	if s.Lane == "STOCK_NINE" {
		count = 9
	}
	if len(w.Heads) != count || len(roster) != count {
		return nil, z, false
	}
	cp := map[string]riskDeferredCheckpointRosterV7{}
	for _, q := range roster {
		if !ownerModeIDsV3(q.Symbol, q.CheckpointRef) || !ownerModeDigestsV3(q.ManifestSHA256) || cp[q.Symbol].Symbol != "" {
			return nil, z, false
		}
		cp[q.Symbol] = q
	}
	last := ""
	target := false
	for _, h := range w.Heads {
		if h.Symbol <= last || cp[h.Symbol].CheckpointRef != h.PreCheckpointRef || !ownerModeIDsV3(h.WriterID, h.PreCheckpointRef) || h.Generation <= 0 || !ownerModeDigestsV3(h.LeaseSHA256, h.PreSourceSHA256, h.PostSourceSHA256, h.PreBookSHA256, h.PostBookSHA256) || h.PreSourceSequence < 1 || h.PreSourceSequence == math.MaxInt64 || h.PostSourceSequence != h.PreSourceSequence+1 || h.PreSourceSHA256 == h.PostSourceSHA256 || h.PreBookSequence < 1 || h.PostBookSequence != h.PreBookSequence || h.PreBookSHA256 != h.PostBookSHA256 || h.PreDispatch < 0 || h.PreDispatch == math.MaxInt64 || !(s.Lane == "STOCK_NINE" && ownerModeStockV3(h.Symbol) || s.Lane == "BI2X_ONLY" && h.Symbol == s.Symbol) {
			return nil, z, false
		}
		last = h.Symbol
		if h.Symbol == s.Symbol {
			b, a := f.BeforeHead, f.AfterHead
			if h.WriterID != b.WriterID || h.Generation != b.Generation || h.LeaseSHA256 != b.LeaseSHA256 || h.PreCheckpointRef != b.CheckpointRef || h.PreSourceSequence != b.SourceSequence || h.PreBookSequence != b.BookSequence || h.PreSourceSHA256 != b.SourceSHA256 || h.PreBookSHA256 != b.BookSHA256 || h.PostSourceSequence != a.SourceSequence || h.PostBookSequence != a.BookSequence || h.PostSourceSHA256 != a.SourceSHA256 || h.PostBookSHA256 != a.BookSHA256 || h.PostDispatch != h.PreDispatch+1 || h.PostDispatch != ev.DispatchNo {
				return nil, z, false
			}
			if _, ok := riskDeferredSourceOriginalV7(e.PreSource, e.PreBook, s, b, h.PreDispatch); !ok {
				return nil, z, false
			}
			post, ok := riskDeferredSourceOriginalV7(e.PostSource, e.PostBook, s, a, h.PostDispatch)
			if !ok {
				return nil, z, false
			}
			z = post
			target = true
		} else if h.PostDispatch != h.PreDispatch {
			return nil, z, false
		}
	}
	return w.Heads, z, target
}

// A zero-paid current incident review cannot consume supplemental paid
// evidence for this effect. Unrelated earlier effects may remain in the
// complete source, and the distinct paid-original path remains separate.
func riskNativeNoPaidEffectFactV7(x riskDeferredSourceV7, effect string) bool {
	for _, row := range x.Physical {
		if row.EffectID == effect && (row.FactKind == "PAID_FEE_TERMS" || row.FactKind == "PAID_FEE_CREDIT") {
			return false
		}
	}
	return true
}
func riskNativeLegacyNoPaidEffectV7(x RiskIncidentOriginalEntryV7, r RiskNativeReceiptV1, f RiskNativeFactsV1, post riskDeferredSourceV7) bool {
	var ev riskDeferredOriginalEventV7
	if !rnDecodeV1(x.Outbox, &ev, 16384) || ev.DispatchNo < 1 || !riskNativeNoPaidEffectFactV7(post, r.EffectID) {
		return false
	}
	pre, ok := riskDeferredSourceOriginalV7(x.PreSource, x.PreBook, r.Scope, f.BeforeHead, ev.DispatchNo-1)
	return ok && riskNativeNoPaidEffectFactV7(pre, r.EffectID)
}

func riskIncidentPhysicalProofV7(post riskDeferredSourceV7, s RiskNativeScopeV1, kind, effect, fact, leg, digest string) bool {
	count := 0
	for _, x := range post.Physical {
		if x.EffectID == effect && x.FactKind == fact && x.Leg == leg {
			if x.Kind != kind || x.IncidentID != s.IncidentID || x.SHA256 != digest {
				return false
			}
			count++
		}
	}
	return count == 1
}

func riskIncidentPairedComponentProofV7(post riskDeferredSourceV7, r RiskNativeReceiptV1, planSHA, componentSHA string) bool {
	n := 0
	for _, raw := range post.PairedPhysicalComponents {
		var row struct {
			EffectID                string `json:"effectId"`
			IncidentID              string `json:"incidentId"`
			PlanSHA256              string `json:"planSha256"`
			PhysicalComponentSHA256 string `json:"physicalComponentSha256"`
		}
		if !rnDecodeV1(raw, &row, 8192) {
			return false
		}
		if row.EffectID == r.EffectID {
			if row.IncidentID != r.Scope.IncidentID || row.PlanSHA256 != planSHA || row.PhysicalComponentSHA256 != componentSHA {
				return false
			}
			n++
		}
	}
	return n == 1
}

// The complete actual source must contain each original cash and lot fact,
// exact residual tuple and owner custody. If the eligible owner receives a
// later own-claim credit in the SAME atomic transaction, its original
// debit tuple stays immutable; only the separately verified post-custody
// tail may be compared against the final native source.
func riskIncidentReductionSourceV7(e RiskIncidentOriginalEntryV7, r RiskNativeReceiptV1, f RiskNativeFactsV1, post riskDeferredSourceV7, opposite RiskNativeReductionV1, p RiskIncidentEntryReviewPinV7) bool {
	if f.Debtor == nil {
		return false
	}
	var ev riskDeferredOriginalEventV7
	if !rnDecodeV1(e.Outbox, &ev, 16384) {
		return false
	}
	pre, ok := riskDeferredSourceOriginalV7(e.PreSource, e.PreBook, r.Scope, f.BeforeHead, ev.DispatchNo-1)
	if !ok {
		return false
	}
	leg := "WILLING"
	if r.Kind == "ADL" {
		leg = "ELIGIBLE"
	}
	for _, x := range []struct {
		leg string
		r   RiskNativeReductionV1
	}{{"DEBTOR", *f.Debtor}, {leg, opposite}} {
		if !riskDeferredCustodyLotV7(pre, x.r.Before) || !riskIncidentPhysicalProofV7(post, r.Scope, r.Kind, r.EffectID, "CASH", x.leg, x.r.NativeCashPostingSHA256) || !riskIncidentPhysicalProofV7(post, r.Scope, r.Kind, r.EffectID, "LOT", x.leg, x.r.NativeLotSliceSHA256) {
			return false
		}
		expected := x.r.After
		if x.leg == "ELIGIBLE" {
			for _, actual := range p.Disbursements.ActualPostCustody {
				if actual.OwnerID == expected.OwnerID {
					if actual.CustodyRef != expected.Custody.CustodyRef || actual.FundingSHA256 != expected.Custody.FundingSHA256 || actual.FundingEvidenceRef != expected.Custody.FundingEvidenceRef || actual.Version <= expected.Custody.Version {
						return false
					}
					expected.Custody = actual
					break
				}
			}
		}
		if !riskDeferredCustodyLotV7(post, expected) {
			return false
		}
	}
	return true
}
func riskIncidentReserveSourceV7(e RiskIncidentOriginalEntryV7, r RiskNativeReceiptV1, f RiskNativeFactsV1, post riskDeferredSourceV7) bool {
	if f.Coverage == nil || f.Coverage.ReserveBefore == nil || f.Coverage.ReserveAfter == nil {
		return false
	}
	var ev riskDeferredOriginalEventV7
	if !rnDecodeV1(e.Outbox, &ev, 16384) {
		return false
	}
	pre, ok := riskDeferredSourceOriginalV7(e.PreSource, e.PreBook, r.Scope, f.BeforeHead, ev.DispatchNo-1)
	if !ok {
		return false
	}
	match := func(rows []json.RawMessage, x RiskNativeReserveApprovalV1) bool {
		n := 0
		for _, raw := range rows {
			var q struct {
				ReserveRef    string `json:"reserveRef"`
				FundingSHA256 string `json:"fundingSha256"`
				Version       int64  `json:"version"`
				CustodySHA256 string `json:"custodySha256"`
			}
			if !rnDecodeV1(raw, &q, 8192) {
				return false
			}
			if q.ReserveRef == x.Ref {
				if q.FundingSHA256 != x.FundingSHA256 || q.Version != x.Version || q.CustodySHA256 != x.CustodySHA256 {
					return false
				}
				n++
			}
		}
		return n == 1
	}
	return match(pre.Reserves, *f.Coverage.ReserveBefore) && match(post.Reserves, *f.Coverage.ReserveAfter)
}

type riskIncidentCoveragePlanV7 struct {
	Version                                                                                      int
	EffectID, IncidentID, Leg, AmountRaw, DeficitLedgerRef, SinkApprovalSHA256, SinkBeforeSHA256 string
	SinkBeforeRevision                                                                           int64
	FundingRef, FundingSHA256, SourceBeforeSHA256                                                string
}

func riskIncidentCoverageOriginalProofV7(e RiskIncidentOriginalEntryV7, r RiskNativeReceiptV1, f RiskNativeFactsV1, post riskDeferredSourceV7, p RiskIncidentEntryReviewPinV7) bool {
	if e.Coverage == nil {
		return f.Coverage == nil && p.Coverage == nil
	}
	if f.Coverage == nil || p.Coverage == nil {
		return false
	}
	v := e.Coverage
	c := f.Coverage
	var original riskPayableCoverageOriginalV7
	var plan riskIncidentCoveragePlanV7
	if !p.Coverage.matches(v.SignerRef, v.PlanOriginal, v.KeyDigest, v.Signature) || !rnDecodeV1(v.PostingOriginal, &original, 16384) || !riskNativeExactReadV7(v.PlanOriginal, &plan, 16384, "Version", "EffectID", "IncidentID", "Leg", "AmountRaw", "DeficitLedgerRef", "SinkApprovalSHA256", "SinkBeforeSHA256", "SinkBeforeRevision", "FundingRef", "FundingSHA256", "SourceBeforeSHA256") || ownerModeDigestV3(v.PostingOriginal) != c.PostingSHA256 || original.EffectID != r.EffectID || original.IncidentID != r.Scope.IncidentID || original.DeficitLedgerRef != c.DeficitLedgerRef || original.CoveragePlanSHA256 != p.Coverage.OriginalSHA256 || original.ActualCreditBeforeRaw != c.CreditBeforeRaw || original.ActualCreditAfterRaw != c.CreditAfterRaw || original.ActualAmountRaw != r.TradingCoveredRaw || original.NativeTxID != f.NativeTxID || plan.Version != 7 || plan.EffectID != r.EffectID || plan.IncidentID != r.Scope.IncidentID || plan.AmountRaw != c.AmountRaw || plan.DeficitLedgerRef != c.DeficitLedgerRef || plan.FundingRef != c.FundingEvidenceRef || plan.FundingSHA256 != c.FundingSHA256 || !ownerModeDigestsV3(plan.SinkApprovalSHA256, plan.SinkBeforeSHA256, plan.SourceBeforeSHA256) || plan.SinkBeforeSHA256 != original.DestinationBeforeSHA256 || plan.SinkBeforeRevision != original.DestinationBeforeVersion || original.DestinationBeforeVersion < 1 || original.DestinationBeforeVersion == math.MaxInt64 || original.DestinationAfterVersion != original.DestinationBeforeVersion+1 || !ownerModeDigestsV3(original.DestinationAfterSHA256) || original.DestinationBeforeSHA256 == original.DestinationAfterSHA256 {
		return false
	}
	if r.Kind == "ADL" {
		return plan.Leg == "ELIGIBLE" && f.Eligible != nil && plan.SourceBeforeSHA256 == f.Eligible.Before.Custody.CustodySHA256 && original.ActualDebitPostingSHA256 == f.Eligible.NativeCashPostingSHA256 && riskIncidentPhysicalProofV7(post, r.Scope, r.Kind, r.EffectID, "COVERAGE", "ELIGIBLE", c.PostingSHA256)
	}
	return r.Kind == "RESERVE" && plan.Leg == "RESERVE" && c.ReserveBefore != nil && plan.SourceBeforeSHA256 == c.ReserveBefore.CustodySHA256 && riskIncidentPhysicalProofV7(post, r.Scope, r.Kind, r.EffectID, "CASH", "RESERVE", original.ActualDebitPostingSHA256) && riskIncidentPhysicalProofV7(post, r.Scope, r.Kind, r.EffectID, "COVERAGE", "RESERVE", c.PostingSHA256)
}
func riskIncidentPairedPriceV7(e RiskIncidentOriginalEntryV7, r RiskNativeReceiptV1, f RiskNativeFactsV1, p RiskIncidentEntryReviewPinV7) (RiskPairedPlanV2, RiskPairedAtomsV1, bool) {
	var plan RiskPairedPlanV2
	var a RiskPairedAtomsV1
	if e.Operation == nil || p.Operation == nil || p.PairedPrice == nil || !p.Operation.matches(e.Operation.SignerRef, e.Operation.PlanOriginal, e.Operation.KeyDigest, e.Operation.Signature) || p.PairedPrice.OriginalPlanSHA256 != p.Operation.OriginalSHA256 || p.PairedPrice.IndependentPlanProofSHA256 != hex.EncodeToString(e.Operation.PlanProofDigest) || p.PairedPrice.ApprovalSHA256 != f.IndependentSettlementApprovalSHA256 || p.PairedPrice.DecisionMS != r.DecisionMS || p.PairedPrice.PricePolicySHA256 != f.ExecutionPricePolicySHA256 || p.PairedPrice.PriceProofSHA256 != f.ExecutionPriceProofSHA256 || p.PairedPrice.PriceBoundsSHA256 != f.ExecutionPriceBoundsSHA256 || !rnDecodeV1(e.Operation.PlanOriginal, &plan, 32768) || f.Debtor == nil || plan.Debtor != f.Debtor.Before || plan.Head != f.BeforeHead || plan.Kind != r.Kind || plan.EffectID != r.EffectID || plan.QuantityRaw != r.QuantityRaw || plan.ExecutionPriceRaw != r.ExecutionPriceRaw || plan.PriceMode != f.ExecutionPriceMode || plan.PriceTickRaw != f.ExecutionPriceTickRaw || plan.PriceMinRaw != f.ExecutionPriceMinRaw || plan.PriceMaxRaw != f.ExecutionPriceMaxRaw || plan.DebtorEntryRateRaw8 != f.EffectiveBankruptcyRateRaw8 {
		return plan, a, false
	}
	if r.Kind == "ADL" && (f.Eligible == nil || plan.Opposite != f.Eligible.Before) {
		return plan, a, false
	}
	a, err := CalculateRiskPairedAtomsV2(e.Operation.PlanOriginal, *p.PairedPrice)
	return plan, a, err == nil && a.TradingDeficitRaw == r.TradingDeficitAddedRaw && a.Debtor.TradingDebitRaw == r.DebtorTradingPaidRaw && a.UnpaidFeeRaw == r.UnpaidFeeAddedRaw
}

type riskIncidentComponentV7 struct {
	Debtor, Eligible, Willing                                                                                *RiskNativeReductionV1
	Coverage                                                                                                 *RiskNativeCoverageV1
	ActualTradingLossRaw, DebtorTradingPaidRaw, TradingDeficitAddedRaw, TradingCoveredRaw, UnpaidFeeAddedRaw string
	QuantityRaw, ExecutionPriceRaw                                                                           int64
	ActualPlanDigest                                                                                         string
	Timing                                                                                                   *riskFundedTimingReadV7
}

func riskIncidentReserveFundedV7(e RiskIncidentOriginalEntryV7, r RiskNativeReceiptV1, f RiskNativeFactsV1, post riskDeferredSourceV7, p RiskIncidentEntryReviewPinV7) bool {
	if e.Funded == nil || p.Funded == nil || e.Coverage == nil || p.Coverage == nil {
		return false
	}
	x, q := e.Funded, p.Funded
	var fp riskFundedPlanReadV7
	var c riskIncidentComponentV7
	if ownerModeDigestV3(x.OriginalBytes) != q.OriginalSHA256 || ownerModeDigestV3(x.FundedPlanBytes) != q.FundedPlanSHA256 || x.FundedPlanSigner != q.FundedPlanSigner || hex.EncodeToString(x.FundedPlanKey) != q.FundedPlanKeySHA256 || ownerModeDigestV3(x.FundedPlanSignature) != q.FundedPlanSignatureSHA256 || hex.EncodeToString(x.OriginalReceiptDigest) != q.OriginalReceiptSHA256 || hex.EncodeToString(x.SourceWitnessDigest) != q.SourceWitnessSHA256 || !ownerModeDigestsV3(q.IndependentReadProofSHA256) || x.TimingPostingBytes != nil || q.TimingPostingSHA256 != "" || !rnDecodeV1(x.FundedPlanBytes, &fp, 32768) || !rnDecodeV1(x.OriginalBytes, &c, 65536) || fp.Version != 1 || fp.EffectID != r.EffectID || fp.Kind != "RESERVE" || fp.OperationPlanSHA256 != p.Coverage.OriginalSHA256 || fp.CoveragePlanSHA256 != p.Coverage.OriginalSHA256 || fp.CoverageAmountRaw != r.TradingCoveredRaw || fp.ExpiresMS <= r.DecisionMS || fp.ClearingRef != "" || fp.ClearingApprovalRef != "" || fp.ClearingApprovalSHA256 != "" || fp.ClearingBeforeSHA256 != "" || fp.ClearingFundingSHA256 != "" || fp.ClearingVersion != 0 || c.Debtor != nil || c.Willing != nil || c.Eligible != nil || c.Timing != nil || !reflect.DeepEqual(c.Coverage, f.Coverage) || c.ActualTradingLossRaw != "0" || c.DebtorTradingPaidRaw != "0" || c.TradingDeficitAddedRaw != "0" || c.TradingCoveredRaw != r.TradingCoveredRaw || c.UnpaidFeeAddedRaw != "0" || c.QuantityRaw != 0 || c.ExecutionPriceRaw != 0 || c.ActualPlanDigest != p.Coverage.OriginalSHA256 {
		return false
	}
	return riskIncidentPhysicalProofV7(post, r.Scope, r.Kind, r.EffectID, "FUNDED_COMPONENT", "FUNDED", q.OriginalSHA256)
}
func riskIncidentPostDisbursementV7(e RiskIncidentOriginalEntryV7, r RiskNativeReceiptV1, f RiskNativeFactsV1, post riskDeferredSourceV7, p RiskIncidentDisbursementsPinV7) (RiskNativePayableDisbursementEffectV7, bool) {
	var z RiskNativePayableDisbursementEffectV7
	if len(e.Disbursements) != len(p.Rows) {
		return z, false
	}
	if len(p.Rows) == 0 {
		return z, len(p.ActualPostCustody) == 0 && len(p.ActualPostClearing) == 0 && p.ActualPostSourceProofSHA256 == ""
	}
	if !ownerModeDigestsV3(p.ActualPostSourceProofSHA256) {
		return z, false
	}
	for _, c := range p.ActualPostCustody {
		n := 0
		for _, a := range post.Custody {
			if a.OwnerID == c.OwnerID {
				if a != c {
					return z, false
				}
				n++
			}
		}
		if n != 1 {
			return z, false
		}
	}
	for _, c := range p.ActualPostClearing {
		n := 0
		for _, a := range post.Clearing {
			if a.Symbol == r.Scope.Symbol {
				if a.OwnerID != c.OwnerID || a.CustodyRef != c.CustodyRef || a.Version != c.Version || a.CustodySHA256 != c.CustodySHA256 {
					return z, false
				}
				n++
			}
		}
		if n != 1 {
			return z, false
		}
	}
	z = RiskNativePayableDisbursementEffectV7{EffectID: r.EffectID, ActualPostCustody: p.ActualPostCustody, ActualPostClearing: p.ActualPostClearing, ActualPostSourceProofSHA256: p.ActualPostSourceProofSHA256}
	for j, x := range e.Disbursements {
		if e.Coverage == nil || !bytes.Equal(x.CoverageOriginal, e.Coverage.PostingOriginal) {
			return z, false
		}
		var posting riskPayablePostingReadV7
		if !rnDecodeV1(x.BeneficiaryPostingOriginal, &posting, 16384) || !riskIncidentPhysicalProofV7(post, r.Scope, r.Kind, r.EffectID, "PAYABLE_DISBURSEMENT", posting.PayableRef, ownerModeDigestV3(x.BeneficiaryPostingOriginal)) || !riskIncidentPhysicalProofV7(post, r.Scope, r.Kind, r.EffectID, "PAYABLE_SINK_DEBIT", "SINK", ownerModeDigestV3(x.SinkDebitOriginal)) {
			return z, false
		}
		if x.ClearingCollectionOriginal != nil && !riskIncidentPhysicalProofV7(post, r.Scope, r.Kind, r.EffectID, "PAYABLE_CLEARING_COLLECTION", posting.PayableRef, ownerModeDigestV3(x.ClearingCollectionOriginal)) {
			return z, false
		}
		z.Rows = append(z.Rows, RiskNativePayableDisbursementInputV7{Read: x, Pin: p.Rows[j]})
	}
	return z, true
}

// A single independently authenticated full incident observation, with the
// raw native ledger preserved. It never turns a prior source into a fresh
// execution pin or an outstanding claim into a handback/retirement claim.
func VerifyRiskIncidentOriginalV7(ctx context.Context, raw []byte, p RiskIncidentOriginalReviewPinV7) (RiskIncidentVerifiedOriginalV7, error) {
	var z RiskIncidentVerifiedOriginalV7
	fail := ErrRiskNativeIncidentV1
	var ok bool
	p, ok = ownIncidentReviewPinV7(p)
	if !ok || ctx == nil || ctx.Err() != nil || len(raw) == 0 || len(raw) > RiskIncidentOriginalReadMaxV7 || time.Now().UTC().Unix() >= p.Scope.ExpiresUnix || !ownerModeDigestsV3(p.OriginalReadSHA256, p.IndependentReadApprovalProofSHA256, p.IndependentReadProofSHA256, p.IndependentCurrentHeadsProofSHA256, p.NamespaceSHA256) {
		return z, fail
	}
	raw = bytes.Clone(raw)
	if ownerModeDigestV3(raw) != p.OriginalReadSHA256 {
		return z, fail
	}
	v, err := DecodeRiskIncidentOriginalReadbackV7(raw, p.Scope)
	if err != nil || !p.Start.matches(v.StartSignerRef, v.StartOriginal, v.StartKeyDigest, v.StartSignature) || p.Start.OriginalSHA256 != p.Ledger.Start.OriginalStartSHA256 || p.Start.IndependentProofSHA256 != p.Ledger.Start.IndependentStartProofSHA256 || len(v.Payables) != len(p.Payables) {
		return z, fail
	}
	s := p.Ledger.Start.Scope
	target, ok := riskIncidentCurrentProofV7(v, p, s, time.Now().UTC().UnixMilli())
	if !ok {
		return z, fail
	}
	entries := make([]RiskNativeEffectInputV1, len(v.Originals))
	for j, x := range v.Originals {
		q := p.Entries[j]
		if q.EffectID != x.EffectID || !q.Approval.matches(x.ApprovalSignerRef, x.ApprovalOriginal, x.ApprovalKeyDigest, x.ApprovalSignature) || q.Receipt.IndependentCommitProofSHA256 == "" || ownerModeDigestV3(x.SameXIDWitness) != q.Receipt.SameXIDWitnessSHA256 {
			return z, fail
		}
		entries[j] = RiskNativeEffectInputV1{x.OriginalReceipt, x.NativeFacts, x.CurrentRank, q.Receipt}
	}
	export, err := VerifyRiskNativeIncidentLedgerV1(v.StartOriginal, entries, p.Ledger)
	if err != nil || export.Scope != s || export.RemainingQtyRaw != v.LedgerHead.RemainingQtyRaw || export.TradingDeficitRaw != v.LedgerHead.ActualTradingDeficitRaw || export.UnpaidFeeRaw != v.LedgerHead.UnpaidFeeRaw || export.LiquidationCompletionSHA256 != v.LedgerHead.CompletionSHA256 {
		return z, fail
	}
	var start RiskNativeStartV1
	if !rnDecodeV1(v.StartOriginal, &start, riskNativeDocV1) {
		return z, fail
	}
	fundedPrior := []RiskNativeVerifiedFundedOriginalV7{}
	deferred := []RiskNativeVerifiedDeferredOriginalV7{}
	payments := []RiskNativePayableDisbursementEffectV7{}
	previous := map[string]riskDeferredWitnessHeadV7{}
	totalCoverage := new(big.Int)
	lastHead := start.Head
	for j, x := range v.Originals {
		if ctx.Err() != nil || time.Now().UTC().Unix() >= p.Scope.ExpiresUnix {
			return z, fail
		}
		q := p.Entries[j]
		var r RiskNativeReceiptV1
		var f RiskNativeFactsV1
		if !rnDecodeV1(x.OriginalReceipt, &r, 32768) || !rnDecodeV1(x.NativeFacts, &f, 65536) {
			return z, fail
		}
		heads, post, ok := riskIncidentWitnessOriginalV7(x, s, f, r, q, p.CurrentHeads[0].NamespaceRef, p.NamespaceSHA256)
		if !ok || !riskNativeLegacyNoPaidEffectV7(x, r, f, post) {
			return z, fail
		}
		for _, h := range heads {
			if old, exists := previous[h.Symbol]; exists {
				if h.Generation < old.Generation || h.Generation == old.Generation && h.WriterID != old.WriterID || !rnHeadLineageV1(old.PostSourceSequence, old.PostSourceSHA256, h.PreSourceSequence, h.PreSourceSHA256) || !rnHeadLineageV1(old.PostBookSequence, old.PostBookSHA256, h.PreBookSequence, h.PreBookSHA256) || h.PreDispatch < old.PostDispatch {
					return z, fail
				}
			}
			previous[h.Symbol] = h
		}
		lastHead = f.AfterHead
		amount, aok := rnAmount(r.TradingCoveredRaw)
		if !aok || !riskIncidentCoverageOriginalProofV7(x, r, f, post, q) {
			return z, fail
		}
		totalCoverage.Add(totalCoverage, amount)
		if r.Kind == "LIQUIDATION" || r.Kind == "ADL" {
			plan, atoms, good := riskIncidentPairedPriceV7(x, r, f, q)
			if !good {
				return z, fail
			}
			if x.DeferredTimingSHA256 != nil {
				dv := q.Deferred
				if dv == nil || !dv.valid || dv.scope != s || dv.effect != r.EffectID || dv.receipt != q.Receipt.OriginalReceiptSHA256 || dv.facts != q.Receipt.NativeFactsSHA256 || dv.witness != q.Receipt.SameXIDWitnessSHA256 || dv.timingSHA != *x.DeferredTimingSHA256 || dv.sharedSHA != riskIncidentSharedEntrySHA7(x) || x.Funded == nil || dv.fundedSHA != ownerModeDigestV3(x.Funded.OriginalBytes) || q.Funded != nil {
					return z, fail
				}
				deferred = append(deferred, *dv)
				fundedPrior = append(fundedPrior, RiskNativeVerifiedFundedOriginalV7{s, r.EffectID, dv.fundedSHA, dv.receipt, dv.facts, dv.witness, true})
			} else if x.Funded != nil {
				if q.Funded == nil || q.Deferred != nil {
					return z, fail
				}
				fv, e := verifyRiskNativeFundedOwnedV7(v.StartOriginal, entries, j, *x.Funded, *q.Funded)
				if e != nil {
					return z, e
				}
				var c riskFundedPairReadV7
				if !rnDecodeV1(x.Funded.OriginalBytes, &c, 65536) || c.ActualPlanDigest != q.Operation.OriginalSHA256 || !riskIncidentPhysicalProofV7(post, s, r.Kind, r.EffectID, "FUNDED_COMPONENT", "FUNDED", fv.originalSHA) {
					return z, fail
				}
				if r.Kind == "LIQUIDATION" {
					if c.Willing == nil || c.Willing.Before != plan.Opposite || c.Willing.QuantityRaw != r.QuantityRaw || c.Willing.TradingCreditRaw != atoms.Opposite.TradingCreditRaw {
						return z, fail
					}
					if !riskIncidentReductionSourceV7(x, r, f, post, *c.Willing, q) {
						return z, fail
					}
					fundedPrior = append(fundedPrior, fv)
				} else if c.Eligible == nil || !riskIncidentReductionSourceV7(x, r, f, post, *c.Eligible, q) {
					return z, fail
				}
			} else {
				var c riskIncidentComponentV7
				if r.Kind != "ADL" || x.Paired == nil || q.Funded != nil || q.Deferred != nil || !atoms.BalancedADLComponentPossible || !rnDecodeV1(x.Paired.ComponentOriginal, &c, 65536) || !reflect.DeepEqual(c.Debtor, f.Debtor) || !reflect.DeepEqual(c.Eligible, f.Eligible) || c.Willing != nil || c.Coverage != nil || c.Timing != nil || c.ActualPlanDigest != q.Operation.OriginalSHA256 || c.QuantityRaw != r.QuantityRaw || c.ExecutionPriceRaw != r.ExecutionPriceRaw || c.ActualTradingLossRaw != r.ActualTradingLossRaw || c.DebtorTradingPaidRaw != r.DebtorTradingPaidRaw || c.TradingDeficitAddedRaw != "0" || c.TradingCoveredRaw != "0" || c.UnpaidFeeAddedRaw != r.UnpaidFeeAddedRaw || !riskIncidentPairedComponentProofV7(post, r, q.Operation.OriginalSHA256, ownerModeDigestV3(x.Paired.ComponentOriginal)) || c.Eligible == nil || !riskIncidentReductionSourceV7(x, r, f, post, *c.Eligible, q) {
					return z, fail
				}
			}
		} else if r.Kind == "LIQUIDATION_COMPLETE" {
			m := q.Marker
			if m == nil || x.Marker == nil || q.Operation != nil || q.PairedPrice != nil || q.Funded != nil || q.Deferred != nil || len(fundedPrior) != j || m.PriorLedger.Start != p.Ledger.Start || m.ThroughMarkerLedger.Start != p.Ledger.Start {
				return z, fail
			}
			proposed, e := ReviewRiskNativeMatcherTerminalV7(x.Marker.MarkerPlan, x.Marker.PriorRoster, v.StartOriginal, entries[:j], m.PriorLedger, fundedPrior, m.Plan, r.DecisionMS)
			if e != nil {
				return z, e
			}
			if _, e = VerifyRiskNativeMatcherTerminalOriginalV7(proposed, v.StartOriginal, entries[:j+1], m.ThroughMarkerLedger, *x.Marker, m.Original); e != nil {
				return z, e
			}
			if !riskIncidentPhysicalProofV7(post, s, r.Kind, r.EffectID, "LIQUIDATION_TERMINAL", "MARKER", ownerModeDigestV3(x.Marker.MarkerOriginal)) {
				return z, fail
			}
		} else if r.Kind == "RESERVE" {
			if q.Operation != nil || q.PairedPrice != nil || q.Marker != nil || q.Deferred != nil || !riskIncidentReserveFundedV7(x, r, f, post, q) || !riskIncidentReserveSourceV7(x, r, f, post) {
				return z, fail
			}
		} else {
			return z, fail
		}
		if r.Kind != "LIQUIDATION_COMPLETE" && q.Marker != nil {
			return z, fail
		}
		payment, ok := riskIncidentPostDisbursementV7(x, r, f, post, q.Disbursements)
		if !ok {
			return z, fail
		}
		if len(payment.Rows) > 0 {
			payments = append(payments, payment)
		}
	}
	if totalCoverage.String() != v.LedgerHead.CumulativeCoverageRaw || lastHead.SourceSequence != v.LedgerHead.SourceSequence || lastHead.BookSequence != v.LedgerHead.BookSequence || lastHead.SourceSHA256 != v.LedgerHead.SourceSHA256 || lastHead.BookSHA256 != v.LedgerHead.BookSHA256 || !rnHeadLineageV1(lastHead.SourceSequence, lastHead.SourceSHA256, target.SourceSequence, target.SourceSHA256) || !rnHeadLineageV1(lastHead.BookSequence, lastHead.BookSHA256, target.BookSequence, target.BookSHA256) {
		return z, fail
	}
	for _, h := range v.CurrentHeads {
		if a, exists := previous[h.Symbol]; exists {
			if h.WriterGeneration < a.Generation || h.WriterGeneration == a.Generation && h.WriterID != a.WriterID || !rnHeadLineageV1(a.PostSourceSequence, a.PostSourceSHA256, h.SourceSequence, h.SourceSHA256) || !rnHeadLineageV1(a.PostBookSequence, a.PostBookSHA256, h.BookSequence, h.BookSHA256) || h.DispatchNo < a.PostDispatch {
				return z, fail
			}
		}
	}
	originals := make([]RiskNativePayableOriginalInputV7, len(v.Payables))
	for j, x := range v.Payables {
		originals[j] = RiskNativePayableOriginalInputV7{x, p.Payables[j]}
	}
	payable, err := ReviewRiskNativePayablesWithDeferredOriginalsV7(v.StartOriginal, entries, p.Ledger, originals, payments, p.PayableRoster, deferred)
	if err != nil || ctx.Err() != nil || time.Now().UTC().Unix() >= p.Scope.ExpiresUnix {
		return z, fail
	}
	return RiskIncidentVerifiedOriginalV7{actual: nativeRiskMatcherActualV7(export), payables: payable, originalSHA: p.OriginalReadSHA256, expires: p.Scope.ExpiresUnix, valid: true}, nil
}
