package futuresv2wallet

// Source-only native risk incident proof. It accepts ONLY independently
// verified original committed effect/facts/witness bytes, not risk proposals.
// No wallet, signer, price source, forced order, reserve or settlement mutation.
import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"math/big"
	"reflect"
	"sort"
)

var ErrRiskNativeIncidentV1 = errors.New("actual independently verified risk incident receipt or conservation missing")

const riskNativeRowsV1 = 4096
const riskNativeEffectsV1 = 8192
const riskNativeDocV1 = 4 << 20
const riskNativeDenV1 int64 = 10000000000
const riskNativeRateV1 int64 = 100000000

type RiskNativeScopeV1 struct {
	IncidentID, ReleaseRef, Lane, Asset, Symbol, DebtorOwner, DebtorLotID, DebtorSide, Mode, PolicyRef, PolicySHA256 string
	ReleaseEpoch                                                                                                     int64
}
type RiskNativeHeadV1 struct {
	WriterID, LeaseSHA256, CheckpointRef, SourceSHA256, BookSHA256, MarkProofSHA256, FrameSHA256, PolicyRef, PolicySHA256, AuthorityRef, AuthoritySHA256 string
	Generation, SourceSequence, BookSequence, PriceRaw, MaintenanceRateRaw8, SourceMS, ObservedMS, ExpiresMS                                             int64
}
type RiskNativeCustodyV1 struct {
	OwnerID, CustodyRef, FundingEvidenceRef, FundingSHA256, CustodySHA256, TotalRaw, HeldRaw string
	Version                                                                                  int64
}
type RiskNativeLotV1 struct {
	ID, OwnerID, Symbol, Side, Mode, PolicyRef, PolicySHA256, LotSHA256, EntryNotionalRaw string
	Version, QtyRaw, RiskRaw, FeeRaw                                                      int64
	TerminalProofSHA256                                                                   string
	Custody                                                                               RiskNativeCustodyV1
}
type RiskNativeCandidateV1 struct {
	Lot                                                                                 RiskNativeLotV1
	NetProfitRaw, CrossAllocatedEquityRaw, CrossAllocationSHA256, CurrentLotProofSHA256 string
}
type RiskNativeReserveApprovalV1 struct {
	Ref, OwnerID, FundingEvidenceRef, FundingSHA256, ApprovalSHA256, ApprovedMaxRaw string
	Version                                                                         int64
	CustodySHA256, AvailableRaw                                                     string
}
type RiskNativeStartV1 struct {
	Version                                                                                         int
	Scope                                                                                           RiskNativeScopeV1
	Head                                                                                            RiskNativeHeadV1
	ObservedMS                                                                                      int64
	CompleteStartRosterSHA256, TriggerSnapshotSHA256, CapApprovalSHA256, LiquidationFeePolicySHA256 string
	TriggerEquityRaw, TriggerMaintenanceRaw, DeficitLedgerRef                                       string
	EffectiveBankruptcyRateRaw8, CapNumerator, CapDenominator                                       int64 // cap fixed at incident-start, conservative source interpretation pending independent live policy seal
	Debtor                                                                                          RiskNativeLotV1
	Starts                                                                                          []RiskNativeCandidateV1
	Reserve                                                                                         *RiskNativeReserveApprovalV1
}
type RiskNativeStartPinV1 struct {
	OriginalStartSHA256, IndependentStartProofSHA256 string
	Scope                                            RiskNativeScopeV1
	VerifiedDecisionMS                               int64
}
type RiskNativeExecutionCandidateV1 struct {
	LotID                                                                                                                                             string
	LotVersion, QuantityRaw, ExecutionPriceRaw, ExecutionPriceTickRaw, ExecutionPriceMinRaw, ExecutionPriceMaxRaw                                     int64
	CurrentLotProofSHA256, PricePolicySHA256, PriceProofSHA256, PriceBoundsSHA256, FeePolicySHA256, FeeClass, EligibilityProofSHA256, ExecutionNetRaw string
	EffectiveEntryFeeRateRaw8                                                                                                                         int64
}
type RiskNativeRankV1 struct {
	Version                                            int
	Scope                                              RiskNativeScopeV1
	Head                                               RiskNativeHeadV1
	CompleteCurrentRosterSHA256, RankSourceProofSHA256 string
	Candidates                                         []RiskNativeCandidateV1
	// Owner approved immutable mark rank then exact execution eligibility
	// cursor. The proof is an ordered prefix, never a rerank or receipt.
	ExecutionMaxQtyRaw                                         int64
	ExecutionPricePolicySHA256, ExecutionExhaustionProofSHA256 string
	ExecutionCursor                                            []RiskNativeExecutionCandidateV1
}

// Native actual cash postings must independently prove the separate categories.
// This validates conservation only; does not determine an ADL settlement price,
// create a profit payout, infer cash from net profit, or authorize a debit.
type RiskNativeReductionV1 struct {
	Before, After                                                                 RiskNativeLotV1
	QuantityRaw                                                                   int64
	EntryReleasedRaw                                                              string
	RiskReleasedRaw, PositionFeeReleasedRaw                                       int64
	TradingDebitRaw, TradingCreditRaw, FeePaidRaw, FeeUnpaidRaw, CoverageDebitRaw string
	NativeCashPostingSHA256, NativeLotSliceSHA256                                 string
}
type RiskNativeCoverageV1 struct {
	Kind, FundingOwner, FundingRef, FundingEvidenceRef, FundingSHA256, PostingSHA256 string
	// Actual deficit ledger credit, never proposed net profit or unpaid fee.
	DeficitLedgerRef, CreditBeforeRaw, CreditAfterRaw, AmountRaw string
	ReserveBefore, ReserveAfter                                  *RiskNativeReserveApprovalV1
}
type RiskNativeFactsV1 struct {
	Version                                                                                                                     int
	Scope                                                                                                                       RiskNativeScopeV1
	Kind, EffectID, NativeTxID                                                                                                  string
	BeforeHead, AfterHead                                                                                                       RiskNativeHeadV1
	NativeSourceWitnessSHA256, IndependentSettlementApprovalSHA256, LiquidationCompletionProofSHA256, BankruptcyFeePolicySHA256 string
	EffectiveBankruptcyRateRaw8                                                                                                 int64
	ExecutionPriceMode, ExecutionPricePolicySHA256, ExecutionPriceProofSHA256, ExecutionPriceBoundsSHA256                       string
	ExecutionPriceTickRaw, ExecutionPriceMinRaw, ExecutionPriceMaxRaw                                                           int64
	Debtor, Eligible                                                                                                            *RiskNativeReductionV1
	Coverage                                                                                                                    *RiskNativeCoverageV1
}
type RiskNativeReceiptV1 struct {
	Version                                                                                                  int
	Scope                                                                                                    RiskNativeScopeV1
	Kind, EffectID, NativeFactsSHA256, RankSHA256                                                            string
	Sequence, DecisionMS, QuantityRaw, ExecutionPriceRaw, RemainingBeforeRaw, RemainingAfterRaw              int64
	ActualTradingLossRaw, DebtorTradingPaidRaw, TradingDeficitAddedRaw, TradingCoveredRaw, UnpaidFeeAddedRaw string
	DeficitBeforeRaw, DeficitAfterRaw, UnpaidFeeBeforeRaw, UnpaidFeeAfterRaw                                 string
}
type RiskNativeEffectPinV1 struct {
	OriginalReceiptSHA256, NativeFactsSHA256, SameXIDWitnessSHA256, VerifiedRankSHA256                                string
	IndependentCommitProofSHA256                                                                                      string
	VerifiedPricePolicySHA256, VerifiedPriceProofSHA256, VerifiedPriceBoundsSHA256, VerifiedExecutionExhaustionSHA256 string
	VerifiedDecisionMS                                                                                                int64
}
type RiskNativeEffectInputV1 struct {
	OriginalReceipt, NativeFacts, CurrentRank []byte
	Pin                                       RiskNativeEffectPinV1
}
type RiskNativeStartLotExportV1 struct {
	LotID, Owner, Side, StartProofSHA256 string
	Version, QtyRaw                      int64
}
type RiskNativeADLExportV1 struct {
	EffectID, ReceiptSHA256, LotID, Owner string
	QtyRaw                                int64
	TradingCoveredRaw                     string
}
type RiskNativeLossExportV1 struct {
	EffectID, ReceiptSHA256         string
	QtyRaw                          int64
	TradingDeficitRaw, UnpaidFeeRaw string
}
type RiskNativeReserveExportV1 struct{ EffectID, ReceiptSHA256, ReserveRef, TradingCoveredRaw string }
type RiskNativeIncidentExportV1 struct {
	Scope                                                        RiskNativeScopeV1
	StartSHA256, LedgerSHA256, LiquidationCompletionSHA256       string
	CapNumerator, CapDenominator, InitialQtyRaw, RemainingQtyRaw int64
	TradingDeficitRaw, UnpaidFeeRaw                              string
	Starts                                                       []RiskNativeStartLotExportV1
	Consumed                                                     []RiskNativeADLExportV1
	Losses                                                       []RiskNativeLossExportV1
	ReserveDraws                                                 []RiskNativeReserveExportV1
	Reserve                                                      *RiskNativeReserveApprovalV1
}

func rnAmount(s string) (*big.Int, bool) {
	if len(s) < 1 || len(s) > 38 || len(s) > 1 && s[0] == '0' {
		return nil, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return nil, false
		}
	}
	return new(big.Int).SetString(s, 10)
}
func rnSigned(s string) (*big.Int, bool) {
	if len(s) > 0 && s[0] == '-' {
		v, ok := rnAmount(s[1:])
		if !ok || v.Sign() == 0 {
			return nil, false
		}
		return v.Neg(v), true
	}
	return rnAmount(s)
}
func rnI(x int64) *big.Int         { return big.NewInt(x) }
func rnAdd(a, b *big.Int) *big.Int { return new(big.Int).Add(a, b) }
func rnSub(a, b *big.Int) *big.Int { return new(big.Int).Sub(a, b) }
func rnFloor(a, b *big.Int, d int64) *big.Int {
	return new(big.Int).Quo(new(big.Int).Mul(a, b), rnI(d))
}

// Actual owner-approved bankruptcy quote from THIS current allocated
// executed entry amount and loss-bearing risk, not free cash, fee reserve
// or maintenance. Preserve tagged isolatedlab/collateral.go directed
// rounding: ceil LONG, floor SHORT, adapted to actual q8*price8/1e10.
// A coarser authenticated tick is a separate bound; no silent rerounding.
func rnBankruptcyQuoteV1(entry *big.Int, risk, q int64, side string) (int64, bool) {
	if entry == nil || entry.Sign() <= 0 || risk <= 0 || q <= 0 {
		return 0, false
	}
	var target *big.Int
	if side == "LONG" {
		target = rnSub(entry, rnI(risk))
	} else if side == "SHORT" {
		target = rnAdd(entry, rnI(risk))
	} else {
		return 0, false
	}
	if target.Sign() <= 0 {
		return 0, false
	}
	num := new(big.Int).Mul(target, rnI(riskNativeDenV1))
	price, rem := new(big.Int), new(big.Int)
	price.QuoRem(num, rnI(q), rem)
	if side == "LONG" && rem.Sign() != 0 {
		price.Add(price, rnI(1))
	}
	return price.Int64(), price.IsInt64() && price.Sign() > 0
}
func rnRatio(a, b, c, d *big.Int) int { return new(big.Int).Mul(a, d).Cmp(new(big.Int).Mul(c, b)) }
func rnLane(s RiskNativeScopeV1) bool {
	return s.Asset == "BI2XUSD" && (s.Lane == "STOCK_NINE" && ownerModeStockV3(s.Symbol) || s.Lane == "BI2X_ONLY" && s.Symbol == "BI2X-BI2XUSD")
}
func rnSide(s string) bool { return s == "LONG" || s == "SHORT" }
func rnMode(s string) bool { return s == "ISOLATED" || s == "CROSS" }
func rnScope(s RiskNativeScopeV1) bool {
	return rnLane(s) && s.ReleaseEpoch > 0 && ownerModeIDsV3(s.IncidentID, s.ReleaseRef, s.DebtorOwner, s.DebtorLotID, s.PolicyRef) && ownerModeDigestsV3(s.PolicySHA256) && rnSide(s.DebtorSide) && rnMode(s.Mode)
}
func rnHead(s RiskNativeScopeV1, h RiskNativeHeadV1, at int64) bool {
	return h.PolicyRef == s.PolicyRef && h.PolicySHA256 == s.PolicySHA256 && ownerModeIDsV3(h.WriterID, h.CheckpointRef, h.AuthorityRef) &&
		ownerModeDigestsV3(h.LeaseSHA256, h.SourceSHA256, h.BookSHA256, h.MarkProofSHA256, h.FrameSHA256, h.PolicySHA256, h.AuthoritySHA256) &&
		h.Generation > 0 && h.SourceSequence > 0 && h.BookSequence > 0 && h.PriceRaw > 0 && h.MaintenanceRateRaw8 > 0 && h.MaintenanceRateRaw8 < riskNativeRateV1 && h.SourceMS > 0 && h.SourceMS <= h.ObservedMS && h.ObservedMS <= at && at-h.SourceMS < 4000 && h.ExpiresMS > at && h.ExpiresMS-h.SourceMS <= 4000
}
func rnCustody(c RiskNativeCustodyV1) bool {
	t, tok := rnAmount(c.TotalRaw)
	h, hok := rnAmount(c.HeldRaw)
	return tok && hok && t.Cmp(h) >= 0 && c.Version > 0 && ownerModeIDsV3(c.OwnerID, c.CustodyRef, c.FundingEvidenceRef) && ownerModeDigestsV3(c.FundingSHA256, c.CustodySHA256)
}
func rnLot(s RiskNativeScopeV1, l RiskNativeLotV1, terminal bool) bool {
	e, ok := rnAmount(l.EntryNotionalRaw)
	if !ok || l.Symbol != s.Symbol || l.PolicyRef != s.PolicyRef || l.PolicySHA256 != s.PolicySHA256 || !rnSide(l.Side) || !rnMode(l.Mode) || !ownerModeIDsV3(l.ID, l.OwnerID, l.PolicyRef) || !ownerModeDigestsV3(l.PolicySHA256, l.LotSHA256) || l.Version <= 0 || !rnCustody(l.Custody) || l.OwnerID != l.Custody.OwnerID {
		return false
	}
	if terminal {
		return l.QtyRaw == 0 && l.RiskRaw == 0 && l.FeeRaw == 0 && e.Sign() == 0 && ownerModeDigestsV3(l.TerminalProofSHA256)
	}
	h, _ := rnAmount(l.Custody.HeldRaw)
	return l.QtyRaw > 0 && l.RiskRaw > 0 && l.FeeRaw >= 0 && e.Sign() > 0 && l.TerminalProofSHA256 == "" && h.Cmp(rnAdd(rnI(l.RiskRaw), rnI(l.FeeRaw))) >= 0
}
func rnReserve(r RiskNativeReserveApprovalV1) bool {
	a, ok := rnAmount(r.AvailableRaw)
	cap, cok := rnAmount(r.ApprovedMaxRaw)
	return ok && cok && a.Sign() >= 0 && cap.Sign() > 0 && ownerModeIDsV3(r.Ref, r.OwnerID, r.FundingEvidenceRef) && ownerModeDigestsV3(r.FundingSHA256, r.ApprovalSHA256, r.CustodySHA256) && r.Version > 0
}
func rnSameCustody(a, b RiskNativeCustodyV1) bool {
	return a.OwnerID == b.OwnerID && a.CustodyRef == b.CustodyRef && a.FundingEvidenceRef == b.FundingEvidenceRef && a.FundingSHA256 == b.FundingSHA256
}
func rnSameLot(a, b RiskNativeLotV1) bool {
	return a.ID == b.ID && a.OwnerID == b.OwnerID && a.Symbol == b.Symbol && a.Side == b.Side && a.Mode == b.Mode && a.PolicyRef == b.PolicyRef && a.PolicySHA256 == b.PolicySHA256 && rnSameCustody(a.Custody, b.Custody)
}

// Closed nested original JSON (native JSONB text need not match Go key order).
// Hash only the actual original bytes, not the reserialized shape check.
func rnTokenV1(d *json.Decoder, depth int) bool {
	if depth > 12 {
		return false
	}
	v, e := d.Token()
	if e != nil {
		return false
	}
	if v == json.Delim('{') {
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			name, ok := k.(string)
			if e != nil || !ok || seen[name] {
				return false
			}
			seen[name] = true
			if !rnTokenV1(d, depth+1) {
				return false
			}
		}
		v, e = d.Token()
		return e == nil && v == json.Delim('}')
	}
	if v == json.Delim('[') {
		for d.More() {
			if !rnTokenV1(d, depth+1) {
				return false
			}
		}
		v, e = d.Token()
		return e == nil && v == json.Delim(']')
	}
	return v != json.Delim('}') && v != json.Delim(']')
}
func rnDecodeV1(raw []byte, dst any, bound int) bool {
	if len(raw) == 0 || len(raw) > bound {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if !rnTokenV1(d, 0) {
		return false
	}
	if _, e := d.Token(); e != io.EOF {
		return false
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil {
		return false
	}
	expected, e := json.Marshal(dst)
	if e != nil {
		return false
	}
	decode := func(b []byte) (any, bool) {
		x := json.NewDecoder(bytes.NewReader(b))
		x.UseNumber()
		var v any
		e := x.Decode(&v)
		return v, e == nil
	}
	a, ok := decode(raw)
	b, bok := decode(expected)
	return ok && bok && reflect.DeepEqual(a, b)
}
func rnReward(s RiskNativeScopeV1, h RiskNativeHeadV1, c RiskNativeCandidateV1, needLeverage bool) (*big.Int, *big.Int, *big.Int, bool) {
	l := c.Lot
	if !rnLot(s, l, false) || l.OwnerID == s.DebtorOwner || l.Side == s.DebtorSide || !ownerModeDigestsV3(c.CurrentLotProofSHA256) {
		return nil, nil, nil, false
	}
	net, ok := rnSigned(c.NetProfitRaw)
	if !ok {
		return nil, nil, nil, false
	}
	marked := rnFloor(rnI(l.QtyRaw), rnI(h.PriceRaw), riskNativeDenV1)
	entry, _ := rnAmount(l.EntryNotionalRaw)
	if marked.Sign() <= 0 {
		return nil, nil, nil, false
	}
	gross := rnSub(marked, entry)
	if l.Side == "SHORT" {
		gross.Neg(gross)
	}
	if net.Cmp(gross) > 0 {
		return nil, nil, nil, false
	}
	den := rnAdd(rnI(l.RiskRaw), net)
	if l.Mode == "CROSS" && net.Sign() > 0 {
		if needLeverage || c.CrossAllocatedEquityRaw != "" || c.CrossAllocationSHA256 != "" {
			eq, ok := rnAmount(c.CrossAllocatedEquityRaw)
			if !ok || !ownerModeDigestsV3(c.CrossAllocationSHA256) || eq.Cmp(den) != 0 || eq.Sign() <= 0 {
				return nil, nil, nil, false
			}
		}
	} else if c.CrossAllocatedEquityRaw != "" || c.CrossAllocationSHA256 != "" {
		return nil, nil, nil, false
	}
	return net, marked, den, true
}
func rnReduction(s RiskNativeScopeV1, r RiskNativeReductionV1) bool {
	a, b := r.Before, r.After
	q := r.QuantityRaw
	if !rnLot(s, a, false) || !rnLot(s, b, b.QtyRaw == 0) || !rnSameLot(a, b) || q <= 0 || q > a.QtyRaw || b.QtyRaw != a.QtyRaw-q ||
		a.Version == math.MaxInt64 || b.Version != a.Version+1 || a.LotSHA256 == b.LotSHA256 || a.Custody.Version == math.MaxInt64 || b.Custody.Version != a.Custody.Version+1 || a.Custody.CustodySHA256 == b.Custody.CustodySHA256 ||
		!ownerModeDigestsV3(r.NativeCashPostingSHA256, r.NativeLotSliceSHA256) {
		return false
	}
	entry, _ := rnAmount(a.EntryNotionalRaw)
	afterEntry, _ := rnAmount(b.EntryNotionalRaw)
	released, ok := rnAmount(r.EntryReleasedRaw)
	if !ok || released.Sign() <= 0 {
		return false
	}
	er, rr, fr := entry, rnI(a.RiskRaw), rnI(a.FeeRaw)
	if q < a.QtyRaw {
		er = rnFloor(entry, rnI(q), a.QtyRaw)
		rr = rnFloor(rr, rnI(q), a.QtyRaw)
		fr = rnFloor(fr, rnI(q), a.QtyRaw)
		if er.Sign() <= 0 || rr.Sign() <= 0 || !rr.IsInt64() || !fr.IsInt64() {
			return false
		}
	}
	if released.Cmp(er) != 0 || r.RiskReleasedRaw != rr.Int64() || r.PositionFeeReleasedRaw != fr.Int64() || afterEntry.Cmp(rnSub(entry, er)) != 0 || b.RiskRaw != a.RiskRaw-r.RiskReleasedRaw || b.FeeRaw != a.FeeRaw-r.PositionFeeReleasedRaw {
		return false
	}
	debit, ok1 := rnAmount(r.TradingDebitRaw)
	credit, ok2 := rnAmount(r.TradingCreditRaw)
	fee, ok3 := rnAmount(r.FeePaidRaw)
	_, ok4 := rnAmount(r.FeeUnpaidRaw)
	coverage, ok5 := rnAmount(r.CoverageDebitRaw)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || fee.Cmp(fr) > 0 {
		return false
	}
	beforeTotal, _ := rnAmount(a.Custody.TotalRaw)
	afterTotal, _ := rnAmount(b.Custody.TotalRaw)
	beforeHeld, _ := rnAmount(a.Custody.HeldRaw)
	afterHeld, _ := rnAmount(b.Custody.HeldRaw)
	wantTotal := rnSub(rnAdd(beforeTotal, credit), rnAdd(debit, rnAdd(fee, coverage)))
	return wantTotal.Cmp(afterTotal) == 0 && rnSub(beforeHeld, rnAdd(rr, fr)).Cmp(afterHeld) == 0
}

type rnStateV1 struct {
	remaining                              int64
	deficit, unpaid, coverage, reserveUsed *big.Int
	completed                              bool
	deficitRef                             string
	debtor                                 RiskNativeLotV1
	starts                                 map[string]RiskNativeCandidateV1
	consumed                               map[string]int64
	last                                   map[string]RiskNativeLotV1
	reserve                                *RiskNativeReserveApprovalV1
	effects, receipts                      map[string]bool
}

func rnSameSource(a, b RiskNativeHeadV1) bool {
	return a.WriterID == b.WriterID && a.Generation == b.Generation && a.LeaseSHA256 == b.LeaseSHA256 && a.PolicyRef == b.PolicyRef && a.PolicySHA256 == b.PolicySHA256 && a.AuthorityRef == b.AuthorityRef && a.AuthoritySHA256 == b.AuthoritySHA256
}
func rnHeadLineageV1(as int64, ah string, bs int64, bh string) bool {
	return bs >= as && (bs == as && ah == bh || bs > as && ah != bh)
}
func rnMinV1(a, b *big.Int) *big.Int {
	if a.Cmp(b) <= 0 {
		return a
	}
	return b
}
func rnPostHead(s RiskNativeScopeV1, a, b RiskNativeHeadV1, at int64) bool {
	// Actual same-XID native post source facts, NOT a newly signed current
	// checkpoint. Retain original pre-checkpoint/mark authority ref; actual
	// independent current post checkpoint is required before the next effect.
	return rnHead(s, b, at) && rnSameSource(a, b) && b.CheckpointRef == a.CheckpointRef && b.SourceSequence > a.SourceSequence && rnHeadLineageV1(a.SourceSequence, a.SourceSHA256, b.SourceSequence, b.SourceSHA256) && rnHeadLineageV1(a.BookSequence, a.BookSHA256, b.BookSequence, b.BookSHA256) &&
		a.PriceRaw == b.PriceRaw && a.MaintenanceRateRaw8 == b.MaintenanceRateRaw8 && a.SourceMS == b.SourceMS && a.ObservedMS == b.ObservedMS && a.ExpiresMS == b.ExpiresMS && a.MarkProofSHA256 == b.MarkProofSHA256 && a.FrameSHA256 == b.FrameSHA256
}

type rnRankedV1 struct {
	c                RiskNativeCandidateV1
	net, marked, den *big.Int
	available        int64
}

func rnRank(s RiskNativeScopeV1, st *rnStateV1, h RiskNativeHeadV1, rank RiskNativeRankV1, num, den int64) ([]rnRankedV1, bool) {
	if rank.Version != 1 || rank.Scope != s || rank.Head != h || !ownerModeDigestsV3(rank.CompleteCurrentRosterSHA256, rank.RankSourceProofSHA256) || rank.Candidates == nil || len(rank.Candidates) > riskNativeRowsV1 {
		return nil, false
	}
	seen := map[string]bool{}
	var out []rnRankedV1
	byOwner := map[string]RiskNativeCustodyV1{st.debtor.OwnerID: st.debtor.Custody}
	refs := map[string]string{st.debtor.Custody.CustodyRef: st.debtor.OwnerID}
	funds := map[string]string{st.debtor.Custody.FundingEvidenceRef: st.debtor.OwnerID}
	hashes := map[string]string{st.debtor.Custody.FundingSHA256: st.debtor.OwnerID}
	for _, c := range rank.Candidates {
		l := c.Lot
		orig, found := st.starts[l.ID]
		net, marked, equity, ok := rnReward(s, h, c, found)
		if !ok || seen[l.ID] || st.reserve != nil && (l.OwnerID == st.reserve.OwnerID || l.Custody.CustodyRef == st.reserve.Ref || l.Custody.FundingEvidenceRef == st.reserve.FundingEvidenceRef || l.Custody.FundingSHA256 == st.reserve.FundingSHA256) {
			return nil, false
		}
		seen[l.ID] = true
		old, has := byOwner[l.OwnerID]
		if has && old != l.Custody {
			return nil, false
		}
		if v := refs[l.Custody.CustodyRef]; v != "" && v != l.OwnerID {
			return nil, false
		}
		if v := funds[l.Custody.FundingEvidenceRef]; v != "" && v != l.OwnerID {
			return nil, false
		}
		if v := hashes[l.Custody.FundingSHA256]; v != "" && v != l.OwnerID {
			return nil, false
		}
		byOwner[l.OwnerID] = l.Custody
		refs[l.Custody.CustodyRef] = l.OwnerID
		funds[l.Custody.FundingEvidenceRef] = l.OwnerID
		hashes[l.Custody.FundingSHA256] = l.OwnerID
		if !found {
			continue
		} // actual new lot is never enrolled
		prev := st.last[l.ID]
		if !rnSameLot(orig.Lot, l) || l.Version < prev.Version || l.QtyRaw > orig.Lot.QtyRaw-st.consumed[l.ID] ||
			l.QtyRaw > prev.QtyRaw || l.Version == prev.Version && (l.LotSHA256 != prev.LotSHA256 || l.QtyRaw != prev.QtyRaw) {
			return nil, false
		}
		cap := rnSub(rnFloor(rnI(orig.Lot.QtyRaw), rnI(num), den), rnI(st.consumed[l.ID]))
		if !cap.IsInt64() || cap.Sign() < 0 {
			return nil, false
		}
		avail := cap.Int64()
		if l.QtyRaw < avail {
			avail = l.QtyRaw
		}
		if net.Sign() > 0 && avail > 0 {
			if equity.Sign() <= 0 {
				return nil, false
			}
			out = append(out, rnRankedV1{c, net, marked, equity, avail})
		}
	}
	for id, orig := range st.starts {
		if !seen[id] && (st.consumed[id] != orig.Lot.QtyRaw || st.last[id].QtyRaw != 0 || !ownerModeDigestsV3(st.last[id].TerminalProofSHA256)) {
			return nil, false
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if x := rnRatio(a.net, rnI(a.c.Lot.RiskRaw), b.net, rnI(b.c.Lot.RiskRaw)); x != 0 {
			return x > 0
		}
		if x := rnRatio(a.marked, a.den, b.marked, b.den); x != 0 {
			return x > 0
		}
		return a.c.Lot.ID < b.c.Lot.ID
	})
	return out, true
}
func rnAllocatedV1(l RiskNativeLotV1, q int64) (*big.Int, int64, int64, bool) {
	e, ok := rnAmount(l.EntryNotionalRaw)
	if !ok || q <= 0 || q > l.QtyRaw || l.RiskRaw <= 0 || l.FeeRaw < 0 {
		return nil, 0, 0, false
	}
	if q == l.QtyRaw {
		return e, l.RiskRaw, l.FeeRaw, true
	}
	er := rnFloor(e, rnI(q), l.QtyRaw)
	rr := rnFloor(rnI(l.RiskRaw), rnI(q), l.QtyRaw)
	fr := rnFloor(rnI(l.FeeRaw), rnI(q), l.QtyRaw)
	if er.Sign() <= 0 || rr.Sign() <= 0 || !rr.IsInt64() || !fr.IsInt64() {
		return nil, 0, 0, false
	}
	return er, rr.Int64(), fr.Int64(), true
}

// Actual mark rank order is already frozen by rnRank. Authenticate each
// visited exact candidate execution proof from the complete independent
// signed rank bytes. Missing, out-of-order or inconsistent proof HOLDS.
// A synthetic proposal/cursor never consumes cap or creates a receipt.
// A reserve with remaining qty and all visited candidates nonpositive
// additionally requires the independently verified complete admissible
// quantity-domain exhaustion proof, not just one evaluated quantity.
func rnExecutionCursorV1(s RiskNativeScopeV1, st *rnStateV1, rank RiskNativeRankV1, ranked []rnRankedV1, kind, verifiedExhaustion string) (*RiskNativeExecutionCandidateV1, bool) {
	if s.Mode != "ISOLATED" || kind != "ADL" && kind != "RESERVE" {
		return nil, false
	}
	if st.remaining == 0 || len(ranked) == 0 {
		return nil, kind == "RESERVE" && len(rank.ExecutionCursor) == 0 && rank.ExecutionMaxQtyRaw == 0 && rank.ExecutionPricePolicySHA256 == "" && rank.ExecutionExhaustionProofSHA256 == "" && verifiedExhaustion == ""
	}
	if rank.ExecutionMaxQtyRaw <= 0 || rank.ExecutionMaxQtyRaw > st.remaining || len(rank.ExecutionCursor) == 0 || len(rank.ExecutionCursor) > len(ranked) || !ownerModeDigestsV3(rank.ExecutionPricePolicySHA256) {
		return nil, false
	}
	for k, row := range rank.ExecutionCursor {
		c := ranked[k].c
		q := rank.ExecutionMaxQtyRaw
		if q > ranked[k].available {
			q = ranked[k].available
		}
		if c.Lot.Mode != "ISOLATED" || row.LotID != c.Lot.ID || row.LotVersion != c.Lot.Version || row.CurrentLotProofSHA256 != c.CurrentLotProofSHA256 || row.QuantityRaw != q ||
			row.PricePolicySHA256 != rank.ExecutionPricePolicySHA256 || !ownerModeDigestsV3(row.PricePolicySHA256, row.PriceProofSHA256, row.PriceBoundsSHA256, row.FeePolicySHA256, row.EligibilityProofSHA256) ||
			row.ExecutionPriceTickRaw <= 0 || row.ExecutionPriceMinRaw <= 0 || row.ExecutionPriceMaxRaw < row.ExecutionPriceMinRaw || row.ExecutionPriceRaw < row.ExecutionPriceMinRaw || row.ExecutionPriceRaw > row.ExecutionPriceMaxRaw || row.ExecutionPriceRaw%row.ExecutionPriceTickRaw != 0 ||
			row.EffectiveEntryFeeRateRaw8 < 0 || row.EffectiveEntryFeeRateRaw8 > riskNativeRateV1 || row.FeeClass != "ENTRY_BANKRUPTCY" && row.FeeClass != "EXPLICIT_ZERO" || row.FeeClass == "EXPLICIT_ZERO" && row.EffectiveEntryFeeRateRaw8 != 0 {
			return nil, false
		}
		de, dr, _, ok := rnAllocatedV1(st.debtor, q)
		ce, _, _, cok := rnAllocatedV1(c.Lot, q)
		if !ok || !cok {
			return nil, false
		}
		quote, qok := rnBankruptcyQuoteV1(de, dr, q, st.debtor.Side)
		if !qok || row.ExecutionPriceRaw != quote {
			return nil, false
		}
		actual := rnFloor(rnI(q), rnI(quote), riskNativeDenV1)
		if actual.Sign() <= 0 {
			return nil, false
		}
		pnl := rnSub(actual, ce)
		if c.Lot.Side == "SHORT" {
			pnl.Neg(pnl)
		}
		due := rnFloor(ce, rnI(row.EffectiveEntryFeeRateRaw8), riskNativeRateV1)
		net := rnSub(pnl, due)
		claimed, nok := rnSigned(row.ExecutionNetRaw)
		if !nok || claimed.Cmp(net) != 0 {
			return nil, false
		}
		if net.Sign() > 0 {
			if kind != "ADL" || k+1 != len(rank.ExecutionCursor) || rank.ExecutionExhaustionProofSHA256 != "" || verifiedExhaustion != "" {
				return nil, false
			}
			v := row
			return &v, true
		}
		// Only this exact proven nonpositive execution candidate is skipped.
	}
	return nil, kind == "RESERVE" && len(rank.ExecutionCursor) == len(ranked) && ownerModeDigestsV3(rank.ExecutionExhaustionProofSHA256) && rank.ExecutionExhaustionProofSHA256 == verifiedExhaustion
}

func rnCoverage(s RiskNativeScopeV1, st *rnStateV1, f RiskNativeFactsV1, covered *big.Int) bool {
	if covered.Sign() == 0 {
		return f.Coverage == nil
	}
	x := f.Coverage
	if x == nil || !ownerModeIDsV3(x.FundingOwner, x.FundingRef, x.FundingEvidenceRef, x.DeficitLedgerRef) || !ownerModeDigestsV3(x.FundingSHA256, x.PostingSHA256) || x.DeficitLedgerRef != st.deficitRef {
		return false
	}
	v, ok := rnAmount(x.AmountRaw)
	b, bok := rnAmount(x.CreditBeforeRaw)
	a, aok := rnAmount(x.CreditAfterRaw)
	if !ok || !bok || !aok || v.Cmp(covered) != 0 || b.Cmp(st.coverage) != 0 || rnAdd(b, v).Cmp(a) != 0 {
		return false
	}
	if f.Kind == "ADL" {
		if f.Eligible == nil || x.Kind != "ADL_ACTUAL_FUNDED" || x.ReserveBefore != nil || x.ReserveAfter != nil {
			return false
		}
		l := f.Eligible.Before.Custody
		return l.OwnerID == x.FundingOwner && l.CustodyRef == x.FundingRef && l.FundingEvidenceRef == x.FundingEvidenceRef && l.FundingSHA256 == x.FundingSHA256
	}
	if f.Kind != "RESERVE" || x.Kind != "SEPARATELY_PREFUNDED_RESERVE" || x.ReserveBefore == nil || x.ReserveAfter == nil || st.reserve == nil || *x.ReserveBefore != *st.reserve {
		return false
	}
	r, q := *x.ReserveBefore, *x.ReserveAfter
	if !rnReserve(q) || r.Ref != q.Ref || r.OwnerID != q.OwnerID || r.FundingSHA256 != q.FundingSHA256 || r.FundingEvidenceRef != q.FundingEvidenceRef || r.ApprovalSHA256 != q.ApprovalSHA256 ||
		r.ApprovedMaxRaw != q.ApprovedMaxRaw || r.Version == math.MaxInt64 || q.Version != r.Version+1 || q.CustodySHA256 == r.CustodySHA256 ||
		x.FundingOwner != r.OwnerID || x.FundingRef != r.Ref || x.FundingEvidenceRef != r.FundingEvidenceRef || x.FundingSHA256 != r.FundingSHA256 {
		return false
	}
	avail, _ := rnAmount(r.AvailableRaw)
	after, _ := rnAmount(q.AvailableRaw)
	cap, _ := rnAmount(r.ApprovedMaxRaw)
	return rnSub(avail, covered).Cmp(after) == 0 && rnAdd(st.reserveUsed, covered).Cmp(cap) <= 0
}

type RiskNativeLedgerPinV1 struct {
	Start RiskNativeStartPinV1
	// Actual independently authenticated native immutable receipt roster and
	// current ledger proof. A self-computed digest is not that authorization.
	ActualLedgerSHA256, LedgerReceiptRosterSHA256, CurrentIndependentLedgerProofSHA256 string
}
type riskNativeRosterEntryV1 struct {
	Sequence                                                         int64
	EffectID, ReceiptSHA256, NativeFactsSHA256, SameXIDWitnessSHA256 string
}

func rnCeil(a, b *big.Int, d int64) *big.Int {
	n := new(big.Int).Mul(a, b)
	q, r := new(big.Int), new(big.Int)
	q.QuoRem(n, rnI(d), r)
	if r.Sign() > 0 {
		q.Add(q, rnI(1))
	}
	return q
}
func rnZero(s ...string) bool {
	for _, x := range s {
		if x != "0" {
			return false
		}
	}
	return true
}
func rnStart(raw []byte, p RiskNativeStartPinV1) (RiskNativeStartV1, *rnStateV1, bool) {
	var x RiskNativeStartV1
	if !rnScope(p.Scope) || !ownerModeDigestsV3(p.OriginalStartSHA256, p.IndependentStartProofSHA256) || p.VerifiedDecisionMS <= 0 || ownerModeDigestV3(raw) != p.OriginalStartSHA256 ||
		!rnDecodeV1(raw, &x, riskNativeDocV1) || x.Version != 1 || x.Scope != p.Scope || x.ObservedMS != p.VerifiedDecisionMS || !rnHead(x.Scope, x.Head, x.ObservedMS) ||
		!ownerModeIDsV3(x.DeficitLedgerRef) || !ownerModeDigestsV3(x.CompleteStartRosterSHA256, x.TriggerSnapshotSHA256, x.CapApprovalSHA256, x.LiquidationFeePolicySHA256) ||
		x.CapNumerator <= 0 || x.CapDenominator <= 0 || x.CapNumerator > x.CapDenominator || x.EffectiveBankruptcyRateRaw8 < 0 || x.EffectiveBankruptcyRateRaw8 > riskNativeRateV1 ||
		!rnLot(x.Scope, x.Debtor, false) || x.Debtor.OwnerID != x.Scope.DebtorOwner || x.Debtor.ID != x.Scope.DebtorLotID || x.Debtor.Side != x.Scope.DebtorSide || x.Debtor.Mode != x.Scope.Mode ||
		x.Starts == nil || len(x.Starts) > riskNativeRowsV1 {
		return x, nil, false
	}
	equity, ok := rnSigned(x.TriggerEquityRaw)
	maint, mok := rnAmount(x.TriggerMaintenanceRaw)
	if !ok || !mok || maint.Sign() <= 0 {
		return x, nil, false
	}
	if x.Scope.Mode == "ISOLATED" {
		entry, _ := rnAmount(x.Debtor.EntryNotionalRaw)
		marked := rnFloor(rnI(x.Debtor.QtyRaw), rnI(x.Head.PriceRaw), riskNativeDenV1)
		if marked.Sign() <= 0 {
			return x, nil, false
		}
		pnl := rnSub(marked, entry)
		if x.Debtor.Side == "SHORT" {
			pnl.Neg(pnl)
		}
		if equity.Cmp(rnAdd(rnI(x.Debtor.RiskRaw), pnl)) != 0 || maint.Cmp(rnCeil(marked, rnI(x.Head.MaintenanceRateRaw8), riskNativeRateV1)) != 0 || equity.Cmp(maint) > 0 {
			return x, nil, false
		}
	} else if equity.Cmp(maint) >= 0 {
		return x, nil, false
	} // complete Cross source proof independently required, not inferred per-lot allocation
	st := &rnStateV1{remaining: x.Debtor.QtyRaw, deficit: rnI(0), unpaid: rnI(0), coverage: rnI(0), reserveUsed: rnI(0), deficitRef: x.DeficitLedgerRef, debtor: x.Debtor,
		starts: map[string]RiskNativeCandidateV1{}, consumed: map[string]int64{}, last: map[string]RiskNativeLotV1{}, effects: map[string]bool{}, receipts: map[string]bool{}}
	byOwner := map[string]RiskNativeCustodyV1{x.Debtor.OwnerID: x.Debtor.Custody}
	refs := map[string]string{x.Debtor.Custody.CustodyRef: x.Debtor.OwnerID}
	funds := map[string]string{x.Debtor.Custody.FundingEvidenceRef: x.Debtor.OwnerID}
	hashes := map[string]string{x.Debtor.Custody.FundingSHA256: x.Debtor.OwnerID}
	for _, c := range x.Starts {
		l := c.Lot
		net, _, den, ok := rnReward(x.Scope, x.Head, c, true)
		if !ok || net.Sign() <= 0 || den.Sign() <= 0 || st.starts[l.ID].Lot.ID != "" {
			return x, nil, false
		}
		old, found := byOwner[l.OwnerID]
		if found && old != l.Custody {
			return x, nil, false
		}
		if q := refs[l.Custody.CustodyRef]; q != "" && q != l.OwnerID {
			return x, nil, false
		}
		if q := funds[l.Custody.FundingEvidenceRef]; q != "" && q != l.OwnerID {
			return x, nil, false
		}
		if q := hashes[l.Custody.FundingSHA256]; q != "" && q != l.OwnerID {
			return x, nil, false
		}
		byOwner[l.OwnerID] = l.Custody
		refs[l.Custody.CustodyRef] = l.OwnerID
		funds[l.Custody.FundingEvidenceRef] = l.OwnerID
		hashes[l.Custody.FundingSHA256] = l.OwnerID
		st.starts[l.ID] = c
		st.last[l.ID] = l
	}
	if x.Reserve != nil {
		r := *x.Reserve
		if !rnReserve(r) || byOwner[r.OwnerID].OwnerID != "" || refs[r.Ref] != "" || funds[r.FundingEvidenceRef] != "" || hashes[r.FundingSHA256] != "" || r.Ref == x.DeficitLedgerRef {
			return x, nil, false
		}
		st.reserve = &r
	}
	return x, st, true
}

// Verify actual independently authenticated committed effects in native
// original sequence. No proposed order, selected quantity, or signed mark alone
// can advance this ledger. No actual native execution path exists in this file.
type rnVerifiedStateV1 struct {
	start        RiskNativeStartV1
	state        *rnStateV1
	priorHead    RiskNativeHeadV1
	lastDecision int64
}

func VerifyRiskNativeIncidentLedgerV1(startRaw []byte, entries []RiskNativeEffectInputV1, pin RiskNativeLedgerPinV1) (RiskNativeIncidentExportV1, error) {
	return verifyRiskNativeIncidentLedgerStateV1(startRaw, entries, pin, nil)
}
func verifyRiskNativeIncidentLedgerStateV1(startRaw []byte, entries []RiskNativeEffectInputV1, pin RiskNativeLedgerPinV1, verified *rnVerifiedStateV1) (RiskNativeIncidentExportV1, error) {
	var zero RiskNativeIncidentExportV1
	fail := ErrRiskNativeIncidentV1
	if len(startRaw) == 0 || len(startRaw) > riskNativeDocV1 || len(entries) > riskNativeEffectsV1 || !ownerModeDigestsV3(pin.ActualLedgerSHA256, pin.LedgerReceiptRosterSHA256, pin.CurrentIndependentLedgerProofSHA256) {
		return zero, fail
	}
	budget := int64(len(startRaw))
	if budget > 64<<20 {
		return zero, fail
	}
	for _, e := range entries {
		if len(e.OriginalReceipt) == 0 || len(e.OriginalReceipt) > 32768 || len(e.NativeFacts) == 0 || len(e.NativeFacts) > 65536 || len(e.CurrentRank) > riskNativeDocV1 {
			return zero, fail
		}
		budget += int64(len(e.OriginalReceipt) + len(e.NativeFacts) + len(e.CurrentRank))
		if budget > 64<<20 {
			return zero, fail
		}
	}
	startRaw = bytes.Clone(startRaw)
	// Immutable bounded input snapshots; original native bytes are hashed as-is.
	in := make([]RiskNativeEffectInputV1, len(entries))
	for i, e := range entries {
		in[i] = RiskNativeEffectInputV1{bytes.Clone(e.OriginalReceipt), bytes.Clone(e.NativeFacts), bytes.Clone(e.CurrentRank), e.Pin}
	}
	x, st, ok := rnStart(startRaw, pin.Start)
	if !ok {
		return zero, fail
	}
	out := RiskNativeIncidentExportV1{Scope: x.Scope, StartSHA256: pin.Start.OriginalStartSHA256, LedgerSHA256: pin.ActualLedgerSHA256, CapNumerator: x.CapNumerator, CapDenominator: x.CapDenominator, InitialQtyRaw: x.Debtor.QtyRaw,
		Starts: []RiskNativeStartLotExportV1{}, Consumed: []RiskNativeADLExportV1{}, Losses: []RiskNativeLossExportV1{}, ReserveDraws: []RiskNativeReserveExportV1{}}
	for _, c := range x.Starts {
		l := c.Lot
		out.Starts = append(out.Starts, RiskNativeStartLotExportV1{l.ID, l.OwnerID, l.Side, c.CurrentLotProofSHA256, l.Version, l.QtyRaw})
	}
	roster := []riskNativeRosterEntryV1{}
	factsSeen := map[string]bool{}
	witnessSeen := map[string]bool{}
	txSeen := map[string]bool{}
	lastDecision := x.ObservedMS
	priorHead := x.Head
	for i, entry := range in {
		p := entry.Pin
		if !ownerModeDigestsV3(p.OriginalReceiptSHA256, p.NativeFactsSHA256, p.SameXIDWitnessSHA256, p.IndependentCommitProofSHA256) ||
			ownerModeDigestV3(entry.OriginalReceipt) != p.OriginalReceiptSHA256 || ownerModeDigestV3(entry.NativeFacts) != p.NativeFactsSHA256 ||
			p.VerifiedDecisionMS < lastDecision || st.receipts[p.OriginalReceiptSHA256] {
			return zero, fail
		}
		var r RiskNativeReceiptV1
		var f RiskNativeFactsV1
		if !rnDecodeV1(entry.OriginalReceipt, &r, 32768) || !rnDecodeV1(entry.NativeFacts, &f, 65536) || r.Version != 1 || f.Version != 1 || r.Scope != x.Scope || f.Scope != x.Scope ||
			!ownerModeIDsV3(r.EffectID) || st.effects[r.EffectID] || r.EffectID != f.EffectID || r.Kind != f.Kind || r.Sequence != int64(i+1) || r.DecisionMS != p.VerifiedDecisionMS ||
			r.NativeFactsSHA256 != p.NativeFactsSHA256 || !ownerModeDigestsV3(f.NativeSourceWitnessSHA256, f.IndependentSettlementApprovalSHA256) || !rnHead(x.Scope, f.BeforeHead, r.DecisionMS) ||
			!rnPostHead(x.Scope, f.BeforeHead, f.AfterHead, r.DecisionMS) || !rnHeadLineageV1(priorHead.SourceSequence, priorHead.SourceSHA256, f.BeforeHead.SourceSequence, f.BeforeHead.SourceSHA256) || !rnHeadLineageV1(priorHead.BookSequence, priorHead.BookSHA256, f.BeforeHead.BookSequence, f.BeforeHead.BookSHA256) || r.RemainingBeforeRaw != st.remaining || r.DeficitBeforeRaw != st.deficit.String() || r.UnpaidFeeBeforeRaw != st.unpaid.String() {
			return zero, fail
		}
		tx, ok := rnAmount(f.NativeTxID)
		if !ok || tx.Sign() <= 0 || txSeen[f.NativeTxID] || factsSeen[p.NativeFactsSHA256] || witnessSeen[p.SameXIDWitnessSHA256] {
			return zero, fail
		}
		txSeen[f.NativeTxID] = true
		factsSeen[p.NativeFactsSHA256] = true
		witnessSeen[p.SameXIDWitnessSHA256] = true
		loss, lok := rnAmount(r.ActualTradingLossRaw)
		paid, pok := rnAmount(r.DebtorTradingPaidRaw)
		added, aok := rnAmount(r.TradingDeficitAddedRaw)
		covered, cok := rnAmount(r.TradingCoveredRaw)
		unpaid, uok := rnAmount(r.UnpaidFeeAddedRaw)
		if !lok || !pok || !aok || !cok || !uok || r.QuantityRaw < 0 || r.QuantityRaw > st.remaining {
			return zero, fail
		}
		if r.Kind == "LIQUIDATION" || r.Kind == "ADL" {
			if f.BankruptcyFeePolicySHA256 != x.LiquidationFeePolicySHA256 || f.EffectiveBankruptcyRateRaw8 != x.EffectiveBankruptcyRateRaw8 ||
				!ownerModeDigestsV3(f.ExecutionPricePolicySHA256, f.ExecutionPriceProofSHA256, f.ExecutionPriceBoundsSHA256) ||
				(f.ExecutionPricePolicySHA256 != p.VerifiedPricePolicySHA256 || f.ExecutionPriceProofSHA256 != p.VerifiedPriceProofSHA256 || f.ExecutionPriceBoundsSHA256 != p.VerifiedPriceBoundsSHA256) ||
				f.ExecutionPriceTickRaw <= 0 || f.ExecutionPriceMinRaw <= 0 || f.ExecutionPriceMaxRaw < f.ExecutionPriceMinRaw || r.ExecutionPriceRaw < f.ExecutionPriceMinRaw || r.ExecutionPriceRaw > f.ExecutionPriceMaxRaw || r.ExecutionPriceRaw%f.ExecutionPriceTickRaw != 0 ||
				(r.Kind == "LIQUIDATION" && f.ExecutionPriceMode != "APPROVED_MATCHED_LIQUIDATION" || r.Kind == "ADL" && f.ExecutionPriceMode != "ALLOCATED_BANKRUPTCY") {
				return zero, fail
			}
		} else if f.BankruptcyFeePolicySHA256 != "" || f.EffectiveBankruptcyRateRaw8 != 0 || f.ExecutionPriceMode != "" || f.ExecutionPricePolicySHA256 != "" || f.ExecutionPriceProofSHA256 != "" || f.ExecutionPriceBoundsSHA256 != "" ||
			f.ExecutionPriceTickRaw != 0 || f.ExecutionPriceMinRaw != 0 || f.ExecutionPriceMaxRaw != 0 || p.VerifiedPricePolicySHA256 != "" || p.VerifiedPriceProofSHA256 != "" || p.VerifiedPriceBoundsSHA256 != "" {
			return zero, fail
		}
		if r.Kind == "ADL" || r.Kind == "RESERVE" {
			if !st.completed || !ownerModeDigestsV3(p.VerifiedRankSHA256) || r.RankSHA256 != p.VerifiedRankSHA256 || ownerModeDigestV3(entry.CurrentRank) != p.VerifiedRankSHA256 {
				return zero, fail
			}
		} else if len(entry.CurrentRank) != 0 || p.VerifiedRankSHA256 != "" || r.RankSHA256 != "" || p.VerifiedExecutionExhaustionSHA256 != "" {
			return zero, fail
		}
		switch r.Kind {
		case "LIQUIDATION":
			if st.completed || r.QuantityRaw <= 0 || r.ExecutionPriceRaw <= 0 || f.Debtor == nil || f.Eligible != nil || f.Coverage != nil || f.LiquidationCompletionProofSHA256 != "" ||
				!rnReduction(x.Scope, *f.Debtor) || f.Debtor.Before != st.debtor || f.Debtor.QuantityRaw != r.QuantityRaw || covered.Sign() != 0 || !rnZero(f.Debtor.TradingCreditRaw, f.Debtor.CoverageDebitRaw) || f.Debtor.TradingDebitRaw != r.DebtorTradingPaidRaw {
				return zero, fail
			}
			er, _ := rnAmount(f.Debtor.EntryReleasedRaw)
			actual := rnFloor(rnI(r.QuantityRaw), rnI(r.ExecutionPriceRaw), riskNativeDenV1)
			if actual.Sign() <= 0 {
				return zero, fail
			}
			pnl := rnSub(actual, er)
			if x.Scope.DebtorSide == "SHORT" {
				pnl.Neg(pnl)
			}
			// This receipt contract covers actual nonpositive forced executions only.
			// A positive forced payout needs its separately approved funded producer.
			if pnl.Sign() > 0 || loss.Cmp(new(big.Int).Neg(pnl)) != 0 || paid.Cmp(loss) > 0 || rnSub(loss, paid).Cmp(added) != 0 {
				return zero, fail
			}
			// Exact available isolated contribution, not a caller-chosen smaller
			// debit that fabricates avoidable deficit. Cross cash-sharing native
			// economics remain unadmitted in this contract.
			if x.Scope.Mode != "ISOLATED" || paid.Cmp(rnMinV1(loss, rnI(f.Debtor.RiskReleasedRaw))) != 0 {
				return zero, fail
			}
			fee, _ := rnAmount(f.Debtor.FeePaidRaw)
			uf, _ := rnAmount(f.Debtor.FeeUnpaidRaw)
			due := rnFloor(er, rnI(x.EffectiveBankruptcyRateRaw8), riskNativeRateV1)
			if fee.Cmp(rnMinV1(due, rnI(f.Debtor.PositionFeeReleasedRaw))) != 0 || rnAdd(fee, uf).Cmp(due) != 0 || uf.Cmp(unpaid) != 0 {
				return zero, fail
			}
			st.debtor = f.Debtor.After
			st.remaining -= r.QuantityRaw
			st.deficit.Add(st.deficit, added)
			st.unpaid.Add(st.unpaid, unpaid)
			out.Losses = append(out.Losses, RiskNativeLossExportV1{r.EffectID, p.OriginalReceiptSHA256, r.QuantityRaw, added.String(), unpaid.String()})
		case "LIQUIDATION_COMPLETE":
			// Actual native terminal/no-fill completion evidence required, never
			// infer completion from missing liquidity, timeouts or a proposed list.
			if st.completed || r.QuantityRaw != 0 || r.ExecutionPriceRaw != 0 || f.Debtor != nil || f.Eligible != nil || f.Coverage != nil ||
				!ownerModeDigestsV3(f.LiquidationCompletionProofSHA256) || !rnZero(r.ActualTradingLossRaw, r.DebtorTradingPaidRaw, r.TradingDeficitAddedRaw, r.TradingCoveredRaw, r.UnpaidFeeAddedRaw) {
				return zero, fail
			}
			st.completed = true
			out.LiquidationCompletionSHA256 = p.OriginalReceiptSHA256
			out.Losses = append(out.Losses, RiskNativeLossExportV1{r.EffectID, p.OriginalReceiptSHA256, 0, "0", "0"})
		case "ADL":
			var rank RiskNativeRankV1
			if !rnDecodeV1(entry.CurrentRank, &rank, riskNativeDocV1) {
				return zero, fail
			}
			candidates, ok := rnRank(x.Scope, st, f.BeforeHead, rank, x.CapNumerator, x.CapDenominator)
			selected, sok := rnExecutionCursorV1(x.Scope, st, rank, candidates, "ADL", p.VerifiedExecutionExhaustionSHA256)
			if !ok || !sok || selected == nil || r.QuantityRaw <= 0 || r.ExecutionPriceRaw <= 0 || f.Debtor == nil || f.Eligible == nil || f.LiquidationCompletionProofSHA256 != "" ||
				!rnReduction(x.Scope, *f.Debtor) || !rnReduction(x.Scope, *f.Eligible) || f.Debtor.Before != st.debtor || f.Debtor.QuantityRaw != r.QuantityRaw || f.Eligible.QuantityRaw != r.QuantityRaw ||
				f.Eligible.Before.ID != selected.LotID || f.Eligible.Before.Version != selected.LotVersion || r.QuantityRaw != selected.QuantityRaw ||
				r.ExecutionPriceRaw != selected.ExecutionPriceRaw || f.ExecutionPricePolicySHA256 != selected.PricePolicySHA256 || f.ExecutionPriceProofSHA256 != selected.PriceProofSHA256 || f.ExecutionPriceBoundsSHA256 != selected.PriceBoundsSHA256 ||
				f.ExecutionPriceTickRaw != selected.ExecutionPriceTickRaw || f.ExecutionPriceMinRaw != selected.ExecutionPriceMinRaw || f.ExecutionPriceMaxRaw != selected.ExecutionPriceMaxRaw || !rnZero(r.TradingDeficitAddedRaw, f.Debtor.CoverageDebitRaw, f.Debtor.TradingCreditRaw, f.Eligible.TradingDebitRaw) ||
				f.Eligible.CoverageDebitRaw != r.TradingCoveredRaw || covered.Cmp(st.deficit) > 0 || !rnCoverage(x.Scope, st, f, covered) {
				return zero, fail
			}
			// Actual executed price is independently approved (never inferred
			// from rank). Both actual signed realized legs are recorded. A fully
			// paid ADL loss is NOT a new incident deficit or an ADL cash coverage
			// credit; coverage additionally requires its own actual posting.
			entryBasis, _ := rnAmount(f.Debtor.EntryReleasedRaw)
			otherEntry, _ := rnAmount(f.Eligible.EntryReleasedRaw)
			quote, qok := rnBankruptcyQuoteV1(entryBasis, f.Debtor.RiskReleasedRaw, r.QuantityRaw, f.Debtor.Before.Side)
			if !qok || r.ExecutionPriceRaw != quote {
				return zero, fail
			}
			var selectedLot *RiskNativeLotV1
			for k := range candidates {
				if candidates[k].c.Lot.ID == selected.LotID {
					selectedLot = &candidates[k].c.Lot
					break
				}
			}
			if selectedLot == nil || f.Eligible.Before != *selectedLot {
				return zero, fail
			}
			actual := rnFloor(rnI(r.QuantityRaw), rnI(r.ExecutionPriceRaw), riskNativeDenV1)
			if actual.Sign() <= 0 {
				return zero, fail
			}
			debtorPnL := rnSub(actual, entryBasis)
			if f.Debtor.Before.Side == "SHORT" {
				debtorPnL.Neg(debtorPnL)
			}
			eligiblePnL := rnSub(actual, otherEntry)
			if f.Eligible.Before.Side == "SHORT" {
				eligiblePnL.Neg(eligiblePnL)
			}
			eligibleCredit, _ := rnAmount(f.Eligible.TradingCreditRaw)
			if x.Scope.Mode != "ISOLATED" || f.Eligible.Before.Mode != "ISOLATED" || debtorPnL.Sign() > 0 || eligiblePnL.Sign() < 0 || loss.Cmp(new(big.Int).Neg(debtorPnL)) != 0 || paid.Cmp(loss) != 0 ||
				paid.Cmp(rnI(f.Debtor.RiskReleasedRaw)) > 0 || f.Debtor.TradingDebitRaw != r.DebtorTradingPaidRaw || eligibleCredit.Cmp(eligiblePnL) != 0 {
				return zero, fail
			}
			fee, _ := rnAmount(f.Debtor.FeePaidRaw)
			uf, _ := rnAmount(f.Debtor.FeeUnpaidRaw)
			otherUF, _ := rnAmount(f.Eligible.FeeUnpaidRaw)
			due := rnFloor(entryBasis, rnI(x.EffectiveBankruptcyRateRaw8), riskNativeRateV1)
			otherDue := rnFloor(otherEntry, rnI(selected.EffectiveEntryFeeRateRaw8), riskNativeRateV1)
			otherFee, _ := rnAmount(f.Eligible.FeePaidRaw)
			if fee.Cmp(rnMinV1(due, rnI(f.Debtor.PositionFeeReleasedRaw))) != 0 || rnAdd(fee, uf).Cmp(due) != 0 || rnAdd(uf, otherUF).Cmp(unpaid) != 0 ||
				otherFee.Cmp(rnMinV1(otherDue, rnI(f.Eligible.PositionFeeReleasedRaw))) != 0 || rnAdd(otherFee, otherUF).Cmp(otherDue) != 0 {
				return zero, fail
			}
			id := f.Eligible.Before.ID
			st.consumed[id] += r.QuantityRaw
			st.last[id] = f.Eligible.After
			st.debtor = f.Debtor.After
			st.remaining -= r.QuantityRaw
			st.deficit.Sub(st.deficit, covered)
			st.coverage.Add(st.coverage, covered)
			st.unpaid.Add(st.unpaid, unpaid)
			out.Consumed = append(out.Consumed, RiskNativeADLExportV1{r.EffectID, p.OriginalReceiptSHA256, id, f.Eligible.Before.OwnerID, r.QuantityRaw, covered.String()})
		case "RESERVE":
			var rank RiskNativeRankV1
			if !rnDecodeV1(entry.CurrentRank, &rank, riskNativeDocV1) {
				return zero, fail
			}
			candidates, ok := rnRank(x.Scope, st, f.BeforeHead, rank, x.CapNumerator, x.CapDenominator)
			_, exhausted := rnExecutionCursorV1(x.Scope, st, rank, candidates, "RESERVE", p.VerifiedExecutionExhaustionSHA256)
			if !ok || !exhausted || r.QuantityRaw != 0 || r.ExecutionPriceRaw != 0 || f.Debtor != nil || f.Eligible != nil || f.LiquidationCompletionProofSHA256 != "" ||
				covered.Sign() <= 0 || covered.Cmp(st.deficit) > 0 || !rnZero(r.ActualTradingLossRaw, r.DebtorTradingPaidRaw, r.TradingDeficitAddedRaw, r.UnpaidFeeAddedRaw) || !rnCoverage(x.Scope, st, f, covered) {
				return zero, fail
			}
			st.deficit.Sub(st.deficit, covered)
			st.coverage.Add(st.coverage, covered)
			st.reserveUsed.Add(st.reserveUsed, covered)
			v := *f.Coverage.ReserveAfter
			st.reserve = &v
			out.ReserveDraws = append(out.ReserveDraws, RiskNativeReserveExportV1{r.EffectID, p.OriginalReceiptSHA256, v.Ref, covered.String()})
		default:
			return zero, fail
		}
		if st.remaining != r.RemainingAfterRaw || st.deficit.String() != r.DeficitAfterRaw || st.unpaid.String() != r.UnpaidFeeAfterRaw {
			return zero, fail
		}
		st.effects[r.EffectID] = true
		st.receipts[p.OriginalReceiptSHA256] = true
		lastDecision = r.DecisionMS
		priorHead = f.AfterHead
		roster = append(roster, riskNativeRosterEntryV1{r.Sequence, r.EffectID, p.OriginalReceiptSHA256, p.NativeFactsSHA256, p.SameXIDWitnessSHA256})
	}
	raw, e := json.Marshal(roster)
	if e != nil || ownerModeDigestV3(raw) != pin.LedgerReceiptRosterSHA256 {
		return zero, fail
	}
	out.RemainingQtyRaw = st.remaining
	out.TradingDeficitRaw = st.deficit.String()
	out.UnpaidFeeRaw = st.unpaid.String()
	if st.reserve != nil {
		v := *st.reserve
		out.Reserve = &v
	}
	if verified != nil {
		*verified = rnVerifiedStateV1{x, st, priorHead, lastDecision}
	}
	return out, nil
}

// Independent protected reader/plan adapter pin, never derived from user
// input/raw order. These are already verified signatures/source proofs
// for the actual current complete rank, current scoped checkpoint and
// exact native current debtor row, not hash-shaped authority by itself.
type RiskNativeProposalPinV1 struct {
	Scope                                                                                                                                                                                                                   RiskNativeScopeV1
	OriginalRankSHA256, IndependentRankProofSHA256, VerifiedRankSourceProofSHA256, CurrentCheckpointProofSHA256, CurrentDebtorSHA256, CurrentDebtorProofSHA256, CurrentLedgerProofSHA256, VerifiedExecutionExhaustionSHA256 string
	DecisionMS                                                                                                                                                                                                              int64
}
type RiskNativeExecutionProposalV1 struct {
	Kind                                                                                                                                                                                                                            string
	Scope                                                                                                                                                                                                                           RiskNativeScopeV1
	SelectedLotID                                                                                                                                                                                                                   string
	SelectedLotVersion, QuantityRaw, ExecutionPriceRaw                                                                                                                                                                              int64
	PricePolicySHA256, PriceProofSHA256, PriceBoundsSHA256, FeePolicySHA256, EligibilityProofSHA256, RankSHA256, IndependentRankProofSHA256, CurrentCheckpointProofSHA256, CurrentDebtorProofSHA256, ExecutionExhaustionProofSHA256 string
	PriorActualTradingDeficitRaw                                                                                                                                                                                                    string
	PriorRemainingQtyRaw                                                                                                                                                                                                            int64
}

// VerifyRiskNativeExecutionProposalV1 reuses the exact receipt ledger
// verifier and its private materialized state. It is a prospective
// proposal only: no order placement, no amount settled, no cap consumed,
// no reserve draw or new receipt. A matcher must independently authenticate
// all original signature/proof pins before calling and pass the result to
// the separate current scoped native plan adapter; actual execution must
// use same quantity, proof and authorized quote or reverify fresh state.
func VerifyRiskNativeExecutionProposalV1(startRaw []byte, entries []RiskNativeEffectInputV1, ledgerPin RiskNativeLedgerPinV1, currentRankRaw, currentDebtorRaw []byte, proof RiskNativeProposalPinV1, kind string) (RiskNativeExecutionProposalV1, error) {
	var zero RiskNativeExecutionProposalV1
	fail := ErrRiskNativeIncidentV1
	if kind != "ADL" && kind != "RESERVE" || len(currentRankRaw) == 0 || len(currentRankRaw) > riskNativeDocV1 || len(currentDebtorRaw) == 0 || len(currentDebtorRaw) > 8192 ||
		!rnScope(proof.Scope) || !ownerModeDigestsV3(proof.OriginalRankSHA256, proof.IndependentRankProofSHA256, proof.VerifiedRankSourceProofSHA256, proof.CurrentCheckpointProofSHA256, proof.CurrentDebtorSHA256, proof.CurrentDebtorProofSHA256, proof.CurrentLedgerProofSHA256) ||
		proof.CurrentLedgerProofSHA256 != ledgerPin.CurrentIndependentLedgerProofSHA256 {
		return zero, fail
	}
	currentRankRaw = bytes.Clone(currentRankRaw)
	currentDebtorRaw = bytes.Clone(currentDebtorRaw)
	if ownerModeDigestV3(currentRankRaw) != proof.OriginalRankSHA256 || ownerModeDigestV3(currentDebtorRaw) != proof.CurrentDebtorSHA256 {
		return zero, fail
	}
	var verified rnVerifiedStateV1
	if _, err := verifyRiskNativeIncidentLedgerStateV1(startRaw, entries, ledgerPin, &verified); err != nil {
		return zero, err
	}
	st := verified.state
	if st == nil || !st.completed || verified.start.Scope != proof.Scope || proof.DecisionMS < verified.lastDecision {
		return zero, fail
	}
	var rank RiskNativeRankV1
	var debtor RiskNativeLotV1
	if !rnDecodeV1(currentRankRaw, &rank, riskNativeDocV1) || !rnDecodeV1(currentDebtorRaw, &debtor, 8192) || debtor != st.debtor || rank.Scope != proof.Scope ||
		rank.RankSourceProofSHA256 != proof.VerifiedRankSourceProofSHA256 || !rnHead(proof.Scope, rank.Head, proof.DecisionMS) ||
		!rnHeadLineageV1(verified.priorHead.SourceSequence, verified.priorHead.SourceSHA256, rank.Head.SourceSequence, rank.Head.SourceSHA256) ||
		!rnHeadLineageV1(verified.priorHead.BookSequence, verified.priorHead.BookSHA256, rank.Head.BookSequence, rank.Head.BookSHA256) {
		return zero, fail
	}
	ranked, ok := rnRank(proof.Scope, st, rank.Head, rank, verified.start.CapNumerator, verified.start.CapDenominator)
	if !ok {
		return zero, fail
	}
	selected, ok := rnExecutionCursorV1(proof.Scope, st, rank, ranked, kind, proof.VerifiedExecutionExhaustionSHA256)
	if !ok || kind == "ADL" && selected == nil || kind == "RESERVE" && (selected != nil || st.deficit.Sign() <= 0) {
		return zero, fail
	}
	out := RiskNativeExecutionProposalV1{Kind: kind, Scope: proof.Scope, RankSHA256: proof.OriginalRankSHA256, IndependentRankProofSHA256: proof.IndependentRankProofSHA256, CurrentCheckpointProofSHA256: proof.CurrentCheckpointProofSHA256, CurrentDebtorProofSHA256: proof.CurrentDebtorProofSHA256, ExecutionExhaustionProofSHA256: proof.VerifiedExecutionExhaustionSHA256, PriorActualTradingDeficitRaw: st.deficit.String(), PriorRemainingQtyRaw: st.remaining}
	if selected != nil {
		out.SelectedLotID = selected.LotID
		out.SelectedLotVersion = selected.LotVersion
		out.QuantityRaw = selected.QuantityRaw
		out.ExecutionPriceRaw = selected.ExecutionPriceRaw
		out.PricePolicySHA256 = selected.PricePolicySHA256
		out.PriceProofSHA256 = selected.PriceProofSHA256
		out.PriceBoundsSHA256 = selected.PriceBoundsSHA256
		out.FeePolicySHA256 = selected.FeePolicySHA256
		out.EligibilityProofSHA256 = selected.EligibilityProofSHA256
	}
	return out, nil
}
