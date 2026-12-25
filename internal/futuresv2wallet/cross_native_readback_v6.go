package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"math"
)

// Exact current SQL read_atomic_cross_v1_current returns these two distinct
// original byte strings under the checkpoint reader role. These checks are
// correlation only, not an implementation of that role or independent
// signature authority. The witness pin must be independently verified by
// the protected source role; no digest computed here asserts authority.
const (
	CrossNativeReservePurposeV6          = "RESERVE"
	CrossNativeCancelPurposeV6           = "CANCEL"
	CrossNativeHistoricalCancelPurposeV6 = "HISTORICAL_RELEASE_CANCEL"
)

type crossNativeRosterV6 struct {
	Version                             int
	Scope                               json.RawMessage
	CustodySHA256, CompleteRosterSHA256 string
	Revision                            int64
	TotalRaw, HeldRaw                   string
	Orders, Lots, FundingHolds          []json.RawMessage
}
type crossNativeHeadV6 struct {
	Symbol, WriterID, LeaseSHA256, SourceSHA256, BookSHA256 string
	WriterGeneration, SourceSequence, BookSequence          int64
}
type CrossNativeReadbackV6 struct{ RosterBytes, HeadBytes []byte }

// Independently pinned witness verified against actual complete roster and
// ordered stock-nine raw heads. Native V6 reservations are RESERVED_ONLY;
// this type does not expose a matchable Book, custody change or checkpoint ACK.
type CrossNativeVerifiedReadbackV6 struct {
	w       CrossCustodyWitnessV1
	equity  CrossEquityV1
	purpose string
	valid   bool
}

func (v CrossNativeVerifiedReadbackV6) Witness() (CrossCustodyWitnessV1, bool) {
	if !v.valid {
		return CrossCustodyWitnessV1{}, false
	}
	w := v.w
	w.Sources = append([]CrossSymbolHeadV1{}, w.Sources...)
	w.Orders = append([]CrossOrderHoldV1{}, w.Orders...)
	w.Lots = append([]CrossLotHoldV1{}, w.Lots...)
	w.FundingHolds = append([]CrossFundingHoldV1{}, w.FundingHolds...)
	return w, true
}
func (v CrossNativeVerifiedReadbackV6) ReserveEquity() (CrossEquityV1, bool) {
	return v.equity, v.valid && v.purpose == CrossNativeReservePurposeV6
}
func crossNativeHeadProjectionV6(h CrossSymbolHeadV1) crossNativeHeadV6 {
	return crossNativeHeadV6{Symbol: h.Symbol, WriterID: h.WriterID, LeaseSHA256: h.LeaseSHA256, SourceSHA256: h.SourceSHA256, BookSHA256: h.BookSHA256, WriterGeneration: h.WriterGeneration, SourceSequence: h.SourceSequence, BookSequence: h.BookSequence}
}
func correlateCrossNativeReadbackV6(raw CrossNativeReadbackV6, w CrossCustodyWitnessV1, target, purpose string) bool {
	var r crossNativeRosterV6
	if len(raw.RosterBytes) == 0 || len(raw.RosterBytes) > crossBytesV1 || len(raw.HeadBytes) == 0 || len(raw.HeadBytes) > 65536 || !ownerModeReadObjectV3(raw.RosterBytes, &r, "Version", "Scope", "CustodySHA256", "CompleteRosterSHA256", "Revision", "TotalRaw", "HeldRaw", "Orders", "Lots", "FundingHolds") || r.Version != 1 || r.CustodySHA256 != w.CustodySHA256 || r.CompleteRosterSHA256 != w.CompleteRosterSHA256 || r.Revision != w.Revision || r.TotalRaw != w.TotalRaw || r.HeldRaw != w.HeldRaw || r.Orders == nil || r.Lots == nil || r.FundingHolds == nil || len(r.Orders) != len(w.Orders) || len(r.Lots) != len(w.Lots) || len(r.FundingHolds) != len(w.FundingHolds) {
		return false
	}
	var sc CrossScopeV1
	if !ownerModeReadObjectV3(r.Scope, &sc, "ReleaseRef", "Lane", "Asset", "OwnerID", "CustodyRef", "FundingEvidenceRef", "FundingEvidenceSHA256", "CustodySourceSHA256", "ReleaseEpoch") || sc != w.Scope {
		return false
	}
	for j, raw := range r.Orders {
		var o CrossOrderHoldV1
		if !ownerModeReadObjectV3(raw, &o, "OrderID", "Symbol", "Side", "Mode", "PolicyRef", "PolicySHA256", "FeeTermsSHA256", "Version", "RemainingRaw", "CeilingRaw", "Leverage", "RiskRaw", "PositionFeeRaw", "OpeningFeeRaw") || o != w.Orders[j] {
			return false
		}
	}
	for j, raw := range r.Lots {
		var l CrossLotHoldV1
		if !ownerModeReadObjectV3(raw, &l, "LotID", "OriginOrderID", "Symbol", "Side", "Mode", "PolicyRef", "PolicySHA256", "LotSHA256", "Version", "QtyRaw", "RiskRaw", "PositionFeeRaw", "EntryNotionalRaw") || l != w.Lots[j] {
			return false
		}
	}
	for j, raw := range r.FundingHolds {
		var f CrossFundingHoldV1
		if !ownerModeReadObjectV3(raw, &f, "Ref", "EvidenceSHA256", "Version", "AmountRaw") || f != w.FundingHolds[j] {
			return false
		}
	}
	var hs []json.RawMessage
	if json.Unmarshal(raw.HeadBytes, &hs) != nil || len(hs) != 9 || len(hs) != len(w.Sources) {
		return false
	}
	required := map[string]bool{target: true}
	for _, l := range w.Lots {
		if l.Mode == "CROSS" {
			required[l.Symbol] = true
		}
	}
	found := false
	for j, b := range hs {
		var h crossNativeHeadV6
		if !ownerModeReadObjectV3(b, &h, "Symbol", "WriterID", "WriterGeneration", "LeaseSHA256", "SourceSequence", "BookSequence", "SourceSHA256", "BookSHA256") || h != crossNativeHeadProjectionV6(w.Sources[j]) {
			return false
		}
		if h.Symbol == target {
			found = true
		}
		mark := w.Sources[j]
		needs := purpose == CrossNativeReservePurposeV6 && required[h.Symbol]
		if needs != (mark.MarkProofSHA256 != "" && mark.PriceRaw > 0) {
			return false
		}
	}
	// Exact original JSONB read uses native ordering. The signed witness pin
	// compares the complete roster digest, all values and every head, never
	// re-serializes native JSON into a purported PostgreSQL digest.
	return found
}

// Expected target from the independently verified witness only, not a
// native read or admission. A protected reader uses it solely to correlate
// its own scope/lease before the actual complete roster and heads read.
func CrossNativeExpectedTargetV6(witness []byte, pin CrossWitnessPinV1, target, purpose string, nowMS int64) (CrossSymbolHeadV1, int64, error) {
	var z CrossSymbolHeadV1
	if len(witness) == 0 || len(witness) > crossBytesV1 || pin.Scope.Lane != "STOCK_NINE" || !ownerModeStockV3(target) {
		return z, 0, ErrCrossCustodyV1
	}
	market, releaseOnly := false, false
	switch purpose {
	case CrossNativeReservePurposeV6:
		market = true
	case CrossNativeCancelPurposeV6:
	case CrossNativeHistoricalCancelPurposeV6:
		releaseOnly = true
	default:
		return z, 0, ErrCrossCustodyV1
	}
	w, _, e := verifyCrossCustodyWitnessV1(witness, pin, nowMS, market, releaseOnly)
	if e != nil {
		return z, 0, e
	}
	required := map[string]bool{target: true}
	for _, l := range w.Lots {
		if l.Mode == "CROSS" {
			required[l.Symbol] = true
		}
	}
	found := false
	for _, h := range w.Sources {
		if (market && required[h.Symbol]) != (h.MarkProofSHA256 != "" && h.PriceRaw > 0) {
			return z, 0, ErrCrossCustodyV1
		}
		if h.Symbol == target {
			z = h
			found = true
		}
	}
	if !found {
		return CrossSymbolHeadV1{}, 0, ErrCrossCustodyV1
	}
	return z, min(w.ExpiresMS, pin.ExpiresMS), nil
}

// Source-only check against independently verified exact witness pin. The
// caller must supply the actual protected role-read bytes and actual pin;
// no local signature generation, grant, native role, mutation or ACK.
func VerifyCrossNativeCurrentReadbackV6(raw CrossNativeReadbackV6, witness []byte, pin CrossWitnessPinV1, target, purpose string, nowMS int64) (CrossNativeVerifiedReadbackV6, error) {
	var z CrossNativeVerifiedReadbackV6
	if len(raw.RosterBytes) == 0 || len(raw.RosterBytes) > crossBytesV1 || len(raw.HeadBytes) == 0 || len(raw.HeadBytes) > 65536 || len(witness) == 0 || len(witness) > crossBytesV1 || pin.Scope.Lane != "STOCK_NINE" || !ownerModeStockV3(target) {
		return z, ErrCrossCustodyV1
	}
	market, releaseOnly := false, false
	switch purpose {
	case CrossNativeReservePurposeV6:
		market = true
	case CrossNativeCancelPurposeV6:
	case CrossNativeHistoricalCancelPurposeV6:
		releaseOnly = true
	default:
		return z, ErrCrossCustodyV1
	}
	raw = CrossNativeReadbackV6{bytes.Clone(raw.RosterBytes), bytes.Clone(raw.HeadBytes)}
	witness = bytes.Clone(witness)
	w, eq, e := verifyCrossCustodyWitnessV1(witness, pin, nowMS, market, releaseOnly)
	if e != nil || !correlateCrossNativeReadbackV6(raw, w, target, purpose) {
		return z, ErrCrossCustodyV1
	}
	return CrossNativeVerifiedReadbackV6{w, eq, purpose, true}, nil
}

// Exact five native columns from read_atomic_cross_v1_original (pending
// additionally supplies the original plan). It does not assert post state is
// current. Only actual fresh independently verified before/after witness
// inputs and exact readback can prove this scoped transition. Never ACK a
// checkpoint, adopt old source, reserve twice or synthesize a Book.
type CrossNativeOriginalReadbackV6 struct{ OriginalBytes, BeforeRoster, AfterRoster, BeforeHeads, AfterHeads []byte }

func VerifyCrossNativeReserveCancelReadbackV6(plan, terms, beforeWitness, afterWitness []byte, raw CrossNativeOriginalReadbackV6, pin CrossTransitionPinV1, beforePin, afterPin CrossWitnessPinV1, nowMS int64) error {
	if len(plan) == 0 || len(plan) > 16384 || len(terms) > 8192 || len(raw.OriginalBytes) == 0 || len(raw.OriginalBytes) > 16384 || len(raw.BeforeRoster) == 0 || len(raw.BeforeRoster) > crossBytesV1 || len(raw.AfterRoster) == 0 || len(raw.AfterRoster) > crossBytesV1 || len(raw.BeforeHeads) == 0 || len(raw.BeforeHeads) > 65536 || len(raw.AfterHeads) == 0 || len(raw.AfterHeads) > 65536 || len(beforeWitness) == 0 || len(beforeWitness) > crossBytesV1 || len(afterWitness) == 0 || len(afterWitness) > crossBytesV1 {
		return ErrCrossCustodyV1
	}
	plan, terms, beforeWitness, afterWitness = bytes.Clone(plan), bytes.Clone(terms), bytes.Clone(beforeWitness), bytes.Clone(afterWitness)
	raw = CrossNativeOriginalReadbackV6{bytes.Clone(raw.OriginalBytes), bytes.Clone(raw.BeforeRoster), bytes.Clone(raw.AfterRoster), bytes.Clone(raw.BeforeHeads), bytes.Clone(raw.AfterHeads)}
	if pin.HistoricalRelease != nil {
		h := *pin.HistoricalRelease
		pin.HistoricalRelease = &h
	}
	if e := ValidateCrossReserveCancelV1(plan, terms, beforeWitness, afterWitness, raw.OriginalBytes, pin, beforePin, afterPin, nowMS); e != nil {
		return e
	}
	var p CrossReserveCancelPlanV1
	if json.Unmarshal(plan, &p) != nil || p.Scope.Lane != "STOCK_NINE" {
		return ErrCrossCustodyV1
	}
	purpose := p.Kind
	if p.Version == 2 {
		purpose = CrossNativeHistoricalCancelPurposeV6
	}
	a, e := VerifyCrossNativeCurrentReadbackV6(CrossNativeReadbackV6{raw.BeforeRoster, raw.BeforeHeads}, beforeWitness, beforePin, p.Symbol, purpose, nowMS)
	if e != nil {
		return e
	}
	b, e := VerifyCrossNativeCurrentReadbackV6(CrossNativeReadbackV6{raw.AfterRoster, raw.AfterHeads}, afterWitness, afterPin, p.Symbol, purpose, nowMS)
	if e != nil {
		return e
	}
	// Actual native execute updates every source seq exactly by one and the
	// target logical Book exactly by one; unrelated Book remains bit-identical.
	if a.w.Scope != b.w.Scope {
		return ErrCrossCustodyV1
	}
	for j, x := range a.w.Sources {
		y := b.w.Sources[j]
		if x.SourceSequence == math.MaxInt64 || y.SourceSequence != x.SourceSequence+1 {
			return ErrCrossCustodyV1
		}
		if x.Symbol == p.Symbol {
			if x.BookSequence == math.MaxInt64 || y.BookSequence != x.BookSequence+1 {
				return ErrCrossCustodyV1
			}
		} else if y.BookSequence != x.BookSequence || y.BookSHA256 != x.BookSHA256 {
			return ErrCrossCustodyV1
		}
	}
	return nil
}
