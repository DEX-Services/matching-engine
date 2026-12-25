package futuresv2wallet

import (
	"bytes"

	risk "github.com/dex/matching-engine/internal/futuresv2risk"
)

// The private matcher consumer uses actual original committed receipt
// evidence, never an anticipated fill, guessed custody balance or planner
// result. Every supplied pin must already be independently authenticated
// by the protected native/current proof source; no such source is created
// here. This is deliberately not an order or reserve execution authority.
type RiskNativeMatcherActualV7 struct {
	incident                 risk.Incident
	deficitRaw, unpaidFeeRaw string
	scope                    RiskNativeScopeV1
	valid                    bool
}

func (v RiskNativeMatcherActualV7) Incident() (risk.Incident, bool) {
	if !v.valid {
		return risk.Incident{}, false
	}
	x := v.incident
	x.Starts = append([]risk.StartLot{}, x.Starts...)
	x.Consumed = append([]risk.SettledADL{}, x.Consumed...)
	x.Losses = append([]risk.SettledLoss{}, x.Losses...)
	x.ReserveDraws = append([]risk.SettledReserve{}, x.ReserveDraws...)
	return x, true
}
func (v RiskNativeMatcherActualV7) ActualDeficit() (string, string, bool) {
	return v.deficitRaw, v.unpaidFeeRaw, v.valid
}

// VerifyRiskNativeMatcherActualV7 projects a complete verified native
// ledger into the existing matcher risk evaluator's receipt input. It
// derives no new balances and advances no state on an uncommitted proposal.
func VerifyRiskNativeMatcherActualV7(start []byte, entries []RiskNativeEffectInputV1, pin RiskNativeLedgerPinV1) (RiskNativeMatcherActualV7, error) {
	e, err := VerifyRiskNativeIncidentLedgerV1(start, entries, pin)
	if err != nil {
		return RiskNativeMatcherActualV7{}, err
	}
	return nativeRiskMatcherActualV7(e), nil
}
func nativeRiskMatcherActualV7(e RiskNativeIncidentExportV1) RiskNativeMatcherActualV7 {
	s := e.Scope
	v := risk.Incident{ID: s.IncidentID, Debtor: s.DebtorOwner, Symbol: s.Symbol, DebtorSide: s.DebtorSide, PolicySHA256: s.PolicySHA256, StartSHA256: e.StartSHA256, LedgerSHA256: e.LedgerSHA256, LiquidationCompletionSHA256: e.LiquidationCompletionSHA256, CapNumerator: e.CapNumerator, CapDenominator: e.CapDenominator, InitialQtyRaw: e.InitialQtyRaw, RemainingQtyRaw: e.RemainingQtyRaw, Starts: []risk.StartLot{}, Consumed: []risk.SettledADL{}, Losses: []risk.SettledLoss{}, ReserveDraws: []risk.SettledReserve{}}
	for _, x := range e.Starts {
		v.Starts = append(v.Starts, risk.StartLot{LotID: x.LotID, Owner: x.Owner, Side: x.Side, StartProofSHA256: x.StartProofSHA256, Version: x.Version, QtyRaw: x.QtyRaw})
	}
	for _, x := range e.Consumed {
		v.Consumed = append(v.Consumed, risk.SettledADL{EffectID: x.EffectID, ReceiptSHA256: x.ReceiptSHA256, LotID: x.LotID, Owner: x.Owner, QtyRaw: x.QtyRaw, TradingCoveredRaw: x.TradingCoveredRaw})
	}
	for _, x := range e.Losses {
		v.Losses = append(v.Losses, risk.SettledLoss{EffectID: x.EffectID, ReceiptSHA256: x.ReceiptSHA256, QtyRaw: x.QtyRaw, TradingDeficitRaw: x.TradingDeficitRaw, UnpaidFeeRaw: x.UnpaidFeeRaw})
	}
	for _, x := range e.ReserveDraws {
		v.ReserveDraws = append(v.ReserveDraws, risk.SettledReserve{EffectID: x.EffectID, ReceiptSHA256: x.ReceiptSHA256, ReserveRef: x.ReserveRef, TradingCoveredRaw: x.TradingCoveredRaw})
	}
	if r := e.Reserve; r != nil {
		v.ReserveRef, v.ReserveOwner, v.ReserveFundingEvidenceRef, v.ReserveCustodySHA256, v.ReserveApprovalSHA256, v.ReserveAvailableRaw, v.ReserveApprovedMaxRaw, v.ReserveRevision = r.Ref, r.OwnerID, r.FundingEvidenceRef, r.CustodySHA256, r.ApprovalSHA256, r.AvailableRaw, r.ApprovedMaxRaw, r.Version
	}
	return RiskNativeMatcherActualV7{incident: v, deficitRaw: e.TradingDeficitRaw, unpaidFeeRaw: e.UnpaidFeeRaw, scope: s, valid: true}
}

// ReviewRiskNativeMatcherProposalV7 uses the accepted original mark rank
// and independently proven execution-price cursor. The verified complete
// original ledger is the only quantity/cap/deficit source. A fresh proposal
// is never projected as a committed receipt. The caller must reobtain
// exact independently approved native evidence for each subsequent step.
func ReviewRiskNativeMatcherProposalV7(start []byte, entries []RiskNativeEffectInputV1, ledger RiskNativeLedgerPinV1, rankRaw, debtorRaw []byte, proof RiskNativeProposalPinV1, kind string, nowMS int64) (RiskNativeMatcherActualV7, RiskNativeExecutionProposalV1, error) {
	var z RiskNativeExecutionProposalV1
	if len(rankRaw) == 0 || len(rankRaw) > riskNativeDocV1 || len(debtorRaw) == 0 || len(debtorRaw) > 8192 || nowMS <= 0 || proof.DecisionMS > nowMS {
		return RiskNativeMatcherActualV7{}, z, ErrRiskNativeIncidentV1
	}
	rankRaw, debtorRaw = bytes.Clone(rankRaw), bytes.Clone(debtorRaw)
	var rank RiskNativeRankV1
	// The current time check is independent of the proof decision time:
	// a historically valid rank is not a fresh proposal.
	if !rnDecodeV1(rankRaw, &rank, riskNativeDocV1) || !rnHead(proof.Scope, rank.Head, nowMS) {
		return RiskNativeMatcherActualV7{}, z, ErrRiskNativeIncidentV1
	}
	// The shared verifier captures and checks the original ledger itself.
	// Capture once here so receipt projection and cursor consume the same
	// owned exact inputs. No caller may mutate while capture occurs.
	if len(start) == 0 || len(start) > riskNativeDocV1 || len(entries) > riskNativeEffectsV1 {
		return RiskNativeMatcherActualV7{}, z, ErrRiskNativeIncidentV1
	}
	total := int64(len(start))
	for _, x := range entries {
		if len(x.OriginalReceipt) == 0 || len(x.OriginalReceipt) > 32768 || len(x.NativeFacts) == 0 || len(x.NativeFacts) > 65536 || len(x.CurrentRank) > riskNativeDocV1 {
			return RiskNativeMatcherActualV7{}, z, ErrRiskNativeIncidentV1
		}
		total += int64(len(x.OriginalReceipt) + len(x.NativeFacts) + len(x.CurrentRank))
		if total > 64<<20 {
			return RiskNativeMatcherActualV7{}, z, ErrRiskNativeIncidentV1
		}
	}
	start = bytes.Clone(start)
	owned := make([]RiskNativeEffectInputV1, len(entries))
	for j, x := range entries {
		owned[j] = RiskNativeEffectInputV1{OriginalReceipt: bytes.Clone(x.OriginalReceipt), NativeFacts: bytes.Clone(x.NativeFacts), CurrentRank: bytes.Clone(x.CurrentRank), Pin: x.Pin}
	}
	actual, err := VerifyRiskNativeMatcherActualV7(start, owned, ledger)
	if err != nil {
		return RiskNativeMatcherActualV7{}, z, err
	}
	p, err := VerifyRiskNativeExecutionProposalV1(start, owned, ledger, rankRaw, debtorRaw, proof, kind)
	if err != nil {
		return actual, z, err
	}
	if p.Scope != actual.scope || p.PriorRemainingQtyRaw != actual.incident.RemainingQtyRaw || p.PriorActualTradingDeficitRaw != actual.deficitRaw {
		return actual, z, ErrRiskNativeIncidentV1
	}
	return actual, p, nil
}
