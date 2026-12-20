// Package isolatedlab models a candidate reworking of isolated Futures accounting.
// It is deliberately separate from service startup, live order intake, and live wallets.
package isolatedlab

import (
	"errors"
	"math"
	"math/big"
	"strings"
)

// Amounts, quantity, and price use 1e8 atoms; rates are fractions in 1e8 units.
// Take/return amounts are never stored as float64. Production wallet precision
// and asset-unit mappings are not implied by this lab convention.
const Scale int64 = 100_000_000

type Side string

const (
	Long  Side = "LONG"
	Short Side = "SHORT"
)

type FeeBasis string

const (
	EntryNotional FeeBasis = "entry-notional"
	CloseNotional FeeBasis = "close-notional"
)

// Schedule is prepared from an authoritative market and account discount.
// Effective values are frozen in an accepted lab ticket. It must never be
// accepted from an untrusted order payload.
type Schedule struct {
	Version               string
	MakerRate, TakerRate  int64
	BankruptcyFeeRate     int64
	ReserveRate           int64
	LiquidationFeeRate    int64
	LiquidationFeeBasis   FeeBasis
	MaintenanceMarginRate int64
}

// MakeSchedule discounts exactly once. No ordinary liquidation basis is
// inferred from bankruptcy; lab callers must provide an explicit basis.
// If close notional is selected, ReserveRate may require additional headroom;
// an insufficient reserve blocks settlement, never charges a second fee.
func MakeSchedule(version string, maker, taker, bankruptcy, reserve, ordinary, maintenance, discount int64, basis FeeBasis) (Schedule, error) {
	for _, r := range []int64{maker, taker, bankruptcy, reserve, ordinary, discount} {
		if r < 0 || r > Scale {
			return Schedule{}, errors.New("invalid fee or discount rate")
		}
	}
	if strings.TrimSpace(version) == "" || maintenance <= 0 || maintenance >= Scale ||
		(basis != EntryNotional && basis != CloseNotional) || reserve < bankruptcy || reserve < ordinary {
		return Schedule{}, errors.New("invalid or incomplete fee policy")
	}
	if maker >= Scale || taker >= Scale || bankruptcy >= Scale || reserve >= Scale || ordinary >= Scale {
		return Schedule{}, errors.New("fee rates must be below 100 percent")
	}
	effective := func(r int64) int64 { x, _ := mulDiv(r, Scale-discount, Scale, false); return x }
	return Schedule{version, effective(maker), effective(taker), effective(bankruptcy), effective(reserve), effective(ordinary), basis, maintenance}, nil
}

type Ticket struct {
	Side                   Side
	Leverage, Qty, QtyStep int64
	// Limit sets the execution direction; Ceiling is a hard max notional
	// per unit for BOTH sides. Short sale price improvement without a
	// bounded ceiling is deliberately not supported by this lab.
	Limit, Ceiling    int64
	Isolated, Enabled bool
}

type Components struct {
	RiskMargin, OpeningFee, ForcedReserve int64
}

func (c Components) Total() (int64, error) { return add(c.RiskMargin, c.OpeningFee, c.ForcedReserve) }

func (s Schedule) validate() error {
	_, err := MakeSchedule(s.Version, s.MakerRate, s.TakerRate, s.BankruptcyFeeRate,
		s.ReserveRate, s.LiquidationFeeRate, s.MaintenanceMarginRate, 0, s.LiquidationFeeBasis)
	return err
}

func (o Ticket) validate(s Schedule) error {
	if !o.Enabled || !o.Isolated || o.Side != Long && o.Side != Short {
		return errors.New("fee lock lab is disabled or not isolated")
	}
	if o.Leverage < 1 || o.Qty <= 0 || o.QtyStep <= 0 || o.Qty%o.QtyStep != 0 ||
		o.Limit <= 0 || o.Ceiling <= 0 || (o.Side == Long && o.Ceiling != o.Limit) ||
		(o.Side == Short && o.Ceiling < o.Limit) {
		return errors.New("invalid bounded limit ticket")
	}
	if s.MaintenanceMarginRate > (Scale-1)/o.Leverage {
		return errors.New("risk margin would be at or below maintenance at entry")
	}
	return s.validate()
}

func openingBudget(o Ticket, s Schedule, cumulativeNotional, cumulativeMaker, cumulativeTaker, qRemaining int64) (Components, error) {
	rest, err := mulDiv(o.Ceiling, qRemaining, Scale, false)
	if err != nil {
		return Components{}, err
	}
	holdNotional, err := add(cumulativeNotional, rest)
	if err != nil {
		return Components{}, err
	}
	margin, err := mulDiv(holdNotional, 1, o.Leverage, true)
	if err != nil {
		return Components{}, err
	}
	reserve, err := mulDiv(holdNotional, s.ReserveRate, Scale, true)
	if err != nil {
		return Components{}, err
	}
	fee, err := weightedFee(cumulativeMaker, s.MakerRate, cumulativeTaker, s.TakerRate, rest, max(s.MakerRate, s.TakerRate))
	if err != nil {
		return Components{}, err
	}
	c := Components{margin, fee, reserve}
	_, err = c.Total()
	return c, err
}

// MaxAffordable fits risk margin, normal opening fee and forced-close reserve in
// the same available wallet budget. Qty in the request is the caller's protocol
// maximum; the quote rounds down to an admissible quantity step.
func MaxAffordable(o Ticket, s Schedule, available int64) (Ticket, Components, error) {
	if err := o.validate(s); err != nil {
		return Ticket{}, Components{}, err
	}
	if available <= 0 {
		return Ticket{}, Components{}, errors.New("positive budget required")
	}
	lo, hi := int64(0), o.Qty/o.QtyStep
	for lo < hi {
		mid := lo + (hi-lo)/2 + 1
		c, err := openingBudget(o, s, 0, 0, 0, mid*o.QtyStep)
		total, e := c.Total()
		if err != nil || e != nil || total > available {
			hi = mid - 1
		} else {
			lo = mid
		}
	}
	if lo == 0 {
		return Ticket{}, Components{}, errors.New("no affordable order size")
	}
	o.Qty = lo * o.QtyStep
	if n, err := mulDiv(o.Ceiling, o.Qty, Scale, false); err != nil || n <= 0 {
		return Ticket{}, Components{}, errors.New("zero quote notional")
	}
	c, err := openingBudget(o, s, 0, 0, 0, o.Qty)
	return o, c, err
}

type OrderHold struct {
	Ticket                                     Ticket
	Schedule                                   Schedule
	ID                                         string
	RemainingQty, MakerNotional, TakerNotional int64
	Committed, Remaining                       Components
	NextSequence                               int64
	Canceled                                   bool
}

func NewHold(id string, o Ticket, s Schedule, available int64) (OrderHold, error) {
	if strings.TrimSpace(id) == "" {
		return OrderHold{}, errors.New("stable ticket ID is required")
	}
	sized, c, err := MaxAffordable(o, s, available)
	if err != nil {
		return OrderHold{}, err
	}
	if sized.Qty != o.Qty {
		return OrderHold{}, errors.New("fixed-quantity ticket exceeds quote budget")
	}
	return OrderHold{Ticket: o, Schedule: s, ID: id, RemainingQty: o.Qty, Remaining: c, NextSequence: 1}, nil
}

type OpenLot struct {
	Qty, EntryNotional, RiskMargin, ForcedReserve int64
}

type Opening struct {
	Hold                 OrderHold
	Lot                  OpenLot
	OpeningFee, Released int64
}

// Fill prices must have passed matching constraints, and are independently
// rechecked here. Sequence is journal-owned, not client-controlled. A durable
// event store must guard the transition/replay before moving any balance.
func Fill(o OrderHold, sequence, qty, price int64, maker bool) (Opening, error) {
	if o.Canceled || sequence != o.NextSequence || sequence == math.MaxInt64 ||
		qty <= 0 || qty > o.RemainingQty || o.Ticket.QtyStep <= 0 || qty%o.Ticket.QtyStep != 0 ||
		price <= 0 || price > o.Ticket.Ceiling || (o.Ticket.Side == Short && price < o.Ticket.Limit) {
		return Opening{}, errors.New("stale, out-of-order, or out-of-bound opening fill")
	}
	n, err := mulDiv(price, qty, Scale, false)
	if err != nil || n <= 0 {
		return Opening{}, errors.New("invalid fill notional")
	}
	mn, tn := o.MakerNotional, o.TakerNotional
	if maker {
		mn, err = add(mn, n)
	} else {
		tn, err = add(tn, n)
	}
	if err != nil {
		return Opening{}, err
	}
	entry, err := add(mn, tn)
	if err != nil {
		return Opening{}, err
	}
	done, err := openingBudget(o.Ticket, o.Schedule, entry, mn, tn, 0)
	if err != nil {
		return Opening{}, err
	}
	left, err := openingBudget(o.Ticket, o.Schedule, entry, mn, tn, o.RemainingQty-qty)
	if err != nil {
		return Opening{}, err
	}
	used := Components{done.RiskMargin - o.Committed.RiskMargin, done.OpeningFee - o.Committed.OpeningFee, done.ForcedReserve - o.Committed.ForcedReserve}
	if used.RiskMargin <= 0 || used.OpeningFee < 0 || used.ForcedReserve < 0 {
		return Opening{}, errors.New("fill too small for exact collateral allocation")
	}
	residual := Components{left.RiskMargin - done.RiskMargin, left.OpeningFee - done.OpeningFee, left.ForcedReserve - done.ForcedReserve}
	if residual.RiskMargin < 0 || residual.OpeningFee < 0 || residual.ForcedReserve < 0 {
		return Opening{}, errors.New("negative residual hold")
	}
	before, err := o.Remaining.Total()
	if err != nil {
		return Opening{}, err
	}
	u, err := used.Total()
	if err != nil {
		return Opening{}, err
	}
	r, err := residual.Total()
	if err != nil || u > before || r > before-u {
		return Opening{}, errors.New("fill violates held wallet budget")
	}
	o.RemainingQty -= qty
	o.MakerNotional = mn
	o.TakerNotional = tn
	o.Committed = done
	o.Remaining = residual
	o.NextSequence++
	return Opening{Hold: o, Lot: OpenLot{qty, n, used.RiskMargin, used.ForcedReserve}, OpeningFee: used.OpeningFee, Released: before - u - r}, nil
}

func Cancel(o OrderHold) (OrderHold, int64, error) {
	if o.Canceled || o.RemainingQty <= 0 {
		return OrderHold{}, 0, errors.New("no open remainder to cancel")
	}
	released, err := o.Remaining.Total()
	if err != nil {
		return OrderHold{}, 0, err
	}
	o.Canceled = true
	o.RemainingQty = 0
	o.Remaining = Components{}
	return o, released, nil
}

type CloseKind string

const (
	Ordinary      CloseKind = "ordinary"
	Liquidation   CloseKind = "liquidation"
	BankruptcyADL CloseKind = "bankruptcy-adl"
)

type ClosePlan struct {
	Kind                                                    CloseKind
	Remaining, Closed                                       OpenLot
	Qty, ExecutedNotional, PnL, RiskEquity                  int64
	TradingDeficit, OrdinaryFee, ForcedFee, ReserveReleased int64
	OrdinaryFeeFromFree                                     int64
	// EligiblePlannedCredit is not a wallet mutation and is not final until
	// all incident deficits are funded and the durable transition commits.
	EligiblePlannedCredit int64
}

func (l OpenLot) validate() error {
	if l.Qty <= 0 || l.EntryNotional <= 0 || l.RiskMargin <= 0 || l.ForcedReserve < 0 {
		return errors.New("bad collateral lot")
	}
	return nil
}

func slice(o OpenLot, qty int64) (OpenLot, OpenLot, error) {
	if err := o.validate(); err != nil {
		return OpenLot{}, OpenLot{}, err
	}
	if qty <= 0 || qty > o.Qty {
		return OpenLot{}, OpenLot{}, errors.New("invalid position reduction quantity")
	}
	if qty == o.Qty {
		return o, OpenLot{}, nil
	}
	n, e := mulDiv(o.EntryNotional, qty, o.Qty, false)
	if e != nil {
		return OpenLot{}, OpenLot{}, e
	}
	m, e := mulDiv(o.RiskMargin, qty, o.Qty, false)
	if e != nil {
		return OpenLot{}, OpenLot{}, e
	}
	r, e := mulDiv(o.ForcedReserve, qty, o.Qty, false)
	if e != nil {
		return OpenLot{}, OpenLot{}, e
	}
	if n <= 0 || m <= 0 || o.EntryNotional <= n || o.RiskMargin <= m {
		return OpenLot{}, OpenLot{}, errors.New("position reduction granularity too small")
	}
	return OpenLot{qty, n, m, r}, OpenLot{o.Qty - qty, o.EntryNotional - n, o.RiskMargin - m, o.ForcedReserve - r}, nil
}

func equityAt(margin, entry, notional int64, side Side) (equity, pnl int64, err error) {
	if side == Long {
		pnl = notional - entry
	} else if side == Short {
		pnl = entry - notional
	} else {
		return 0, 0, errors.New("invalid side")
	}
	if pnl >= 0 {
		equity, err = add(margin, pnl)
		return
	}
	return margin + pnl, pnl, nil
}

func RiskAt(l OpenLot, s Schedule, side Side, markPrice int64) (liquidatable, bankrupt bool, err error) {
	if err = l.validate(); err != nil {
		return
	}
	if err = s.validate(); err != nil {
		return
	}
	n, e := mulDiv(markPrice, l.Qty, Scale, false)
	if e != nil || n <= 0 {
		return false, false, errors.New("invalid mark")
	}
	m, e := mulDiv(n, s.MaintenanceMarginRate, Scale, true)
	if e != nil {
		return false, false, e
	}
	eq, _, e := equityAt(l.RiskMargin, l.EntryNotional, n, side)
	if e != nil {
		return false, false, e
	}
	return eq <= m, eq <= 0, nil
}

// BankruptcyPrice uses loss-bearing margin only; reserve, wallet free cash,
// normal trading fee, and maintenance margin are excluded.
func BankruptcyPrice(l OpenLot, side Side) (int64, error) {
	if err := l.validate(); err != nil {
		return 0, err
	}
	n := int64(0)
	switch side {
	case Long:
		n = max(0, l.EntryNotional-l.RiskMargin)
	case Short:
		var e error
		n, e = add(l.EntryNotional, l.RiskMargin)
		if e != nil {
			return 0, e
		}
	default:
		return 0, errors.New("invalid side")
	}
	// Round toward nonnegative equity; a coarser actual price tick is a
	// separate execution bound, not guaranteed by this quote.
	return mulDiv(n, Scale, l.Qty, side == Long)
}

// PlanClose allocates the original executed entry notional to the quantity,
// books exactly ONE forced fee or an ordinary fee, and returns any remaining
// reserve. Caller must guard stage, eligible participants, and durable effects.
func PlanClose(l OpenLot, s Schedule, side Side, kind CloseKind, qty, price int64, maker bool) (ClosePlan, error) {
	if err := s.validate(); err != nil {
		return ClosePlan{}, err
	}
	part, left, err := slice(l, qty)
	if err != nil {
		return ClosePlan{}, err
	}
	n, err := mulDiv(price, qty, Scale, false)
	if err != nil || n <= 0 {
		return ClosePlan{}, errors.New("invalid close notional")
	}
	eq, pnl, err := equityAt(part.RiskMargin, part.EntryNotional, n, side)
	if err != nil {
		return ClosePlan{}, err
	}
	p := ClosePlan{Kind: kind, Remaining: left, Closed: part, Qty: qty, ExecutedNotional: n, PnL: pnl, RiskEquity: eq, TradingDeficit: max(0, -eq)}
	switch kind {
	case Ordinary:
		rate := s.TakerRate
		if maker {
			rate = s.MakerRate
		}
		p.OrdinaryFee, err = mulDiv(n, rate, Scale, true)
	case Liquidation:
		basis := part.EntryNotional
		if s.LiquidationFeeBasis == CloseNotional {
			basis = n
		}
		p.ForcedFee, err = mulDiv(basis, s.LiquidationFeeRate, Scale, false)
	case BankruptcyADL:
		p.ForcedFee, err = mulDiv(part.EntryNotional, s.BankruptcyFeeRate, Scale, false)
	default:
		return ClosePlan{}, errors.New("invalid close event kind")
	}
	if err != nil {
		return ClosePlan{}, err
	}
	if p.ForcedFee > part.ForcedReserve {
		return ClosePlan{}, errors.New("forced fee exceeds dedicated reserve")
	}
	p.ReserveReleased = part.ForcedReserve - p.ForcedFee
	if kind == Ordinary && p.TradingDeficit != 0 {
		return ClosePlan{}, errors.New("ordinary close lacks funded trading equity")
	}
	fromEquity := min(p.OrdinaryFee, max(0, eq))
	p.OrdinaryFeeFromFree = p.OrdinaryFee - fromEquity
	credit, err := add(max(0, eq)-fromEquity, p.ReserveReleased)
	if err != nil {
		return ClosePlan{}, err
	}
	p.EligiblePlannedCredit = credit
	return p, nil
}

func weightedFee(a, ar, b, br, c, cr int64) (int64, error) {
	n := new(big.Int)
	for _, p := range [][2]int64{{a, ar}, {b, br}, {c, cr}} {
		if p[0] < 0 || p[1] < 0 {
			return 0, errors.New("negative opening fee inputs")
		}
		n.Add(n, new(big.Int).Mul(big.NewInt(p[0]), big.NewInt(p[1])))
	}
	return divide(n, Scale, true)
}
func mulDiv(a, b, den int64, ceil bool) (int64, error) {
	if a < 0 || b < 0 {
		return 0, errors.New("nonnegative multiplication inputs are required")
	}
	return divide(new(big.Int).Mul(big.NewInt(a), big.NewInt(b)), den, ceil)
}
func divide(n *big.Int, den int64, ceil bool) (int64, error) {
	if den <= 0 {
		return 0, errors.New("denominator must be positive")
	}
	d := big.NewInt(den)
	r := new(big.Int)
	q, _ := new(big.Int).QuoRem(n, d, r)
	if ceil && r.Sign() != 0 {
		q.Add(q, big.NewInt(1))
	}
	if !q.IsInt64() {
		return 0, errors.New("amount overflow")
	}
	return q.Int64(), nil
}
func add(ns ...int64) (int64, error) {
	var total int64
	for _, n := range ns {
		if n < 0 || n > math.MaxInt64-total {
			return 0, errors.New("invalid or overflowing amount")
		}
		total += n
	}
	return total, nil
}
