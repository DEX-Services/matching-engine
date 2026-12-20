package isolatedlab

import (
	"fmt"
	"math"
	"math/rand"
	"testing"
)

func policy(t *testing.T, opener, discount int64) Schedule {
	t.Helper()
	s, e := MakeSchedule("lab-feelock-v1", opener, opener, 2_000_000, 2_000_000, 2_000_000, 500_000, discount, EntryNotional)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func fullTicket(side Side, lev int64) Ticket {
	return Ticket{Side: side, Leverage: lev, Qty: 1000 * Scale, QtyStep: 100_000, Limit: 100 * Scale, Ceiling: 100 * Scale, Isolated: true, Enabled: true}
}
func mustTotal(t *testing.T, c Components) int64 {
	t.Helper()
	n, e := c.Total()
	if e != nil {
		t.Fatal(e)
	}
	return n
}

func TestMaxWallet100At10x(t *testing.T) {
	for _, tt := range []struct {
		name               string
		fee, discount, qty int64
	}{{"standard 0.045 percent", 45000, 0, 830200000}, {"half tier", 45000, 50000000, 907200000}, {"one percent example", 1_000_000, 0, 769200000}} {
		t.Run(tt.name, func(t *testing.T) {
			s := policy(t, tt.fee, tt.discount)
			q, c, e := MaxAffordable(fullTicket(Long, 10), s, 100*Scale)
			if e != nil {
				t.Fatal(e)
			}
			if q.Qty != tt.qty {
				t.Fatalf("qty %d want %d", q.Qty, tt.qty)
			}
			total := mustTotal(t, c)
			if total > 100*Scale || c.RiskMargin*10 != q.Ceiling*q.Qty/Scale {
				t.Fatalf("violates budget or levered reserve denominator: %+v", c)
			}
			next := q
			next.Qty += next.QtyStep
			if _, e := NewHold("too-large", next, s, 100*Scale); e == nil {
				t.Fatal("affordable result was not maximal")
			}
			if s.BankruptcyFeeRate != 2_000_000*(Scale-tt.discount)/Scale {
				t.Fatal("discount not applied exactly once")
			}
		})
	}
}

func TestOrderFillPartialBetterPriceAndCancellation(t *testing.T) {
	s := policy(t, 45000, 0)
	s.MakerRate = 15000
	q, initial, e := MaxAffordable(fullTicket(Long, 10), s, 100*Scale)
	if e != nil {
		t.Fatal(e)
	}
	o, e := NewHold("order-a", q, s, 100*Scale)
	if e != nil {
		t.Fatal(e)
	}
	a, e := Fill(o, 1, 3*Scale, 99*Scale, true)
	if e != nil {
		t.Fatal(e)
	}
	if a.Lot.EntryNotional != 297*Scale || a.OpeningFee != 4_455_000 || a.Lot.RiskMargin != 29_700_000_00 || a.Lot.ForcedReserve != 594_000_000 || a.Released <= 0 {
		t.Fatalf("wrong partial economics %+v", a)
	}
	if _, e := Fill(a.Hold, 1, Scale, 99*Scale, true); e == nil {
		t.Fatal("duplicate fill sequence")
	}
	b, e := Fill(a.Hold, 2, 2*Scale, 98*Scale, false)
	if e != nil {
		t.Fatal(e)
	}
	closed, released, e := Cancel(b.Hold)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = Cancel(closed); e == nil {
		t.Fatal("duplicate cancel")
	}
	paid := a.OpeningFee + b.OpeningFee
	collateral := a.Lot.RiskMargin + a.Lot.ForcedReserve + b.Lot.RiskMargin + b.Lot.ForcedReserve
	if mustTotal(t, initial) != paid+collateral+a.Released+b.Released+released {
		t.Fatal("hold leaked or moved twice")
	}
	if _, e = Fill(closed, 3, Scale, 100*Scale, false); e == nil {
		t.Fatal("fill after cancel")
	}
}

func TestBankruptcyAndLiquidationAreDifferentAndReserveNotRisk(t *testing.T) {
	s := policy(t, 1000000, 0)
	for _, side := range []Side{Long, Short} {
		t.Run(string(side), func(t *testing.T) {
			ticket, h, e := MaxAffordable(fullTicket(side, 10), s, 100*Scale)
			if e != nil {
				t.Fatal(e)
			}
			hold, e := NewHold("ticket", ticket, s, 100*Scale)
			if e != nil {
				t.Fatal(e)
			}
			f, e := Fill(hold, 1, ticket.Qty, 100*Scale, false)
			if e != nil {
				t.Fatal(e)
			}
			bp := 90 * Scale
			if side == Short {
				bp = 110 * Scale
			}
			got, e := BankruptcyPrice(f.Lot, side)
			if e != nil || got != int64(bp) {
				t.Fatalf("bankruptcy price %d error %v", got, e)
			}
			p, e := PlanClose(f.Lot, s, side, BankruptcyADL, f.Lot.Qty, int64(bp), false)
			if e != nil || p.TradingDeficit != 0 || p.RiskEquity != 0 || p.ForcedFee != f.Lot.ForcedReserve || p.OrdinaryFee != 0 || p.EligiblePlannedCredit != 0 {
				t.Fatalf("bad bankruptcy %+v %v", p, e)
			}
			near := 91 * Scale
			if side == Short {
				near = 109 * Scale
			}
			risk, bankrupt, e := RiskAt(f.Lot, s, side, int64(near))
			if e != nil || risk || bankrupt {
				t.Fatalf("early trigger on counting the reserve %v %v %v", risk, bankrupt, e)
			}
			pre := 90_400_000_00
			if side == Short {
				pre = 109_500_000_00
			}
			risk, bankrupt, e = RiskAt(f.Lot, s, side, int64(pre))
			if e != nil || !risk || bankrupt {
				t.Fatalf("must trigger before bankruptcy %v %v %v", risk, bankrupt, e)
			}
			if mustTotal(t, h) != f.OpeningFee+f.Lot.RiskMargin+f.Lot.ForcedReserve+f.Released {
				t.Fatal("opening reconciliation")
			}
		})
	}
}

func TestCloseReleaseAndAdverseLossSeparate(t *testing.T) {
	s := policy(t, 45000, 50000000)
	l := OpenLot{7 * Scale, 700 * Scale, 70 * Scale, 7 * Scale}
	p, e := PlanClose(l, s, Long, Ordinary, 3*Scale, 105*Scale, false)
	if e != nil || p.ForcedFee != 0 || p.OrdinaryFee <= 0 || p.ReserveReleased != 3*Scale || p.PnL != 15*Scale {
		t.Fatalf("normal %+v %v", p, e)
	}
	if p.Remaining.EntryNotional+p.Closed.EntryNotional != l.EntryNotional || p.Remaining.ForcedReserve+p.Closed.ForcedReserve != l.ForcedReserve {
		t.Fatal("close custody mismatch")
	}
	f, e := PlanClose(p.Remaining, s, Long, BankruptcyADL, 4*Scale, 85*Scale, false)
	if e != nil || f.TradingDeficit != 20*Scale || f.ForcedFee != 4*Scale || f.OrdinaryFee != 0 || f.EligiblePlannedCredit != 0 {
		t.Fatalf("adverse %+v %v", f, e)
	}
	s.LiquidationFeeBasis = CloseNotional
	x, e := PlanClose(l, s, Long, Liquidation, 7*Scale, 91*Scale, false)
	if e != nil || x.ForcedFee != 637_000_000 || x.OrdinaryFee != 0 {
		t.Fatalf("distinct liquidation fee %+v %v", x, e)
	}
	if _, e := PlanClose(l, s, Short, Liquidation, 7*Scale, 105*Scale, false); e == nil {
		t.Fatal("unfunded normal liquidation fee accepted")
	}
}

func TestDefaultOffCrossBoundAndRiskAdmissionFailClosed(t *testing.T) {
	s := policy(t, 45000, 0)
	for _, o := range []Ticket{
		{Side: Long, Leverage: 10, Qty: Scale, QtyStep: 1, Limit: 100 * Scale, Ceiling: 100 * Scale, Isolated: true},
		{Side: Long, Leverage: 10, Qty: Scale, QtyStep: 1, Limit: 100 * Scale, Ceiling: 100 * Scale, Enabled: true},
		fullTicket(Long, 200), fullTicket(Long, math.MaxInt64),
	} {
		if _, _, e := MaxAffordable(o, s, 100*Scale); e == nil {
			t.Fatalf("unsafe admission %+v", o)
		}
	}
	q, _, e := MaxAffordable(fullTicket(Short, 50), s, 100*Scale)
	if e != nil || q.Qty <= 0 {
		t.Fatalf("normal 50x with separated risk margin %v", e)
	}
	hold, e := NewHold("bounded-short", q, s, 100*Scale)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Fill(hold, 1, Scale, 101*Scale, false); e == nil {
		t.Fatal("unfunded price-improvement bound")
	}
	if _, e = Fill(hold, 1, Scale, 99*Scale, false); e == nil {
		t.Fatal("illegal short fill below limit")
	}
	if _, e = MakeSchedule("x", 45000, 45000, 2_000_000, 2_000_000, 2_000_000, 500000, 0, ""); e == nil {
		t.Fatal("implicit ordinary liquidation fee basis")
	}
}

func TestMultiAccountChurnConservesWallets(t *testing.T) {
	r := rand.New(rand.NewSource(91279))
	for account := 1; account <= 30; account++ {
		t.Run(fmt.Sprintf("account-%02d", account), func(t *testing.T) {
			side := Long
			if account%2 == 0 {
				side = Short
			}
			schedule := policy(t, 45000, int64(account%3)*25_000_000)
			available := int64(account+100) * Scale
			o := fullTicket(side, int64(1+account%15))
			if side == Short {
				o.Ceiling += 2 * Scale
			}
			q, total, e := MaxAffordable(o, schedule, available)
			if e != nil {
				t.Fatal(e)
			}
			hold, e := NewHold("wallet-one", q, schedule, available)
			if e != nil {
				t.Fatal(e)
			}
			spent := int64(0)
			for k := 0; k < 5 && hold.RemainingQty >= q.QtyStep; k++ {
				if hold.RemainingQty <= 100*q.QtyStep {
					break
				}
				n := (1 + r.Int63n(100)) * q.QtyStep
				price := 100*Scale - int64(k)*Scale/2
				if side == Short {
					price = 100*Scale + int64(k)*Scale/2
				}
				f, e := Fill(hold, int64(k+1), n, price, k%2 == 0)
				if e != nil {
					t.Fatal(e)
				}
				spent += f.Lot.RiskMargin + f.Lot.ForcedReserve + f.OpeningFee + f.Released
				hold = f.Hold
			}
			if hold.RemainingQty > 0 {
				_, release, e := Cancel(hold)
				if e != nil {
					t.Fatal(e)
				}
				spent += release
			}
			if initial := mustTotal(t, total); spent != initial || spent > available {
				t.Fatalf("%d != %d", spent, initial)
			}
		})
	}
}

func TestOrdinaryFeeUsesFreeCashNotForcedReserve(t *testing.T) {
	s := policy(t, 45000, 0)
	l := OpenLot{Qty: 10 * Scale, EntryNotional: 1000 * Scale, RiskMargin: 100 * Scale, ForcedReserve: 20 * Scale}
	p, e := PlanClose(l, s, Long, Ordinary, 10*Scale, 90*Scale, false)
	if e != nil || p.RiskEquity != 0 || p.OrdinaryFee != 40_500_000 || p.OrdinaryFeeFromFree != p.OrdinaryFee ||
		p.ReserveReleased != 20*Scale || p.EligiblePlannedCredit != 20*Scale || p.ForcedFee != 0 {
		t.Fatalf("ordinary close pulled dedicated fee reserve instead of requiring free cash: %+v %v", p, e)
	}
}
