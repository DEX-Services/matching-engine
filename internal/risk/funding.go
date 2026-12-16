package risk

import (
	"fmt"
	"math"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/shopspring/decimal"
)

// FundingHold protects only the cash owed while the durable batch is in flight.
// It is not an order reservation, so cancels cannot release it, and it must
// not be checkpointed: startup resolves the journal before wallet backfill.
type FundingHold struct {
	ledger *Ledger
	deltas map[ReservedKey]fixedpoint.Fixed
	done   bool
}

// HoldFunding validates every wallet before reserving anything. No ledger
// mutex is held across network I/O. Neither balances nor margins move here.
func (l *Ledger) HoldFunding(asset string, payments []models.Funding) (*FundingHold, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	h := &FundingHold{ledger: l, deltas: make(map[ReservedKey]fixedpoint.Fixed)}
	net := decimal.Zero
	for _, p := range payments {
		if p.Payment == math.MinInt64 || p.Payment.IsZero() {
			return nil, fmt.Errorf("invalid funding payment")
		}
		net = net.Add(p.Payment.ToDecimal())
		k := ReservedKey{p.AccountID, models.Futures, asset}
		if _, ok := h.deltas[k]; ok {
			return nil, fmt.Errorf("duplicate funding participant %s", p.AccountID)
		}
		if p.Payment.IsNegative() && l.available(k.Account, k.Market, k.Asset).LessThan(p.Payment.Neg()) {
			return nil, fmt.Errorf("insufficient available funding balance for %s/%s", k.Account, asset)
		}
		if p.Payment.IsPositive() && l.balances[k.Account][k.Market][asset] > math.MaxInt64-p.Payment {
			return nil, fmt.Errorf("funding credit overflow for %s/%s", k.Account, asset)
		}
		h.deltas[k] = p.Payment
	}
	if !net.IsZero() {
		return nil, fmt.Errorf("funding would change total wallet cash by %s", net)
	}
	if l.fundingHeld == nil {
		l.fundingHeld = make(map[ReservedKey]fixedpoint.Fixed)
	}
	for k, d := range h.deltas {
		if d.IsNegative() {
			l.fundingHeld[k] = l.fundingHeld[k].Sub(d)
		}
	}
	return h, nil
}

// Commit posts both sides under one lock, once, after durable acknowledgement.
func (h *FundingHold) Commit() { h.resolve(true) }

// Release drops a duplicate preflight hold when the interval was already applied.
func (h *FundingHold) Release() { h.resolve(false) }

func (h *FundingHold) resolve(post bool) {
	l := h.ledger
	l.mu.Lock()
	defer l.mu.Unlock()
	if h.done {
		return
	}
	for k, d := range h.deltas {
		if d.IsNegative() {
			l.fundingHeld[k] = l.fundingHeld[k].Add(d)
			if l.fundingHeld[k].IsZero() {
				delete(l.fundingHeld, k)
			}
		}
		if !post {
			continue
		}
		l.ensure(k.Account, k.Market)
		l.balances[k.Account][k.Market][k.Asset] = l.balances[k.Account][k.Market][k.Asset].Add(d)
	}
	h.done = true
}
