package settlement

import (
	"github.com/dex/matching-engine/internal/models"
	"github.com/shopspring/decimal"
)

// OpenInterestSnapshot returns matched exposure in base-asset units. A nil
// map means settlement is busy or uncertain; a missing symbol in a non-nil
// map means no positions. An empty value means that symbol is inconsistent.
// This read never waits for a wallet request and runs once per ticker interval.
func (f *FuturesSettlement) OpenInterestSnapshot() map[string]string {
	if !f.settleMu.TryLock() {
		return nil
	}
	defer f.settleMu.Unlock()
	if f.openInterestPending.Load() != 0 || len(f.BlockedAccounts()) != 0 {
		return nil
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	type sides struct {
		long, short decimal.Decimal
		invalid     bool
	}
	totals := make(map[string]sides)
	for _, p := range f.positions {
		if p.Size.IsZero() {
			continue
		}
		s := totals[p.Symbol]
		switch {
		case p.Size.IsNegative():
			s.invalid = true
		case p.Side == models.Buy:
			s.long = s.long.Add(p.Size.ToDecimal())
		case p.Side == models.Sell:
			s.short = s.short.Add(p.Size.ToDecimal())
		default:
			s.invalid = true
		}
		totals[p.Symbol] = s
	}
	out := make(map[string]string, len(totals))
	for symbol, s := range totals {
		if !s.invalid && s.long.Equal(s.short) {
			out[symbol] = s.long.String()
		} else {
			out[symbol] = ""
		}
	}
	return out
}
