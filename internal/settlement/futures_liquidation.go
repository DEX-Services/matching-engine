package settlement

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

// SetLiquidationPending changes only the exact position evaluated for risk.
// A concurrent fill or reversal invalidates that evaluation. Its return value
// is a fresh copy whose generation must bind every forced matching order.
func (f *FuturesSettlement) SetLiquidationPending(assessed *Position, pending bool) *Position {
	if assessed == nil {
		return nil
	}
	f.settleMu.Lock()
	defer f.settleMu.Unlock()
	f.mu.Lock()
	defer f.mu.Unlock()
	key := assessed.AccountID + ":" + assessed.Symbol
	cur := f.positions[key]
	if !sameLiquidationPosition(cur, assessed) {
		return nil
	}
	if cur.LiquidationPending != pending {
		cur.LiquidationPending = pending
		f.touchPosition(key)
	}
	cp := *cur
	return &cp
}

func sameLiquidationPosition(cur, assessed *Position) bool {
	return cur != nil && assessed != nil &&
		cur.ReduceOnlyGeneration() == assessed.ReduceOnlyGeneration() &&
		cur.Side == assessed.Side && cur.Size == assessed.Size && cur.Margin == assessed.Margin &&
		cur.EntryPrice == assessed.EntryPrice && cur.MarginMode == assessed.MarginMode &&
		cur.Leverage == assessed.Leverage && cur.UpdatedAt.Equal(assessed.UpdatedAt)
}

// SetCrossLiquidationPending refuses to act on a partial or stale portfolio.
// An intervening deposit, fill, or newly opened market requires a fresh
// assessment rather than forcibly closing from an outdated equity total.
func (f *FuturesSettlement) SetCrossLiquidationPending(account, quote string, assessed []*Position, available fixedpoint.Fixed, pending bool) bool {
	f.settleMu.Lock()
	defer f.settleMu.Unlock()
	if f.ledger.Available(account, models.Futures, quote) != available {
		return false
	}
	bySymbol := make(map[string]*Position, len(assessed))
	for _, p := range assessed {
		if p != nil {
			bySymbol[p.Symbol] = p
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	matched := 0
	for _, cur := range f.positions {
		if cur.AccountID != account || !cur.IsCrossMargin() || !cur.Size.IsPositive() {
			continue
		}
		_, q, _ := parseSymbol(cur.Symbol)
		if q == quote {
			if !sameLiquidationPosition(cur, bySymbol[cur.Symbol]) {
				return false
			}
			matched++
		}
	}
	if matched != len(bySymbol) {
		return false
	}
	for symbol := range bySymbol {
		key := account + ":" + symbol
		if p := f.positions[key]; p.LiquidationPending != pending {
			p.LiquidationPending = pending
			f.touchPosition(key)
		}
	}
	return true
}

// LiquidationHeld is the admission check; applyFill repeats the check while
// holding settleMu because already resting orders can arrive at settlement.
func (f *FuturesSettlement) LiquidationHeld(account, symbol string) bool {
	f.settleMu.Lock()
	defer f.settleMu.Unlock()
	return f.liquidationHeld(account, symbol)
}

func (f *FuturesSettlement) liquidationHeld(account, symbol string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	_, quote, _ := parseSymbol(symbol)
	for heldSymbol, cross := range f.liquidationHolds[account] {
		if heldSymbol == symbol {
			return true
		}
		if cross {
			_, heldQuote, _ := parseSymbol(heldSymbol)
			if quote != "" && heldQuote == quote {
				return true
			}
		}
	}
	return false
}

// trackLiquidationHold lets rollback, close, restore, and journal repair use
// the same account/symbol index. The caller holds mu.
func (f *FuturesSettlement) trackLiquidationHold(key string) {
	i := strings.LastIndexByte(key, ':')
	if i < 0 {
		return
	}
	account, symbol := key[:i], key[i+1:]
	holds := f.liquidationHolds[account]
	if p := f.positions[key]; p != nil && p.LiquidationPending {
		if f.liquidationHolds == nil {
			f.liquidationHolds = make(map[string]map[string]bool)
		}
		if holds == nil {
			holds = make(map[string]bool)
			f.liquidationHolds[account] = holds
		}
		holds[symbol] = p.IsCrossMargin()
	} else if holds != nil {
		delete(holds, symbol)
		if len(holds) == 0 {
			delete(f.liquidationHolds, account)
		}
	}
}

func (f *FuturesSettlement) confirmLiquidationWallet(id string, legs []backendclient.FillLeg, fees []backendclient.FillFee) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if len(legs) != 0 || len(fees) != 0 {
		if err := f.backend.SettleFillIdempotent(ctx, legs, fees, id); err != nil {
			return fmt.Errorf("atomic wallet confirmation: %w", err)
		}
	}
	if err := f.journal.MarkApplied(ctx, id); err != nil {
		return fmt.Errorf("persist wallet confirmation: %w", err)
	}
	return nil
}
