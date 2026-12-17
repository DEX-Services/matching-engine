package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/dex/matching-engine/internal/attached"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/orderbook"
	"github.com/dex/matching-engine/internal/settlejournal"
)

type protectionWorkStore interface {
	ReadyProtection(context.Context, int) ([]settlejournal.ProtectionWork, error)
	ClaimProtection(context.Context, string, json.RawMessage) (bool, error)
	FinishProtection(context.Context, string, string, string) error
}

type protectionWorker struct {
	store         protectionWorkStore
	install       func(models.ProtectionIntent) error
	flush         func(context.Context) error
	halt          func(settlejournal.ProtectionWork, error)
	canWork       func() bool
	waitForMarket func(models.ProtectionIntent) bool
}

func decodeProtection(row settlejournal.ProtectionWork) (models.ProtectionIntent, error) {
	var p models.ProtectionIntent
	if !row.Proven {
		return p, fmt.Errorf("protection intent is not supported by an applied settlement record")
	}
	if err := json.Unmarshal(row.Body, &p); err != nil {
		return p, err
	}
	if p.ID != row.ID || p.Account != row.Account || p.Symbol != row.Symbol {
		return p, fmt.Errorf("protection row identity does not match its intent")
	}
	return p, p.Validate()
}

func (w protectionWorker) drain(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		const limit = 64
		ready, err := w.store.ReadyProtection(ctx, limit)
		if err != nil {
			return err
		}
		progress := false
		for _, row := range ready {
			intent, attempt := decodeProtection(row)
			if attempt == nil && w.waitForMarket != nil && w.waitForMarket(intent) {
				continue // an ordinary market halt isn't a failed placement
			}
			claimed, err := w.store.ClaimProtection(ctx, row.ID, row.Body)
			if err != nil {
				// A lost claim response can leave an installing record. Never
				// touch funds or place orders unless the claim was acknowledged.
				w.halt(row, err)
				return err
			}
			if !claimed {
				continue
			}
			progress = true
			if attempt == nil {
				attempt = w.install(intent)
			}
			detail := ""
			var resolved *resolvedProtection
			if errors.As(attempt, &resolved) {
				detail, attempt = resolved.Error(), nil
				slog.Warn("attachment finished without both active legs", "group", row.ID, "reason", detail)
			}
			if attempt == nil {
				// Matching has queued every order/fill update before returning
				// the placement outcome. The receipt may not precede that state.
				attempt = w.flush(ctx)
			}
			if attempt != nil {
				w.halt(row, attempt)
				if err := w.store.FinishProtection(ctx, row.ID, settlejournal.ProtectionBlocked, attempt.Error()); err != nil {
					return err // integrating startup will hold an unfinished claim
				}
				continue
			}
			if err := w.store.FinishProtection(ctx, row.ID, settlejournal.ProtectionDone, detail); err != nil {
				w.halt(row, err)
				return err
			}
		}
		if len(ready) < limit || !progress {
			return nil
		}
	}
}

func (w protectionWorker) run(ctx context.Context) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if w.canWork != nil && !w.canWork() {
				continue
			}
			err := w.drain(ctx)
			if err != nil {
				slog.Error("attached outbox drain failed", "err", err)
			}
		}
	}
}

// proveInstalledProtection accepts a lost receipt only when every requested
// live leg is independently proven by the reconciled saved book. A lone,
// mismatched or already-consumed leg isn't evidence that another is safe
// to submit, so recovery refuses to guess.
func proveInstalledProtection(row settlejournal.ProtectionWork, orders []*models.Order) bool {
	p, err := decodeProtection(row)
	if err != nil {
		return false
	}
	matches := func(role string, price fixedpoint.Fixed) bool {
		if !price.IsPositive() {
			return true
		}
		id := models.ProtectionID(p.Parent, p.TradeID, strings.ToLower(role))
		for _, o := range orders {
			if o.ID != id {
				continue
			}
			valid := o.GroupID == p.ID && o.AttachedParentID == p.Parent && o.GroupRole == role &&
				o.AccountID == p.Account && o.Market == p.Market && o.Symbol == p.Symbol &&
				o.Side == attached.ClosingSide(p.Side) && o.ReduceOnly && o.ReduceOnlyGeneration == p.Generation &&
				!o.IsTerminal() && o.RemainingQty().IsPositive() && !o.Quantity.GreaterThan(p.Size)
			if role == "TP" {
				return valid && o.Type == models.Limit && o.Price == price
			}
			return valid && o.Type == models.Stop && o.Price.IsZero() && o.StopPrice == price
		}
		return false
	}
	return matches("TP", p.Plan.TakeProfit) && matches("SL", p.Plan.StopLoss)
}

func groupForProtection(p models.ProtectionIntent) attached.Group {
	g := attached.Group{ID: p.ID, ParentOrderID: p.Parent, AccountID: p.Account, Symbol: p.Symbol,
		Market: p.Market, EntrySide: p.Side, ProtectedQty: p.Size, PositionGeneration: p.Generation, Native: true}
	if p.Plan.TakeProfit.IsPositive() {
		g.TakeProfit = &attached.Leg{ID: models.ProtectionID(p.Parent, p.TradeID, "tp"), LimitPrice: p.Plan.TakeProfit}
	}
	if p.Plan.StopLoss.IsPositive() {
		g.StopLoss = &attached.Leg{ID: models.ProtectionID(p.Parent, p.TradeID, "sl"), StopPrice: p.Plan.StopLoss}
	}
	return g
}

// resolvedProtection is an observed terminal result, not a safety
// violation. Its exact outcome is recorded; it is not retried.
type resolvedProtection struct{ reason string }

func (e *resolvedProtection) Error() string { return e.reason }

// installProtection is invoked only after claim and parent-settlement proof.
// A failed leg never causes known good protection to be re-submitted.
func (p attachedPlacer) installProtection(intent models.ProtectionIntent) error {
	if holds.Held(intent.Account) {
		return fmt.Errorf("account held by settlement recovery")
	}
	g := groupForProtection(intent)
	eng, err := p.deps.reg.Get(g.Symbol, g.Market)
	if err != nil {
		return err
	}
	for _, leg := range []*attached.Leg{g.TakeProfit, g.StopLoss} {
		if leg != nil {
			if _, exists := eng.OrderByID(leg.ID); exists {
				return fmt.Errorf("protection child %s already exists before installation; reconciliation required", leg.ID)
			}
		}
	}
	if g.Market == models.Futures {
		pos := p.deps.futuresSettlement.GetPosition(g.AccountID, g.Symbol)
		if pos == nil || pos.Side != g.EntrySide || pos.ReduceOnlyGeneration() != g.PositionGeneration {
			return &resolvedProtection{"original futures position is no longer open; its exits were not moved to another position"}
		}
		g.ProtectedQty = fixedpoint.Min(g.ProtectedQty, pos.Size)
	}
	if g.Market == models.Spot {
		if err := p.reserve(g); err != nil {
			return fmt.Errorf("shared protection lock not proven: %w", err)
		}
	}
	var orders []*models.Order
	for _, wanted := range []struct {
		leg  *attached.Leg
		role string
	}{{g.TakeProfit, "TP"}, {g.StopLoss, "SL"}} {
		if wanted.leg != nil {
			order := attached.BuildLegOrder(g, wanted.leg, wanted.role, g.ProtectedQty)
			order.ID = wanted.leg.ID
			orders = append(orders, order)
		}
	}
	results := p.place(orders)
	var consumed fixedpoint.Fixed
	active, uncertain := 0, false
	for _, result := range results {
		uncertain = uncertain || errors.Is(result.Err, orderbook.ErrSettlementFailed)
		if result.Order == nil {
			continue
		}
		consumed = consumed.Add(result.Order.Filled)
		if result.Err == nil && !result.Order.IsTerminal() && result.Order.RemainingQty().IsPositive() {
			active++
		}
	}
	if uncertain {
		return fmt.Errorf("protective settlement outcome unproven; shared funds not released")
	}
	remaining := g.ProtectedQty.Sub(consumed)
	if !remaining.IsPositive() || active == len(orders) {
		return nil
	}
	if active == 0 && g.Market == models.Spot {
		g.ProtectedQty = remaining
		if err := p.release(g); err != nil {
			return fmt.Errorf("unused protection lock release unproven: %w", err)
		}
	}
	return &resolvedProtection{fmt.Sprintf("confirmed %d of %d requested protection legs for remaining quantity %s", active, len(orders), remaining)}
}
