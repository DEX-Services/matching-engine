package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/dex/matching-engine/internal/attached"
	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/google/uuid"
)

type attachedPlacer struct{ deps submitDeps }

func (p attachedPlacer) place(orders []*models.Order) []attached.LegPlacement {
	results := make([]attached.LegPlacement, len(orders))
	if len(orders) == 0 {
		return results
	}
	d := p.deps
	eng, err := d.reg.Get(orders[0].Symbol, orders[0].Market)
	if err != nil {
		for i := range results {
			results[i].Err = err
		}
		return results
	}
	var ready []*models.Order
	var indices []int
	for i, o := range orders {
		if o.Market == models.Futures {
			pos := d.futuresSettlement.GetPosition(o.AccountID, o.Symbol)
			if pos == nil || pos.Side == o.Side || !pos.Size.IsPositive() ||
				(o.ReduceOnlyGeneration != "" && pos.ReduceOnlyGeneration() != o.ReduceOnlyGeneration) {
				results[i].Err = fmt.Errorf("entry position is no longer available for protection")
				continue
			}
			o.Quantity = fixedpoint.Min(o.Quantity, pos.Size)
			o.ReduceOnlyGeneration = pos.ReduceOnlyGeneration()
			o.Leverage = pos.Leverage
		}
		if err := validateOrderConfig(d.symbolRegistry, o); err != nil {
			results[i].Err = err
			continue
		}
		if err := d.checker.Check(o); err != nil {
			results[i].Err = err
			continue
		}
		indices = append(indices, i)
		ready = append(ready, o)
	}
	for i, res := range eng.PlaceProtection(ready) {
		results[indices[i]] = attached.LegPlacement{Order: res.Order, Err: res.Err}
	}
	return results
}

func attachedHold(g attached.Group) (string, fixedpoint.Fixed) {
	// Spot protection sells the newly purchased base asset. Both legs
	// share exactly one hold; Futures uses the existing position margin.
	return risk.RequiredFor(&models.Order{
		AccountID: g.AccountID, Symbol: g.Symbol, Market: g.Market,
		Side: models.Sell, Type: models.Limit, Quantity: g.ProtectedQty,
	})
}

func (p attachedPlacer) reserve(g attached.Group) error {
	asset, amount := attachedHold(g)
	if !amount.IsPositive() {
		return nil
	}
	d := p.deps
	if err := d.ledger.Reserve(g.AccountID, g.Market, asset, amount); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := d.backend.LockMarketIdempotent(ctx, g.AccountID, string(g.Market), asset, backendclient.ToRawUnits(amount), g.ID); err != nil {
		d.ledger.Release(g.AccountID, g.Market, asset, amount)
		return err
	}
	return nil
}

func (p attachedPlacer) release(g attached.Group) error {
	asset, amount := attachedHold(g)
	if !amount.IsPositive() {
		return nil
	}
	d := p.deps
	d.ledger.Release(g.AccountID, g.Market, asset, amount)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return d.backend.UnlockMarketIdempotent(ctx, g.AccountID, string(g.Market), asset, backendclient.ToRawUnits(amount), g.ID+":release")
}

func openedAttachedExposure(o *models.Order, t *models.Trade) models.OpenedProtection {
	if t.BuyOrder != nil && t.BuyOrder.ID == o.ID {
		return t.BuyProtection
	}
	if t.SellOrder != nil && t.SellOrder.ID == o.ID {
		return t.SellProtection
	}
	return models.OpenedProtection{}
}

// lateAttachedParentFill arms one pair per newly settled fill of a resting
// parent. Initial marketable fills are handled synchronously for a normal
// entry. Stop entries are handled here whether they trigger immediately or
// much later, because they may execute as a taker when activated.
//
// Saved open parents retain this plan across restart. A process kill after
// settlement but before the listener installs the pair is not replayed;
// do not fabricate a protection acknowledgement from the parent fill.
func lateAttachedParentFill(d submitDeps, groups *attached.Registry) func(*models.Trade) {
	placer := attachedPlacer{deps: d}
	return func(t *models.Trade) {
		for _, parent := range []*models.Order{t.BuyOrder, t.SellOrder} {
			if parent == nil || parent.ProtectionPlan == nil ||
				(parent.ID != t.MakerOrderID && !parent.ProtectionPlan.StopEntry) {
				continue
			}
			snapshot := parent.Copy()
			snapshot.Filled = t.Quantity
			if parent.Market == models.Futures {
				opened := openedAttachedExposure(parent, t)
				snapshot.Filled = opened.Quantity
				snapshot.ReduceOnlyGeneration = opened.Generation
			}
			if !snapshot.Filled.IsPositive() {
				continue
			}
			// IDs are deterministic for a settled trade and parent. Retried
			// API submissions cannot create a second group for that fill.
			stable := func(label string) string {
				return uuid.NewSHA1(uuid.NameSpaceOID, []byte("dex-protection:"+parent.ID+":"+t.ID+":"+label)).String()
			}
			group := attached.Group{ID: stable("group"), ParentOrderID: parent.ID, Market: parent.Market}
			if price := parent.ProtectionPlan.TakeProfit; price.IsPositive() {
				group.TakeProfit = &attached.Leg{ID: stable("tp"), LimitPrice: price}
			}
			if price := parent.ProtectionPlan.StopLoss; price.IsPositive() {
				group.StopLoss = &attached.Leg{ID: stable("sl"), StopPrice: price}
			}
			_, active, err := attached.ExecutePair(groups, attached.Command{Group: group, Entry: snapshot}, func(*models.Order) (*models.Order, error) {
				return snapshot, nil
			}, placer.place, placer.reserve, placer.release)
			if err != nil || active == nil {
				slog.Warn("attached late entry fill has no confirmed protection", "entry", parent.ID, "trade", t.ID, "group", group.ID, "err", err)
			}
		}
	}
}
