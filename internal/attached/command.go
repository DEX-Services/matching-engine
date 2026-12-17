package attached

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/orderbook"
)

// Command is the engine-facing atomic unit: entry plus declarative exits.
// Exits are registered - and only then actually placed on the book - once
// Submit reports an actual fill, so an unfilled/rejected entry never leaves
// a resting TP or SL behind.
type Command struct {
	Group Group
	Entry *models.Order
}
type Submit func(*models.Order) (*models.Order, error)

// SubmitLeg returns the observed order status and any settled fill, even
// when the remainder failed. An error never rolls back the parent entry.
type SubmitLeg func(*models.Order) (*models.Order, error)

// ReserveGroup takes the ONE shared reservation backing a SPOT TP/SL pair,
// for the group's ProtectedQty of its base asset, before either leg is
// submitted. Nil for FUTURES commands (that market has no equivalent — the
// position's already-posted margin backs both legs, see
// risk.exemptFromFreshReservation).
//
// Why a single shared reservation instead of letting each leg reserve its
// own: added 2026-09-16 alongside SPOT TP/SL support. A SPOT TP leg and SL
// leg are both SELL orders for the SAME underlying holding, and by OCO
// construction only one of them can ever actually execute — but each is an
// ordinary order as far as risk.Checker's reservation logic is concerned,
// with no futures-style "already margined" exemption to fall back on
// (there is no margin in spot). Letting BuildLegOrder's two legs each
// independently call Reserve for the full ProtectedQty would require the
// account to hold 2×qty of the base asset just to place a TP+SL pair on a
// qty it only has once — either double-locking funds the user doesn't have
// spare, or failing the second leg's Reserve outright with "insufficient
// balance" and silently leaving only one leg of the pair actually placed.
// Reserving once here, up front, and then having both legs submit with
// ReduceOnly+GroupID set (which risk.Checker's exemption trusts as "already
// covered, don't reserve again") means exactly one lock of qty exists for
// the pair, regardless of which leg eventually fires — the leg that fills
// releases it via its own normal settlement debit; the sibling that gets
// OCO-cancelled never separately reserved anything to release.
type ReserveGroup func(Group) error

// ReleaseGroup undoes a ReserveGroup lock. Only ever called when NO leg
// ended up actually resting on the book after a successful ReserveGroup —
// see Execute's cleanup step below for why this matters and the incident
// that motivated it.
type ReleaseGroup func(Group) error

type LegPlacement struct {
	Order *models.Order
	Err   error
}

type SubmitPair func([]*models.Order) []LegPlacement

// ExecutePair uses one matching request for both legs and reports their
// final book state. Execute remains available to callers with a single-leg
// placer; its legacy contract stops placing siblings after a first fill.
func ExecutePair(reg *Registry, cmd Command, submit Submit, place SubmitPair, reserveGroup ReserveGroup, releaseGroup ReleaseGroup) (*models.Order, *Group, error) {
	cmd.Group.Native = true
	return execute(reg, cmd, submit, place, reserveGroup, releaseGroup)
}

func Execute(reg *Registry, cmd Command, submit Submit, submitLeg SubmitLeg, reserveGroup ReserveGroup, releaseGroup ReleaseGroup) (*models.Order, *Group, error) {
	return execute(reg, cmd, submit, func(orders []*models.Order) []LegPlacement {
		results := make([]LegPlacement, len(orders))
		for i, o := range orders {
			snap, err := submitLeg(o)
			results[i] = LegPlacement{Order: snap, Err: err}
			if snap != nil && snap.Filled.IsPositive() {
				break
			}
		}
		return results
	}, reserveGroup, releaseGroup)
}

func execute(reg *Registry, cmd Command, submit Submit, place SubmitPair, reserveGroup ReserveGroup, releaseGroup ReleaseGroup) (*models.Order, *Group, error) {
	if cmd.Entry == nil || cmd.Group.ParentOrderID != cmd.Entry.ID {
		return nil, nil, fmt.Errorf("attached entry/group mismatch")
	}
	result, err := submit(cmd.Entry)
	if err != nil {
		return nil, nil, err
	}
	if result.Filled.LessThanOrEqual(fixedpoint.Zero) {
		return result, nil, nil
	}
	cmd.Group.AccountID, cmd.Group.Symbol = result.AccountID, result.Symbol
	cmd.Group.EntrySide = result.Side
	cmd.Group.PositionGeneration = result.ReduceOnlyGeneration
	if err := reg.Activate(cmd.Group, result.Filled); err != nil {
		return result, nil, err
	}
	group, _ := reg.Get(cmd.Group.ID)

	// SPOT only: take the single shared reservation backing both legs before
	// placing either — see ReserveGroup's doc comment. If this fails (e.g. the
	// entry fill somehow left less available than it should have), no legs
	// are placed at all rather than placing an under-collateralized pair;
	// the entry fill itself is NOT unwound (same reasoning as the per-leg
	// best-effort placement below — an already-filled entry must stand).
	if group.Market == models.Spot && reserveGroup != nil {
		if err := reserveGroup(*group); err != nil {
			slog.Default().Warn("attached: shared SPOT reservation failed, no protective legs placed", "group", group.ID, "err", err)
			// Nothing was locked (reserveGroup itself failed), but the group
			// is still registered as "active" describing legs that will
			// never be placed — same phantom-group cleanup as the
			// zero-legs-placed case below, for the same reason: leave no
			// registry entry around with nothing real backing it.
			reg.Resize(group.ID, fixedpoint.Zero)
			return result, nil, nil
		}
	}

	// Only confirmed resting legs are active. Use settled units, not
	// requested size, to calculate any unused SPOT reservation to return.
	var orders []*models.Order
	for _, candidate := range []struct {
		leg  *Leg
		role string
	}{{group.TakeProfit, "TP"}, {group.StopLoss, "SL"}} {
		leg := candidate.leg
		if leg != nil && leg.Active {
			order := BuildLegOrder(*group, leg, candidate.role, group.ProtectedQty)
			order.ID = leg.ID
			orders = append(orders, order)
		}
	}
	results := place(orders)
	var consumed fixedpoint.Fixed
	placed := 0
	uncertain := false
	for i, order := range orders {
		var result LegPlacement
		if i < len(results) {
			result = results[i]
		}
		if result.Order != nil {
			consumed = consumed.Add(result.Order.Filled)
			if result.Err == nil && (result.Order.Status == models.StatusOpen || result.Order.Status == models.StatusPartiallyFilled) {
				placed++
				continue
			}
		}
		if result.Err != nil {
			uncertain = uncertain || errors.Is(result.Err, orderbook.ErrSettlementFailed)
			slog.Default().Warn("attached: failed to place protective leg", "group", group.ID, "role", order.GroupRole, "err", result.Err)
		}
		reg.DeactivateLeg(group.ID, order.ID)
	}
	if placed != 0 {
		active, _ := reg.Get(group.ID)
		return result, active, nil
	}
	reg.Resize(group.ID, fixedpoint.Zero)
	if !uncertain && group.Market == models.Spot && reserveGroup != nil && releaseGroup != nil {
		group.ProtectedQty = group.ProtectedQty.Sub(consumed)
		if group.ProtectedQty.IsPositive() {
			if err := releaseGroup(*group); err != nil {
				slog.Default().Error("attached: failed to release unused shared SPOT reservation", "group", group.ID, "account", group.AccountID, "err", err)
			}
		}
	}
	return result, nil, nil
}
