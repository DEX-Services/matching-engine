package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/orderbook"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/google/uuid"
)

var (
	amendDecimal    = regexp.MustCompile(`^[0-9]{1,11}(\.[0-9]{1,8})?$`)
	errAmendNoFunds = errors.New("insufficient funds for amended order")
)

func parseAmendDecimal(v string) (fixedpoint.Fixed, error) {
	if !amendDecimal.MatchString(v) {
		return 0, orderbook.ErrInvalidOrder
	}
	return fixedpoint.FromString(v)
}

func amendHandler(d submitDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		q := r.URL.Query()
		account, symbol, id := q.Get("account"), q.Get("symbol"), q.Get("order_id")
		if account == "" || symbol == "" || id == "" {
			http.Error(w, "account, symbol and order ID are required", http.StatusBadRequest)
			return
		}
		if q.Get("market") != string(models.Spot) {
			http.Error(w, orderbook.ErrAmendUnsupported.Error(), http.StatusBadRequest)
			return
		}
		price, perr := parseAmendDecimal(q.Get("price"))
		remaining, qerr := parseAmendDecimal(q.Get("remaining"))
		version, verr := time.Parse(time.RFC3339Nano, q.Get("version"))
		if perr != nil || qerr != nil || verr != nil || !price.IsPositive() || !remaining.IsPositive() ||
			risk.SpotWalletAmount(remaining) != remaining {
			http.Error(w, "enter a valid price and remaining size", http.StatusBadRequest)
			return
		}
		if holds.Held(account) || (d.futuresSettlement != nil && d.futuresSettlement.AccountBlocked(account)) {
			http.Error(w, "account held pending reconciliation", http.StatusConflict)
			return
		}
		eng, err := d.reg.Get(symbol, models.Spot)
		if err != nil {
			http.Error(w, "market not found", http.StatusNotFound)
			return
		}
		out, err := eng.AmendPassive(orderbook.PassiveAmend{
			Account: account, OrderID: id, Version: version, Price: price, Remaining: remaining,
		}, func(old, next *models.Order) error {
			// Once the wallet operation starts, a UI disconnect cannot cancel
			// it halfway through local/durable reservation reconciliation.
			if err := r.Context().Err(); err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Second)
			defer cancel()
			return d.confirmSpotAmend(ctx, old, next)
		})
		if err != nil {
			status := http.StatusConflict
			switch {
			case errors.Is(err, orderbook.ErrOrderNotFound):
				status = http.StatusNotFound
			case errors.Is(err, orderbook.ErrInvalidOrder), errors.Is(err, orderbook.ErrAmendUnsupported):
				status = http.StatusBadRequest
			case errors.Is(err, settlement.ErrSpotUnproven), errors.Is(err, settlement.ErrSpotFeesUnavailable), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
				status = http.StatusServiceUnavailable
			}
			http.Error(w, err.Error(), status)
			return
		}
		writeJSON(w, http.StatusOK, openOrderDTO(out))
	}
}

// confirmSpotAmend runs within the symbol's matching loop. It stages only the
// delta and uses exactly the order's prior owned slice, never the total wallet
// reservation as the amount to release. Ambiguous wallet outcomes fence the
// account rather than allowing a second mutation against an unproven balance.
func (d submitDeps) confirmSpotAmend(ctx context.Context, old, next *models.Order) error {
	rest := next.Copy()
	rest.Quantity = next.RemainingQty()
	if cfg, err := d.symbolRegistry.Get(rest.Symbol, models.Spot); err != nil || !cfg.Active {
		return fmt.Errorf("%w: market settings unavailable", orderbook.ErrInvalidOrder)
	}
	notional := rest.Price.ToDecimal().Mul(rest.Quantity.ToDecimal())
	if _, err := fixedpoint.FromDecimal(notional); err != nil {
		return fmt.Errorf("%w: order notional is out of range", orderbook.ErrInvalidOrder)
	}
	if err := validateOrderConfig(d.symbolRegistry, rest); err != nil {
		return fmt.Errorf("%w: %v", orderbook.ErrInvalidOrder, err)
	}
	if err := d.initSpotHold(rest); err != nil {
		return err
	}
	if rest.IsBuy() {
		worst := notional.Add(notional.Mul(rest.SpotHold.FeeRate.ToDecimal()))
		if _, err := fixedpoint.FromDecimal(worst); err != nil {
			return fmt.Errorf("%w: order reserve is out of range", orderbook.ErrInvalidOrder)
		}
	}
	asset, newHold := risk.RequiredFor(rest)
	oldAsset, oldHold := risk.ReleaseAmountFor(old)
	expected := d.ledger.Reserved(old.AccountID, models.Spot, asset)
	if oldAsset != asset || !oldHold.IsPositive() || !newHold.IsPositive() ||
		expected < oldHold || risk.SpotWalletAmount(expected) != expected {
		return fmt.Errorf("original order reservation could not be verified")
	}
	delta := newHold.Sub(oldHold)
	reserve := func(amount fixedpoint.Fixed) error {
		if err := d.ledger.Reserve(old.AccountID, models.Spot, asset, amount); err != nil {
			return errAmendNoFunds
		}
		return nil
	}
	release := func(amount fixedpoint.Fixed) {
		d.ledger.Release(old.AccountID, models.Spot, asset, amount)
	}
	if delta != 0 && d.backend.Enabled() && d.futuresSettlement == nil {
		return fmt.Errorf("wallet reconciliation is unavailable")
	}
	if delta > 0 {
		if err := reserve(delta); err != nil {
			return err
		}
	}
	if delta != 0 && d.backend.Enabled() {
		key := old.ID + ":amend:" + uuid.NewString()
		expectedRaw, deltaRaw := backendclient.ToRawUnits(expected), backendclient.ToRawUnits(delta)
		var err error
		for i := 0; i < 2; i++ {
			attempt, cancel := context.WithTimeout(ctx, 9*time.Second)
			err = d.backend.AdjustSpotAmendReservation(attempt, old.AccountID, asset, expectedRaw, deltaRaw, key)
			cancel()
			if err == nil {
				break
			}
			if errors.Is(err, backendclient.ErrAmendInsufficient) || errors.Is(err, backendclient.ErrAmendInvalid) ||
				errors.Is(err, backendclient.ErrAmendMismatch) {
				// The durable service proved it made no change. Undo only
				// the increase we staged, not any amount already resting.
				if delta > 0 {
					release(delta)
				}
				return err
			}
		}
		if err != nil {
			d.futuresSettlement.HoldSpotWalletUntilRestart(old.AccountID)
			return settlement.ErrSpotUnproven
		}
	}
	if delta < 0 {
		release(-delta)
	}
	rest.SpotHold.Remaining = newHold
	next.SpotHold = rest.SpotHold
	return nil
}
