package risk

import (
	"errors"
	"fmt"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

var ErrUnreservedBalance = errors.New("insufficient unreserved balance")

// DebitAvailable applies a net debit without consuming anyone's existing
// order lock in this wallet. Realized margin credited earlier in the same
// transaction is spendable.
func (t *Txn) DebitAvailable(account string, market models.MarketType, asset string, qty fixedpoint.Fixed) error {
	if t.done {
		return ErrTxnFinished
	}
	if !qty.IsPositive() {
		return fmt.Errorf("available debit must be positive")
	}
	l := t.l
	if l.available(account, market, asset).LessThan(qty) {
		return fmt.Errorf("%w: %s for %s in %s", ErrUnreservedBalance, asset, account, market)
	}
	l.balances[account][market][asset] = l.balances[account][market][asset].Sub(qty)
	t.undo = append(t.undo, ledgerDelta{account, market, asset, qty.Neg(), 0})
	return nil
}

// ConsumeOrderHold atomically debits the proven spend and releases the rest
// of this fill's own hold. A short pooled lock is an invariant failure,
// not a reason to silently clamp the reduction.
func (t *Txn) ConsumeOrderHold(account string, market models.MarketType, asset string, slice, spend fixedpoint.Fixed) error {
	if t.done {
		return ErrTxnFinished
	}
	if slice.IsNegative() || spend.IsNegative() || spend.GreaterThan(slice) {
		return fmt.Errorf("invalid order hold consumption")
	}
	if slice.IsZero() {
		return nil
	}
	l := t.l
	locked := l.reserved[account][market][asset]
	balance := l.balances[account][market][asset]
	if locked.LessThan(slice) || balance.Sub(l.fundingHeld[ReservedKey{account, market, asset}]).LessThan(spend) {
		return fmt.Errorf("unproven order hold for %s in %s", account, market)
	}
	l.reserved[account][market][asset] = locked.Sub(slice)
	l.balances[account][market][asset] = balance.Sub(spend)
	l.touchReserved(account, market, asset)
	t.undo = append(t.undo, ledgerDelta{account, market, asset, spend.Neg(), slice.Neg()})
	return nil
}
