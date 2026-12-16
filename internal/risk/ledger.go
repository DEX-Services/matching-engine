// Package risk implements the in-memory balance ledger that is the authoritative
// source of truth for account balances during the lifetime of the engine process.
// Postgres is the asynchronous durable log — not the source of truth.
package risk

import (
	"errors"
	"fmt"
	"sync"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

// Ledger is the authoritative, in-memory balance store.
//
// Balances are partitioned per models.MarketType (Spot, Futures, Options — with
// ComboOptions sharing the Options pool, since both are settled by the same
// options settlement handler against the same collateral concept). This
// partition is enforced by every method requiring an explicit marketType
// parameter, not by a string convention on accountID — a prior design relied on
// accountID alone to separate pools (e.g. the mm:<base>:<market> prefix used for
// market-maker desks) and that convention-based isolation was confirmed to allow
// one market's settlement (most critically futures liquidation) to silently
// consume funds a different market had already reserved for a resting order,
// since Debit only checked total balance, never reservations outside its own
// intent. Partitioning by data, not by key-naming discipline, closes that bug
// class structurally: a futures liquidation's Debit call against the Futures
// pool now cannot reach a different pool's balances or reservations at all,
// because they are different map entries, not just differently-prefixed keys
// in the same map.
//
// Concurrency model:
//   - Settlement handlers (called from the matching goroutine) are the sole writers.
//   - The RiskChecker reads with an RLock for pre-trade checks.
//   - This matches the spec: ledger writes happen on the matching goroutine; reads
//     are fast and use a shared read lock.
type Ledger struct {
	fundingHeld map[ReservedKey]fixedpoint.Fixed // pending wallet charges; never order locks
	mu          sync.RWMutex
	balances    map[string]map[models.MarketType]map[string]fixedpoint.Fixed // accountID → market → asset → total balance
	reserved    map[string]map[models.MarketType]map[string]fixedpoint.Fixed // accountID → market → asset → soft-reserved amount
	dirty       map[ReservedKey]uint64                                       // pools changed since DrainReserved
	ver         uint64
}

// NewLedger creates an empty ledger.
func NewLedger() *Ledger {
	return &Ledger{
		balances: make(map[string]map[models.MarketType]map[string]fixedpoint.Fixed),
		reserved: make(map[string]map[models.MarketType]map[string]fixedpoint.Fixed),
	}
}

// Deposit credits amount of asset to accountID. Used for funding and tests.
func (l *Ledger) Deposit(accountID string, market models.MarketType, asset string, amount fixedpoint.Fixed) error {
	if !amount.IsPositive() {
		return fmt.Errorf("deposit amount must be positive, got %s", amount)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ensure(accountID, market)
	l.balances[accountID][market][asset] = l.balances[accountID][market][asset].Add(amount)
	return nil
}

// Available returns the free (unreserved) balance for the given market's pool.
func (l *Ledger) Available(accountID string, market models.MarketType, asset string) fixedpoint.Fixed {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.available(accountID, market, asset)
}

// Balance returns the total balance (including reserved) for the given market's pool.
func (l *Ledger) Balance(accountID string, market models.MarketType, asset string) fixedpoint.Fixed {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.balances[accountID][market][asset]
}

// Reserved returns the amount currently soft-locked for open orders in the given market's pool.
func (l *Ledger) Reserved(accountID string, market models.MarketType, asset string) fixedpoint.Fixed {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.reserved[accountID][market][asset]
}

// Reserve soft-locks amount for an open order (pre-trade hold) in the given
// market's pool. Returns an error when that pool's available balance is
// insufficient — it can never reach into a different market's pool to cover a
// shortfall.
func (l *Ledger) Reserve(accountID string, market models.MarketType, asset string, amount fixedpoint.Fixed) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ensure(accountID, market)
	if l.available(accountID, market, asset).LessThan(amount) {
		return fmt.Errorf("insufficient %s for %s in %s: available=%s required=%s",
			asset, accountID, market, l.available(accountID, market, asset), amount)
	}
	l.reserved[accountID][market][asset] = l.reserved[accountID][market][asset].Add(amount)
	l.touchReserved(accountID, market, asset)
	return nil
}

// Release frees a previously reserved amount (on cancel or rejection) in the given market's pool.
func (l *Ledger) Release(accountID string, market models.MarketType, asset string, amount fixedpoint.Fixed) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ensure(accountID, market)
	cur := l.reserved[accountID][market][asset]
	l.reserved[accountID][market][asset] = fixedpoint.Max(fixedpoint.Zero, cur.Sub(amount))
	l.touchReserved(accountID, market, asset)
}

// ReplaceReservations sets the reservation totals for an account's given market
// pool in one critical section. It is used only by dedicated market-maker
// accounts, where the supplied targets represent the account's entire active
// quote ladder within that single market. Validation happens before any
// mutation, so an insufficient replacement leaves the previous reservations
// untouched.
func (l *Ledger) ReplaceReservations(accountID string, market models.MarketType, targets map[string]fixedpoint.Fixed) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ensure(accountID, market)
	for asset, target := range targets {
		if target.IsNegative() {
			return fmt.Errorf("negative reservation for %s", asset)
		}
		if l.balances[accountID][market][asset].Sub(l.fundingHeld[ReservedKey{accountID, market, asset}]).LessThan(target) {
			return fmt.Errorf("insufficient %s for %s in %s: balance=%s required=%s", asset, accountID, market, l.balances[accountID][market][asset], target)
		}
	}
	for asset := range l.reserved[accountID][market] {
		if _, ok := targets[asset]; !ok {
			l.reserved[accountID][market][asset] = fixedpoint.Zero
			l.touchReserved(accountID, market, asset)
		}
	}
	for asset, target := range targets {
		l.reserved[accountID][market][asset] = target
		l.touchReserved(accountID, market, asset)
	}
	return nil
}

// Debit removes amount from accountID's balance in the given market's pool and
// releases the same reservation within that pool. Called synchronously by
// settlement handlers after a fill. Checked only against that pool's total
// balance — a shortfall here can never be covered by, nor can it ever touch,
// a different market's pool for the same account.
func (l *Ledger) Debit(accountID string, market models.MarketType, asset string, amount fixedpoint.Fixed) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	bal := l.balances[accountID][market][asset]
	if bal.Sub(l.fundingHeld[ReservedKey{accountID, market, asset}]).LessThan(amount) {
		return fmt.Errorf("debit exceeds balance: account=%s market=%s asset=%s balance=%s amount=%s",
			accountID, market, asset, bal, amount)
	}
	l.balances[accountID][market][asset] = bal.Sub(amount)
	// Release reservation up to the debited amount, within this pool only.
	res := l.reserved[accountID][market][asset]
	l.reserved[accountID][market][asset] = fixedpoint.Max(fixedpoint.Zero, res.Sub(amount))
	l.touchReserved(accountID, market, asset)
	return nil
}

// Txn groups balance-changing ledger operations so a multi-step settlement can
// be undone. It holds the ledger's write lock from Begin until Commit or
// Rollback, so other ledger operations cannot interleave with the steps. Each
// step's applied delta is recorded, and Rollback applies the inverse deltas.
// Because nothing else ran in between, the inverse is exact.
type Txn struct {
	l    *Ledger
	undo []ledgerDelta
	done bool
}

type ledgerDelta struct {
	accountID string
	market    models.MarketType
	asset     string
	balance   fixedpoint.Fixed // change applied to the balance
	reserved  fixedpoint.Fixed // change actually applied to the reservation (after clamping)
}

// Begin starts a transaction and takes the ledger's write lock. Every other
// ledger method blocks until the transaction calls Commit or Rollback, so no
// reader or writer can observe the intermediate state. Callers must end the
// transaction on every path.
func (l *Ledger) Begin() *Txn {
	l.mu.Lock()
	return &Txn{l: l}
}

// Commit ends the transaction, keeping its changes, and releases the lock.
//
// Commit and Rollback end the transaction exactly once. A second call, or a
// Commit after Rollback (or the reverse), does nothing and returns
// ErrTxnFinished, so the lock is never released twice.
func (t *Txn) Commit() error {
	if t.done {
		return ErrTxnFinished
	}
	t.done = true
	t.undo = nil
	t.l.mu.Unlock()
	return nil
}

// ErrTxnFinished is returned when a finished transaction is used again.
var ErrTxnFinished = errors.New("ledger transaction already finished")

// Debit is Ledger.Debit, recorded so Rollback can reverse it. It runs under
// the lock taken by Begin.
func (t *Txn) Debit(accountID string, market models.MarketType, asset string, amount fixedpoint.Fixed) error {
	if t.done {
		return ErrTxnFinished
	}
	l := t.l
	bal := l.balances[accountID][market][asset]
	if bal.Sub(l.fundingHeld[ReservedKey{accountID, market, asset}]).LessThan(amount) {
		return fmt.Errorf("debit exceeds balance: account=%s market=%s asset=%s balance=%s amount=%s",
			accountID, market, asset, bal, amount)
	}
	l.ensure(accountID, market)
	res := l.reserved[accountID][market][asset]
	newRes := fixedpoint.Max(fixedpoint.Zero, res.Sub(amount))
	l.balances[accountID][market][asset] = bal.Sub(amount)
	l.reserved[accountID][market][asset] = newRes
	l.touchReserved(accountID, market, asset)
	t.undo = append(t.undo, ledgerDelta{accountID, market, asset, amount.Neg(), newRes.Sub(res)})
	return nil
}

// Credit is Ledger.Credit, recorded so Rollback can reverse it.
func (t *Txn) Credit(accountID string, market models.MarketType, asset string, amount fixedpoint.Fixed) error {
	if t.done {
		return ErrTxnFinished
	}
	l := t.l
	l.ensure(accountID, market)
	l.balances[accountID][market][asset] = l.balances[accountID][market][asset].Add(amount)
	t.undo = append(t.undo, ledgerDelta{accountID, market, asset, amount, fixedpoint.Zero})
	return nil
}

// Rollback reverses every recorded step in reverse order by applying the
// inverse of each recorded delta, then releases the lock. Because the lock was
// held since Begin, the inverse is exact. It returns an error if reversing a
// credit would leave a balance negative, which signals a bug rather than a
// silent loss. A call after Commit or Rollback returns ErrTxnFinished and
// changes nothing.
func (t *Txn) Rollback() error {
	if t.done {
		return ErrTxnFinished
	}
	t.done = true
	l := t.l
	var firstErr error
	for i := len(t.undo) - 1; i >= 0; i-- {
		d := t.undo[i]
		l.ensure(d.accountID, d.market)
		newBal := l.balances[d.accountID][d.market][d.asset].Sub(d.balance)
		if newBal.IsNegative() && firstErr == nil {
			firstErr = fmt.Errorf("rollback would make balance negative: account=%s market=%s asset=%s balance=%s",
				d.accountID, d.market, d.asset, newBal)
		}
		l.balances[d.accountID][d.market][d.asset] = newBal
		l.reserved[d.accountID][d.market][d.asset] = fixedpoint.Max(fixedpoint.Zero,
			l.reserved[d.accountID][d.market][d.asset].Sub(d.reserved))
		l.touchReserved(d.accountID, d.market, d.asset)
	}
	t.undo = nil
	l.mu.Unlock()
	return firstErr
}

// Credit adds amount to accountID's balance in the given market's pool.
// Called synchronously by settlement handlers after a fill.
func (l *Ledger) Credit(accountID string, market models.MarketType, asset string, amount fixedpoint.Fixed) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ensure(accountID, market)
	l.balances[accountID][market][asset] = l.balances[accountID][market][asset].Add(amount)
}

// TransferBetweenPools atomically moves amount of asset from accountID's
// fromMarket pool into its toMarket pool, in one critical section. This is the
// only way balance should ever move between an account's market pools — every
// other method operates within a single pool. Returns an error (leaving both
// pools untouched) when fromMarket's available balance is insufficient; a
// transfer can never draw on a reservation, matching how every other
// balance-reducing operation in this ledger behaves.
func (l *Ledger) TransferBetweenPools(accountID string, fromMarket, toMarket models.MarketType, asset string, amount fixedpoint.Fixed) error {
	if !amount.IsPositive() {
		return fmt.Errorf("transfer amount must be positive, got %s", amount)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ensure(accountID, fromMarket)
	l.ensure(accountID, toMarket)
	if l.available(accountID, fromMarket, asset).LessThan(amount) {
		return fmt.Errorf("insufficient %s for %s in %s: available=%s required=%s",
			asset, accountID, fromMarket, l.available(accountID, fromMarket, asset), amount)
	}
	l.balances[accountID][fromMarket][asset] = l.balances[accountID][fromMarket][asset].Sub(amount)
	l.balances[accountID][toMarket][asset] = l.balances[accountID][toMarket][asset].Add(amount)
	return nil
}

// ── helpers ───────────────────────────────────────────────────────────────────

func (l *Ledger) available(accountID string, market models.MarketType, asset string) fixedpoint.Fixed {
	bal := l.balances[accountID][market][asset]
	res := l.reserved[accountID][market][asset]
	v := bal.Sub(res).Sub(l.fundingHeld[ReservedKey{accountID, market, asset}])
	if v.IsNegative() {
		return fixedpoint.Zero
	}
	return v
}

func (l *Ledger) ensure(accountID string, market models.MarketType) {
	if l.balances[accountID] == nil {
		l.balances[accountID] = make(map[models.MarketType]map[string]fixedpoint.Fixed)
		l.reserved[accountID] = make(map[models.MarketType]map[string]fixedpoint.Fixed)
	}
	if l.balances[accountID][market] == nil {
		l.balances[accountID][market] = make(map[string]fixedpoint.Fixed)
		l.reserved[accountID][market] = make(map[string]fixedpoint.Fixed)
	}
}
