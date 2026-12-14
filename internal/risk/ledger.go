// Package risk implements the in-memory balance ledger that is the authoritative
// source of truth for account balances during the lifetime of the engine process.
// Postgres is the asynchronous durable log — not the source of truth.
package risk

import (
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
	mu       sync.RWMutex
	balances map[string]map[models.MarketType]map[string]fixedpoint.Fixed // accountID → market → asset → total balance
	reserved map[string]map[models.MarketType]map[string]fixedpoint.Fixed // accountID → market → asset → soft-reserved amount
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
	return nil
}

// Release frees a previously reserved amount (on cancel or rejection) in the given market's pool.
func (l *Ledger) Release(accountID string, market models.MarketType, asset string, amount fixedpoint.Fixed) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ensure(accountID, market)
	cur := l.reserved[accountID][market][asset]
	l.reserved[accountID][market][asset] = fixedpoint.Max(fixedpoint.Zero, cur.Sub(amount))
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
		if l.balances[accountID][market][asset].LessThan(target) {
			return fmt.Errorf("insufficient %s for %s in %s: balance=%s required=%s", asset, accountID, market, l.balances[accountID][market][asset], target)
		}
	}
	for asset := range l.reserved[accountID][market] {
		if _, ok := targets[asset]; !ok {
			l.reserved[accountID][market][asset] = fixedpoint.Zero
		}
	}
	for asset, target := range targets {
		l.reserved[accountID][market][asset] = target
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
	if bal.LessThan(amount) {
		return fmt.Errorf("debit exceeds balance: account=%s market=%s asset=%s balance=%s amount=%s",
			accountID, market, asset, bal, amount)
	}
	l.balances[accountID][market][asset] = bal.Sub(amount)
	// Release reservation up to the debited amount, within this pool only.
	res := l.reserved[accountID][market][asset]
	l.reserved[accountID][market][asset] = fixedpoint.Max(fixedpoint.Zero, res.Sub(amount))
	return nil
}

// LedgerSnapshot is a point-in-time copy of the balances and reservations of
// a set of accounts. Multi-step settlement takes one before it starts so a
// failure part-way through can be rolled back in full.
type LedgerSnapshot struct {
	l        *Ledger
	balances map[string]map[models.MarketType]map[string]fixedpoint.Fixed
	reserved map[string]map[models.MarketType]map[string]fixedpoint.Fixed
}

// Snapshot captures the current balances and reservations of accountIDs.
func (l *Ledger) Snapshot(accountIDs ...string) *LedgerSnapshot {
	l.mu.RLock()
	defer l.mu.RUnlock()
	s := &LedgerSnapshot{
		l:        l,
		balances: make(map[string]map[models.MarketType]map[string]fixedpoint.Fixed),
		reserved: make(map[string]map[models.MarketType]map[string]fixedpoint.Fixed),
	}
	for _, id := range accountIDs {
		s.balances[id] = copyPools(l.balances[id])
		s.reserved[id] = copyPools(l.reserved[id])
	}
	return s
}

// Restore puts back the balances and reservations captured by Snapshot for
// every account it covers. Accounts absent at snapshot time are cleared.
func (s *LedgerSnapshot) Restore() {
	s.l.mu.Lock()
	defer s.l.mu.Unlock()
	for id, pools := range s.balances {
		setOrDelete(s.l.balances, id, pools)
	}
	for id, pools := range s.reserved {
		setOrDelete(s.l.reserved, id, pools)
	}
}

func setOrDelete(m map[string]map[models.MarketType]map[string]fixedpoint.Fixed, id string, pools map[models.MarketType]map[string]fixedpoint.Fixed) {
	if pools == nil {
		delete(m, id)
		return
	}
	m[id] = pools
}

func copyPools(src map[models.MarketType]map[string]fixedpoint.Fixed) map[models.MarketType]map[string]fixedpoint.Fixed {
	if src == nil {
		return nil
	}
	dst := make(map[models.MarketType]map[string]fixedpoint.Fixed, len(src))
	for market, assets := range src {
		dst[market] = make(map[string]fixedpoint.Fixed, len(assets))
		for asset, amount := range assets {
			dst[market][asset] = amount
		}
	}
	return dst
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
	v := bal.Sub(res)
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
