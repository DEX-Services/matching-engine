package risk

import (
	"sort"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

// ReservedKey identifies one reservation pool: account, market and asset.
type ReservedKey struct {
	Account string
	Market  models.MarketType
	Asset   string
}

// ReservedSnapshot is the reservation of one pool at a point in time. Ver is a
// ledger-wide counter that only increases, so a durable store can discard an
// older snapshot that arrives after a newer one.
type ReservedSnapshot struct {
	Key    ReservedKey
	Amount fixedpoint.Fixed
	Ver    uint64
}

// touchReserved records that a reservation pool changed. The caller holds l.mu.
func (l *Ledger) touchReserved(account string, market models.MarketType, asset string) {
	if l.dirty == nil {
		l.dirty = make(map[ReservedKey]uint64)
	}
	l.ver++
	l.dirty[ReservedKey{account, market, asset}] = l.ver
}

// DrainReserved returns the current reservation of every pool that changed
// since the last drain, and forgets them. If persisting the result fails the
// caller must hand it back through RequeueReserved so nothing is lost.
func (l *Ledger) DrainReserved() []ReservedSnapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.dirty) == 0 {
		return nil
	}
	out := make([]ReservedSnapshot, 0, len(l.dirty))
	for k, ver := range l.dirty {
		out = append(out, ReservedSnapshot{Key: k, Amount: l.reserved[k.Account][k.Market][k.Asset], Ver: ver})
	}
	l.dirty = nil
	sort.Slice(out, func(i, j int) bool { return out[i].Ver < out[j].Ver })
	return out
}

// RequeueReserved marks pools as changed again after a failed persist.
func (l *Ledger) RequeueReserved(snaps []ReservedSnapshot) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range snaps {
		if l.dirty == nil {
			l.dirty = make(map[ReservedKey]uint64)
		}
		if cur, ok := l.dirty[s.Key]; !ok || cur < s.Ver {
			l.dirty[s.Key] = s.Ver
		}
	}
}

// RestoreReservation rebuilds a reservation after a restart. The balance
// backfilled from the backend is net of its locks, so the locked amount is
// added back to the balance and then reserved; available stays unchanged.
func (l *Ledger) RestoreReservation(account string, market models.MarketType, asset string, amount fixedpoint.Fixed) error {
	if !amount.IsPositive() {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ensure(account, market)
	l.balances[account][market][asset] = l.balances[account][market][asset].Add(amount)
	l.reserved[account][market][asset] = l.reserved[account][market][asset].Add(amount)
	l.touchReserved(account, market, asset)
	return nil
}

// AllReserved returns every non-zero reservation. Used to compare the engine
// with the backend's locks.
func (l *Ledger) AllReserved() map[ReservedKey]fixedpoint.Fixed {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make(map[ReservedKey]fixedpoint.Fixed)
	for acct, markets := range l.reserved {
		for m, assets := range markets {
			for a, v := range assets {
				if v.IsPositive() {
					out[ReservedKey{acct, m, a}] = v
				}
			}
		}
	}
	return out
}

// SetVersionFloor makes every later change carry a version above floor, so a
// restarted engine's writes are never rejected as older than stored rows.
func (l *Ledger) SetVersionFloor(floor uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if floor > l.ver {
		l.ver = floor
	}
}
