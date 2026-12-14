// Package idempotency makes order submission exactly-once per
// (account, clientOrderID) within one process lifetime.
//
// Begin is an atomic check-and-claim: exactly one concurrent caller for a key
// receives Started, every other caller sees Pending (while the first is still
// running) or Done (with the stored outcome). A retry therefore never executes
// the order a second time, and the stored outcome is returned instead.
//
// The registry lives in memory. After a restart it is empty, so a retry of an
// order submitted before the restart is not recognised here. Durable outcome
// lookup from the order store is the recovery path for that case and is
// tracked separately. Keys are never released after an attempt starts, even
// when the attempt fails or panics: the outcome is either stored (Done) or the
// key stays Pending, and a Pending key is refused rather than retried.
package idempotency

import (
	"sync"
	"time"
)

// State is the result of Begin.
type State int

const (
	// Started means the caller now owns the key and must call Finish.
	Started State = iota
	// Pending means another attempt for this key is still running.
	Pending
	// Done means an earlier attempt finished and its outcome is returned.
	Done
	// Conflict means the key was already used for a request with a different
	// fingerprint. The caller must reject it and must not execute it.
	Conflict
)

// Outcome is an opaque result recorded for a finished attempt. The caller
// chooses its type; the registry does not inspect it.
type Outcome any

type entry struct {
	fingerprint string
	done        bool
	outcome     Outcome
	finishedAt  time.Time
}

// Registry is safe for concurrent use.
type Registry struct {
	mu        sync.Mutex
	entries   map[string]*entry
	retention time.Duration
	now       func() time.Time
	begins    int
}

// NewRegistry returns a registry that keeps finished outcomes for retention.
// A zero retention keeps them for the life of the process.
func NewRegistry(retention time.Duration) *Registry {
	return &Registry{entries: make(map[string]*entry), retention: retention, now: time.Now}
}

// Key builds the registry key for an account and client order ID.
func Key(accountID, clientOrderID string) string {
	return accountID + "\x00" + clientOrderID
}

// Begin atomically claims key for a request with the given fingerprint. It
// returns Started for the first caller. For later callers it returns Conflict
// if the fingerprint differs, and otherwise Pending or Done with the stored
// outcome.
func (r *Registry) Begin(key, fingerprint string) (State, Outcome) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.begins++
	if r.begins%1024 == 0 {
		r.pruneLocked()
	}
	if e, ok := r.entries[key]; ok {
		if e.fingerprint != fingerprint {
			return Conflict, nil
		}
		if e.done {
			return Done, e.outcome
		}
		return Pending, nil
	}
	r.entries[key] = &entry{fingerprint: fingerprint}
	return Started, nil
}

// Finish records the outcome of the attempt that claimed key. The key then
// returns Done for every later Begin until it is pruned.
func (r *Registry) Finish(key string, outcome Outcome) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.entries[key]
	if !ok || e.done {
		return
	}
	e.done = true
	e.outcome = outcome
	e.finishedAt = r.now()
}

// Len reports the number of tracked keys, for tests and metrics.
func (r *Registry) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.entries)
}

func (r *Registry) pruneLocked() {
	if r.retention <= 0 {
		return
	}
	cutoff := r.now().Add(-r.retention)
	for k, e := range r.entries {
		if e.done && e.finishedAt.Before(cutoff) {
			delete(r.entries, k)
		}
	}
}
