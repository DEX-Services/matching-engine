package idempotency

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestBegin_ConcurrentDuplicatesClaimExactlyOnce(t *testing.T) {
	r := NewRegistry(0)
	key := Key("acc-1", "client-1")

	const workers = 64
	var started, pending atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			switch st, _ := r.Begin(key, "fp"); st {
			case Started:
				started.Add(1)
			case Pending:
				pending.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	require.Equal(t, int32(1), started.Load(), "exactly one caller may execute the order")
	require.Equal(t, int32(workers-1), pending.Load())
}

func TestBegin_PendingThenDoneReturnsStoredOutcome(t *testing.T) {
	r := NewRegistry(0)
	key := Key("acc-1", "client-1")

	st, _ := r.Begin(key, "fp")
	require.Equal(t, Started, st)

	st, out := r.Begin(key, "fp")
	require.Equal(t, Pending, st)
	require.Nil(t, out, "no outcome exists while the attempt is running")

	r.Finish(key, "filled:3")
	st, out = r.Begin(key, "fp")
	require.Equal(t, Done, st)
	require.Equal(t, "filled:3", out)
}

// A second Finish must not overwrite the first recorded outcome, so a retry
// always sees what actually happened the first time.
func TestFinish_FirstOutcomeWins(t *testing.T) {
	r := NewRegistry(0)
	key := Key("acc-1", "client-1")
	r.Begin(key, "fp")
	r.Finish(key, "first")
	r.Finish(key, "second")

	st, out := r.Begin(key, "fp")
	require.Equal(t, Done, st)
	require.Equal(t, "first", out)
}

func TestKey_IsolatedPerAccount(t *testing.T) {
	r := NewRegistry(0)
	st1, _ := r.Begin(Key("acc-1", "same-id"), "fp")
	st2, _ := r.Begin(Key("acc-2", "same-id"), "fp")
	require.Equal(t, Started, st1)
	require.Equal(t, Started, st2, "the same client ID on another account is a different order")
}

func TestKey_AccountClientBoundaryIsUnambiguous(t *testing.T) {
	require.NotEqual(t, Key("ab", "c"), Key("a", "bc"))
}

// Pending keys are never pruned, so an attempt that is still running cannot
// be re-admitted. Done keys older than the retention are removed.
func TestPrune_RemovesOnlyExpiredDoneKeys(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	r := NewRegistry(time.Hour)
	r.now = func() time.Time { return now }

	r.Begin("old", "fp")
	r.Finish("old", "x")
	r.Begin("running", "fp")

	now = now.Add(2 * time.Hour)
	r.mu.Lock()
	r.pruneLocked()
	r.mu.Unlock()

	require.Equal(t, 1, r.Len())
	st, _ := r.Begin("running", "fp")
	require.Equal(t, Pending, st, "a running attempt must survive pruning")
}

func TestBegin_ConcurrentDistinctKeysAllStart(t *testing.T) {
	r := NewRegistry(0)
	var wg sync.WaitGroup
	var started atomic.Int32
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			key := Key("acc", string(rune('A'+i%26))+string(rune('a'+i/26)))
			if st, _ := r.Begin(key, "fp"); st == Started {
				started.Add(1)
			}
		}(i)
	}
	wg.Wait()
	require.Equal(t, int32(200), started.Load())
}

func TestRegistry_SameKeyDifferentFingerprintConflicts(t *testing.T) {
	r := NewRegistry(0)
	key := Key("acc-1", "id-1")
	if st, _ := r.Begin(key, "buy-1@100"); st != Started {
		t.Fatalf("first claim = %v, want Started", st)
	}
	r.Finish(key, "ok")
	if st, _ := r.Begin(key, "sell-9@50"); st != Conflict {
		t.Fatalf("reuse with different details = %v, want Conflict", st)
	}
	if st, out := r.Begin(key, "buy-1@100"); st != Done || out != "ok" {
		t.Fatalf("identical retry = %v %v, want Done ok", st, out)
	}
}
