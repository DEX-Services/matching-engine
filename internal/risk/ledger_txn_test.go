package risk

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

// TestTxn_DoubleFinishReturnsErrorWithoutUnlockingTwice checks the lifecycle
// rules: each transaction ends once, later Commit/Rollback calls return
// ErrTxnFinished, and the lock is released exactly once. A second unlock would
// panic, so reaching the end of the test proves the lock is not released twice.
func TestTxn_DoubleFinishReturnsErrorWithoutUnlockingTwice(t *testing.T) {
	cases := []struct {
		name  string
		steps func(tx *Txn) error
	}{
		{"double commit", func(tx *Txn) error {
			if err := tx.Commit(); err != nil {
				return err
			}
			return tx.Commit()
		}},
		{"double rollback", func(tx *Txn) error {
			if err := tx.Rollback(); err != nil {
				return err
			}
			return tx.Rollback()
		}},
		{"commit after rollback", func(tx *Txn) error {
			if err := tx.Rollback(); err != nil {
				return err
			}
			return tx.Commit()
		}},
		{"rollback after commit", func(tx *Txn) error {
			if err := tx.Commit(); err != nil {
				return err
			}
			return tx.Rollback()
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := NewLedger()
			l.Credit("a", models.Spot, "USDC", fixedpoint.FromInt64(100))
			tx := l.Begin()
			if err := tc.steps(tx); !errors.Is(err, ErrTxnFinished) {
				t.Fatalf("second finish: got %v, want ErrTxnFinished", err)
			}
			// The ledger must still be usable, which proves the lock is free.
			done := make(chan struct{})
			go func() {
				l.Credit("a", models.Spot, "USDC", fixedpoint.FromInt64(1))
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("ledger lock still held after transaction ended")
			}
		})
	}
}

// TestTxn_OperationsAfterFinishChangeNothing verifies that Debit and Credit
// on a finished transaction return ErrTxnFinished and leave balances alone.
func TestTxn_OperationsAfterFinishChangeNothing(t *testing.T) {
	l := NewLedger()
	l.Credit("a", models.Spot, "USDC", fixedpoint.FromInt64(100))
	tx := l.Begin()
	tx.Commit()

	if err := tx.Debit("a", models.Spot, "USDC", fixedpoint.FromInt64(10)); !errors.Is(err, ErrTxnFinished) {
		t.Errorf("debit after commit: got %v, want ErrTxnFinished", err)
	}
	if err := tx.Credit("a", models.Spot, "USDC", fixedpoint.FromInt64(10)); !errors.Is(err, ErrTxnFinished) {
		t.Errorf("credit after commit: got %v, want ErrTxnFinished", err)
	}
	if got := l.Balance("a", models.Spot, "USDC"); !got.Equal(fixedpoint.FromInt64(100)) {
		t.Errorf("balance changed by finished transaction: got %s", got)
	}
}

// TestTxn_ConcurrentReaderBlockedUntilFinish checks that a ledger read started
// during an open transaction waits for it to end, so it never sees the
// intermediate state.
func TestTxn_ConcurrentReaderBlockedUntilFinish(t *testing.T) {
	l := NewLedger()
	l.Credit("a", models.Spot, "USDC", fixedpoint.FromInt64(100))
	tx := l.Begin()
	if err := tx.Debit("a", models.Spot, "USDC", fixedpoint.FromInt64(40)); err != nil {
		t.Fatal(err)
	}

	var seen atomic.Value
	done := make(chan struct{})
	go func() {
		seen.Store(l.Balance("a", models.Spot, "USDC"))
		close(done)
	}()
	select {
	case <-done:
		t.Fatalf("reader ran during open transaction, saw %v", seen.Load())
	case <-time.After(50 * time.Millisecond):
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	<-done
	if got := seen.Load().(fixedpoint.Fixed); !got.Equal(fixedpoint.FromInt64(100)) {
		t.Errorf("reader saw %s after rollback, want 100", got)
	}
}
