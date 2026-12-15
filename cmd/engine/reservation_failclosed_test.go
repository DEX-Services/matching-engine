package main

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/dex/matching-engine/internal/clientorder"
	"github.com/dex/matching-engine/internal/events"
)

// dupOrder is rejected by the pipeline with 400 (reduce-only, no position).
// A 400 therefore proves the pipeline ran, and a 503 proves it did not.

// Without a reservation store, a request with a clientOrderId must not match.
func TestFailClosed_NilStoreRejectsProtectedOrder(t *testing.T) {
	bus := events.NewBus()
	d := newTestSubmitDeps(bus)
	d.reservations = nil
	_, _, st, err := submitOrderPipeline(context.Background(), d, dupOrder("cli-nil"), "")
	if err == nil || st != http.StatusServiceUnavailable {
		t.Fatalf("nil store: status=%d err=%v, want 503 and no matching", st, err)
	}
}

// When Postgres is unavailable the store is Unavailable. Protected requests
// get 503 and never reach the pipeline, on the first attempt and on retry.
func TestFailClosed_UnavailableStoreRejectsProtectedOrder(t *testing.T) {
	bus := events.NewBus()
	d := newTestSubmitDeps(bus)
	d.reservations = clientorder.Unavailable{Reason: errors.New("connection refused")}
	for i := 0; i < 2; i++ {
		_, _, st, err := submitOrderPipeline(context.Background(), d, dupOrder("cli-down"), "")
		if err == nil || st != http.StatusServiceUnavailable {
			t.Fatalf("attempt %d: status=%d err=%v, want 503", i+1, st, err)
		}
	}
}

// Requests without a clientOrderId are unaffected by a missing store. They
// still reach the pipeline and are rejected by its own checks (400).
func TestFailClosed_NoClientIDStillRunsPipeline(t *testing.T) {
	bus := events.NewBus()
	d := newTestSubmitDeps(bus)
	d.reservations = clientorder.Unavailable{Reason: errors.New("connection refused")}
	_, _, st, _ := submitOrderPipeline(context.Background(), d, dupOrder(""), "")
	if st != http.StatusBadRequest {
		t.Fatalf("no-ID order status=%d, want 400 from the pipeline", st)
	}
}

// uncertainStore loses the first response after the database commits it: the
// row is written, but the caller sees an error. Later calls behave normally.
type uncertainStore struct {
	inner *clientorder.MemoryStore
	calls *int32
}

func (u uncertainStore) Reserve(ctx context.Context, account, cid, fp string) (bool, clientorder.Record, error) {
	claimed, rec, err := u.inner.Reserve(ctx, account, cid, fp)
	if err != nil {
		return false, clientorder.Record{}, err
	}
	if atomic.AddInt32(u.calls, 1) == 1 {
		return false, clientorder.Record{}, errors.New("response lost after commit")
	}
	return claimed, rec, nil
}

func (u uncertainStore) Finalize(ctx context.Context, account, cid string, out clientorder.Outcome) error {
	return u.inner.Finalize(ctx, account, cid, out)
}

// An uncertain write must not match the order. The attempt returns 503, and
// a retry is refused as pending instead of creating a second order.
func TestFailClosed_UncertainWriteDoesNotMatch(t *testing.T) {
	bus := events.NewBus()
	d := newTestSubmitDeps(bus)
	inner := clientorder.NewMemoryStore()
	var calls int32
	d.reservations = uncertainStore{inner: inner, calls: &calls}

	_, _, st1, err1 := submitOrderPipeline(context.Background(), d, dupOrder("cli-uncertain"), "")
	if err1 == nil || st1 != http.StatusServiceUnavailable {
		t.Fatalf("uncertain write: status=%d err=%v, want 503 and no matching", st1, err1)
	}
	_, _, st2, _ := submitOrderPipeline(context.Background(), d, dupOrder("cli-uncertain"), "")
	if st2 != http.StatusConflict {
		t.Fatalf("retry after uncertain write: status=%d, want 409 (pending, not resubmitted)", st2)
	}
	if inner.Len() != 1 {
		t.Fatalf("expected one pending row left for reconciliation, got %d", inner.Len())
	}
}
