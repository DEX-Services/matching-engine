package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/dex/matching-engine/internal/attached"
	"github.com/dex/matching-engine/internal/clientorder"
	"github.com/dex/matching-engine/internal/events"
)

const attachedSecret = "test-engine-secret"

// attachedRequest posts a futures LIMIT entry with a take-profit leg through
// the real attachedOrderHandler (auth wrapper included).
func attachedRequest(t *testing.T, h http.HandlerFunc, clientID string) *httptest.ResponseRecorder {
	t.Helper()
	q := url.Values{
		"account": {"acct-att"}, "symbol": {"BTC-USDC"}, "market": {"FUTURES"},
		"side": {"BUY"}, "type": {"LIMIT"}, "price": {"50000"}, "qty": {"0.1"},
		"leverage": {"10"}, "marginMode": {"isolated"},
		"tpPrice": {"55000"},
	}
	if clientID != "" {
		q.Set("clientOrderId", clientID)
	}
	req := httptest.NewRequest(http.MethodPost, "/attached-order?"+q.Encode(), nil)
	req.Header.Set("X-Engine-Secret", attachedSecret)
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

func attachedHandlerDeps(t *testing.T, store clientorder.Store) (submitDeps, http.HandlerFunc, *attached.Registry) {
	t.Helper()
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", attachedSecret)
	d := newTestSubmitDeps(events.NewBus())
	d.reservations = store
	reg := attached.NewRegistry()
	return d, attachedOrderHandler(d, reg), reg
}

// Database unavailable: a protected attached order gets 503, never reaches
// Execute, and registers no TP/SL group.
func TestAttachedFailClosed_UnavailableStore(t *testing.T) {
	_, h, reg := attachedHandlerDeps(t, clientorder.Unavailable{Reason: errors.New("db down")})
	rec := attachedRequest(t, h, "att-down-1")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%q, want 503", rec.Code, rec.Body.String())
	}
	if g := reg.GroupsFor("acct-att", "BTC-USDC"); len(g) != 0 {
		t.Fatalf("expected no TP/SL group registered, got %d", len(g))
	}
}

// Database loss during submission: the store fails on the reservation write.
// The entry is not matched and no group is registered.
type failingStore struct{ clientorder.Store }

func (failingStore) Reserve(context.Context, string, string, string) (bool, clientorder.Record, error) {
	return false, clientorder.Record{}, errors.New("connection reset during insert")
}

func TestAttachedFailClosed_ReserveFailureNoGroup(t *testing.T) {
	_, h, reg := attachedHandlerDeps(t, failingStore{clientorder.NewMemoryStore()})
	rec := attachedRequest(t, h, "att-loss-1")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d, want 503", rec.Code)
	}
	if g := reg.GroupsFor("acct-att", "BTC-USDC"); len(g) != 0 {
		t.Fatalf("expected no group after reserve failure, got %d", len(g))
	}
}

// Uncertain write through the attached path: the first insert commits but the
// response is lost. The attempt is 503 with no group. A retry under the same ID
// is refused as pending (409) and must not run Execute again.
type lostAfterCommit struct {
	inner *clientorder.MemoryStore
	calls *int32
}

func (u lostAfterCommit) Reserve(ctx context.Context, a, c, f string) (bool, clientorder.Record, error) {
	claimed, rec, err := u.inner.Reserve(ctx, a, c, f)
	if err != nil {
		return false, clientorder.Record{}, err
	}
	if atomic.AddInt32(u.calls, 1) == 1 {
		return false, clientorder.Record{}, errors.New("response lost after commit")
	}
	return claimed, rec, nil
}

func (u lostAfterCommit) Finalize(ctx context.Context, a, c string, o clientorder.Outcome) error {
	return u.inner.Finalize(ctx, a, c, o)
}

func TestAttachedFailClosed_UncertainWriteThenRetry(t *testing.T) {
	var calls int32
	inner := clientorder.NewMemoryStore()
	_, h, reg := attachedHandlerDeps(t, lostAfterCommit{inner: inner, calls: &calls})

	first := attachedRequest(t, h, "att-uncertain-1")
	if first.Code != http.StatusServiceUnavailable {
		t.Fatalf("first attempt status=%d, want 503", first.Code)
	}
	second := attachedRequest(t, h, "att-uncertain-1")
	if second.Code != http.StatusConflict {
		t.Fatalf("retry status=%d, want 409 (pending, not resubmitted)", second.Code)
	}
	if g := reg.GroupsFor("acct-att", "BTC-USDC"); len(g) != 0 {
		t.Fatalf("expected no group from an uncertain write, got %d", len(g))
	}
}

// Without a client ID the attached path is unprotected but still runs. This
// makes sure the fail-closed gate does not affect legacy callers.
func TestAttachedFailClosed_NoClientIDNotBlocked(t *testing.T) {
	_, h, _ := attachedHandlerDeps(t, clientorder.Unavailable{Reason: errors.New("db down")})
	rec := attachedRequest(t, h, "")
	if rec.Code == http.StatusServiceUnavailable {
		t.Fatalf("no-ID attached order was blocked by the reservation gate")
	}
}
