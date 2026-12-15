package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/dex/matching-engine/internal/clientorder"
	"github.com/dex/matching-engine/internal/events"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

// replayDeps wires submitDeps with the in-memory reservation store.
func replayDeps(t *testing.T) submitDeps {
	t.Helper()
	d := newTestSubmitDeps(events.NewBus())
	d.reservations = clientorder.NewMemoryStore()
	return d
}

func replayOrder(id string, qty int64) *models.Order {
	o := &models.Order{
		ClientOrderID: id,
		Symbol:        "BTC-BI2XUSD",
		Side:          models.Buy,
		Type:          models.Market,
		Quantity:      fixedpoint.FromInt64(qty),
		AccountID:     "trader",
	}
	return o
}

// stubRun returns a run function that counts invocations and yields the
// given outcome. A test fails if the matching step runs more than once.
func stubRun(t *testing.T, calls *int, status int, err error, trades []*models.Trade) orderRun {
	return func() (*models.Order, []*models.Trade, int, error) {
		*calls++
		if *calls > 1 {
			t.Fatalf("matching step ran %d times for one clientOrderId", *calls)
		}
		return &models.Order{Quantity: fixedpoint.FromInt64(1)}, trades, status, err
	}
}

func renderFor(o *models.Order) orderRender { return orderRenderer(o) }

// Identical retries after a completed outcome must return the stored bytes
// and never run matching again. Covers filled, partial, rejected outcomes.
func TestOutcomeReplay_IdenticalRetryReturnsStoredBytes(t *testing.T) {
	cases := []struct {
		name   string
		status int
		err    error
		trades []*models.Trade
	}{
		{"filled", http.StatusOK, nil, []*models.Trade{{ID: "t1"}}},
		{"partial", http.StatusOK, nil, []*models.Trade{{ID: "t2"}}},
		{"rejected", http.StatusBadRequest, errString("insufficient margin"), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := replayDeps(t)
			ctx := context.Background()
			id := "cid-" + tc.name
			calls := 0
			o := replayOrder(id, 1)
			st1, b1 := submitOrderReplayableWith(ctx, d, o, "", renderFor(o), stubRun(t, &calls, tc.status, tc.err, tc.trades))

			o2 := replayOrder(id, 1)
			st2, b2 := submitOrderReplayableWith(ctx, d, o2, "", renderFor(o2), stubRun(t, &calls, tc.status, tc.err, tc.trades))

			if calls != 1 {
				t.Fatalf("matching ran %d times, want 1", calls)
			}
			if st1 != st2 || !bytes.Equal(b1, b2) {
				t.Fatalf("retry differs: first (%d %q) second (%d %q)", st1, b1, st2, b2)
			}
		})
	}
}

// Attached orders: the replayed body must be the body the first caller saw,
// including the 400 status for a leg failure after the entry was submitted.
func TestOutcomeReplay_AttachedLegFailureReplaysSameStatus(t *testing.T) {
	d := replayDeps(t)
	ctx := context.Background()
	calls := 0
	o := replayOrder("cid-attached", 1)
	body := []byte(`{"entry":{"status":"filled"},"legError":"tp rejected"}`)
	render := func(*models.Order, []*models.Trade, int, error) (int, []byte) {
		return http.StatusBadRequest, body
	}
	run := stubRun(t, &calls, http.StatusBadRequest, nil, []*models.Trade{{ID: "t3"}})
	st1, b1 := submitOrderReplayableWith(ctx, d, o, "", render, run)

	st2, b2 := submitOrderReplayableWith(ctx, d, replayOrder("cid-attached", 1), "", render, run)
	if calls != 1 {
		t.Fatalf("matching ran %d times, want 1", calls)
	}
	if st1 != http.StatusBadRequest || st2 != st1 || !bytes.Equal(b1, b2) {
		t.Fatalf("replay mismatch: first (%d %q) second (%d %q)", st1, b1, st2, b2)
	}
}

// A retry with a different payload under the same ID must be a conflict,
// and must not return or re-run the original outcome.
func TestOutcomeReplay_ConflictingPayloadRejected(t *testing.T) {
	d := replayDeps(t)
	ctx := context.Background()
	calls := 0
	o := replayOrder("cid-conflict", 1)
	submitOrderReplayableWith(ctx, d, o, "", renderFor(o), stubRun(t, &calls, http.StatusOK, nil, nil))

	other := replayOrder("cid-conflict", 2)
	st, body := submitOrderReplayableWith(ctx, d, other, "", renderFor(other), stubRun(t, &calls, http.StatusOK, nil, nil))
	if st != http.StatusConflict {
		t.Fatalf("conflicting payload status = %d, want 409", st)
	}
	var got struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &got); err != nil || got.Code != CodeClientOrderConflict {
		t.Fatalf("conflict body = %q, want JSON code %q", body, CodeClientOrderConflict)
	}
	if calls != 1 {
		t.Fatalf("matching ran %d times, want 1", calls)
	}
}

// A done row written before bodies were stored must fail closed, never resubmit.
func TestOutcomeReplay_LegacyDoneRowWithoutBodyFailsClosed(t *testing.T) {
	st, body := replayStored(replayOrder("cid-legacy", 1), clientorder.Record{State: clientorder.StateDone})
	if st != http.StatusConflict {
		t.Fatalf("legacy row status = %d, want 409", st)
	}
	if !bytes.Contains(body, []byte(CodeClientOrderPending)) {
		t.Fatalf("legacy body = %q, want code %q", body, CodeClientOrderPending)
	}
	if !bytes.Contains(body, []byte("not resubmitted")) {
		t.Fatalf("legacy body = %q, want a not-resubmitted message", body)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

// A malformed clientOrderId is rejected before any reservation exists, so the
// rejection is provable and carries the stable order_rejected code.
func TestOutcomeReplay_InvalidIDIsProvablyRejected(t *testing.T) {
	d := replayDeps(t)
	calls := 0
	o := replayOrder("bad id with spaces", 1)
	st, body := submitOrderReplayableWith(context.Background(), d, o, "", renderFor(o), stubRun(t, &calls, http.StatusOK, nil, nil))
	if st != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", st)
	}
	var got struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &got); err != nil || got.Code != CodeOrderRejected {
		t.Fatalf("body = %q, want JSON code %q", body, CodeOrderRejected)
	}
	if calls != 0 {
		t.Fatalf("matching ran %d times for a rejected ID, want 0", calls)
	}
}
