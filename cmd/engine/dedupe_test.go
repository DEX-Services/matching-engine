package main

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/clientorder"
	"github.com/dex/matching-engine/internal/events"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/google/uuid"
)

// dupOrder is a reduce-only order with no position. It is rejected before the
// book is reached, which keeps the duplicate tests independent of matching.
func dupOrder(clientID string) *models.Order {
	return &models.Order{
		ID: uuid.NewString(), ClientOrderID: clientID,
		AccountID: "acct-dup", Symbol: "BTC-USDC", Market: models.Futures,
		Side: models.Sell, Type: models.Market, Quantity: fixedpoint.FromInt64(1),
		ReduceOnly: true, TimeInForce: models.GTC, Status: models.StatusPending, CreatedAt: time.Now(),
	}
}

func countRejectedEvents(ch <-chan *models.Event) int {
	n := 0
	for {
		select {
		case e := <-ch:
			if e.Type == models.EventOrderRejected {
				n++
			}
		default:
			return n
		}
	}
}

// A retry after the first attempt finished must return the stored result and
// must not run the pipeline again, so no second rejection event is published.
func TestSubmitDedupe_RetryAfterFinishReturnsStoredOutcome(t *testing.T) {
	bus := events.NewBus()
	ch := bus.Subscribe(64)
	d := newTestSubmitDeps(bus)
	d.reservations = clientorder.NewMemoryStore()

	_, _, st1, err1 := submitOrderPipeline(context.Background(), d, dupOrder("cli-1"), "")
	_, _, st2, err2 := submitOrderPipeline(context.Background(), d, dupOrder("cli-1"), "")

	if err1 == nil || err2 == nil {
		t.Fatalf("both attempts must return the stored rejection, got %v / %v", err1, err2)
	}
	if st1 != http.StatusBadRequest || st2 != st1 {
		t.Fatalf("retry status = %d, want the stored %d", st2, st1)
	}
	if got := countRejectedEvents(ch); got != 1 {
		t.Fatalf("published %d rejection events for one order, want 1", got)
	}
}

// While the first attempt is still running, a duplicate is refused with 409
// and nothing is executed for it.
func TestSubmitDedupe_PendingDuplicateIsRefused(t *testing.T) {
	bus := events.NewBus()
	ch := bus.Subscribe(64)
	d := newTestSubmitDeps(bus)
	d.reservations = clientorder.NewMemoryStore()

	// Simulate an in-flight attempt that has reserved the key but not finished.
	fp, err := clientorder.Fingerprint(dupOrder("cli-2"), clientorder.Extras{})
	if err != nil {
		t.Fatal(err)
	}
	if claimed, _, _ := d.reservations.Reserve(context.Background(), "acct-dup", "cli-2", fp); !claimed {
		t.Fatal("setup: reservation not claimed")
	}

	_, _, status, err := submitOrderPipeline(context.Background(), d, dupOrder("cli-2"), "")
	if err == nil || status != http.StatusConflict {
		t.Fatalf("pending duplicate: status=%d err=%v, want 409", status, err)
	}
	if got := countRejectedEvents(ch); got != 0 {
		t.Fatalf("a refused duplicate must not run the pipeline, got %d events", got)
	}
}

// Many concurrent submissions with one client ID must run the pipeline once.
// This is the race the simple lookup-then-submit approach could not prevent.
func TestSubmitDedupe_ConcurrentDuplicatesExecuteOnce(t *testing.T) {
	bus := events.NewBus()
	ch := bus.Subscribe(256)
	d := newTestSubmitDeps(bus)
	d.reservations = clientorder.NewMemoryStore()

	const workers = 32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _, _, _ = submitOrderPipeline(context.Background(), d, dupOrder("cli-race"), "")
		}()
	}
	close(start)
	wg.Wait()

	if got := countRejectedEvents(ch); got != 1 {
		t.Fatalf("published %d rejection events across %d concurrent duplicates, want exactly 1", got, workers)
	}
}

// Orders without a client ID bypass the registry, so existing callers are unchanged.
func TestSubmitDedupe_NoClientIDBypassesRegistry(t *testing.T) {
	bus := events.NewBus()
	ch := bus.Subscribe(64)
	d := newTestSubmitDeps(bus)
	store := clientorder.NewMemoryStore()
	d.reservations = store

	for i := 0; i < 2; i++ {
		_, _, _, _ = submitOrderPipeline(context.Background(), d, dupOrder(""), "")
	}
	if got := countRejectedEvents(ch); got != 2 {
		t.Fatalf("orders without a client ID must each run, got %d events", got)
	}
	if store.Len() != 0 {
		t.Fatalf("no reservation should be recorded without a client ID, have %d", store.Len())
	}
}

func TestValidateClientOrderID(t *testing.T) {
	// UUIDs are what the frontend generates; they must keep working.
	for _, ok := range []string{"", "a", "order-1_x", "3f2b8c1e-9d4a-4b6e-8f0a-1c2d3e4f5a6b", strings.Repeat("a", 64)} {
		if err := validateClientOrderID(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"has space", "semi;colon", "slash/x", strings.Repeat("a", 65), "é"} {
		if err := validateClientOrderID(bad); err == nil {
			t.Errorf("%q accepted, want rejection", bad)
		}
	}
}

// IDs with '.' or ':' were accepted before the backend narrowed its rule.
// They must still pass validation so stored records stay reachable.
func TestValidateClientOrderID_LegacyIDsStillAccepted(t *testing.T) {
	for _, legacy := range []string{"order-1.2", "dot.id", "colon:id", "bot:mm.1:42"} {
		if err := validateClientOrderID(legacy); err != nil {
			t.Errorf("legacy ID %q rejected, stored records would become unreachable: %v", legacy, err)
		}
	}
}

// Reusing a clientOrderId for a different order must be refused with 409 and
// must not run the pipeline or publish events for the second order.
func TestSubmitDedupe_SameIDDifferentDetailsConflicts(t *testing.T) {
	bus := events.NewBus()
	ch := bus.Subscribe(64)
	d := newTestSubmitDeps(bus)
	d.reservations = clientorder.NewMemoryStore()

	_, _, _, _ = submitOrderPipeline(context.Background(), d, dupOrder("cli-c"), "")
	other := dupOrder("cli-c")
	other.Quantity = fixedpoint.FromInt64(2)
	_, _, st, err := submitOrderPipeline(context.Background(), d, other, "")
	if err == nil || st != http.StatusConflict {
		t.Fatalf("different details under same ID = %d %v, want 409", st, err)
	}
	if got := countRejectedEvents(ch); got != 1 {
		t.Fatalf("published %d rejection events, want 1 (second must not execute)", got)
	}
}

// Fields that change execution or settlement must change the fingerprint.
// Before this fix, TimeInForce, MarginMode and ComboLegs were ignored, so a
// reused ID with a different IOC/GTC or combo definition replayed silently.
func TestOrderFingerprint_CoversBehaviorFields(t *testing.T) {
	fpOf := func(o *models.Order) string {
		fp, err := clientorder.Fingerprint(o, clientorder.Extras{})
		if err != nil {
			t.Fatal(err)
		}
		return fp
	}
	base := dupOrder("cli-fp")
	base.TimeInForce = models.GTC
	baseFP := fpOf(base)

	cases := map[string]func(o *models.Order){
		"timeInForce": func(o *models.Order) { o.TimeInForce = models.GFD },
		"marginMode":  func(o *models.Order) { o.MarginMode = "CROSS" },
		"comboLegs": func(o *models.Order) {
			o.ComboLegs = []models.ComboLeg{{Symbol: "A", Ratio: 1}, {Symbol: "B", Ratio: -1}}
		},
		"quoteCurrency": func(o *models.Order) { o.QuoteCurrency = "USDT" },
	}
	for name, mutate := range cases {
		o := dupOrder("cli-fp")
		o.TimeInForce = models.GTC
		mutate(o)
		if fpOf(o) == baseFP {
			t.Errorf("fingerprint unchanged when %s differs", name)
		}
	}
}

// A malformed clientOrderId is rejected before any state is claimed.
func TestSubmitDedupe_InvalidIDRejectedBeforeClaim(t *testing.T) {
	bus := events.NewBus()
	d := newTestSubmitDeps(bus)
	store := clientorder.NewMemoryStore()
	d.reservations = store
	_, _, st, err := submitOrderPipeline(context.Background(), d, dupOrder("bad id!"), "")
	if err == nil || st != http.StatusBadRequest {
		t.Fatalf("invalid ID = %d %v, want 400", st, err)
	}
	if store.Len() != 0 {
		t.Fatalf("invalid ID reserved %d keys, want 0", store.Len())
	}
}
