//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

func recoveryFixture() RecoverySnapshot {
	return RecoverySnapshot{Version: 2, Verified: true, Symbol: testSymbol, ThroughSequence: 12, Orders: []RecoveryOrder{
		{OrderID: "a-second", UserID: "seller-second", Side: "SHORT", PolicyID: "policy", Version: 1, QuantityRaw: 500000000, OriginalQuantityRaw: 500000000, LimitPriceRaw: 10000000000, MaxPriceRaw: 10000000000, Leverage: 10, RiskRaw: 50000000, Priority: 4, TimeInForce: "GTC"},
		{OrderID: "z-first", UserID: "seller-first", Side: "SHORT", PolicyID: "policy", Version: 3, QuantityRaw: 500000000, OriginalQuantityRaw: 800000000, LimitPriceRaw: 10000000000, MaxPriceRaw: 10000000000, Leverage: 10, RiskRaw: 50000000, Priority: 2, TimeInForce: "GTC"},
	}, Lots: []RecoveryLot{{LotID: "older-lot-lease", UserID: "seller-first", Side: "SHORT", PolicyID: "policy", Version: 4, QuantityRaw: 300000000, EntryNotionalRaw: 300000000, RiskRaw: 30000000, FeeRaw: 6000000}}}
}
func recoveryTestClient(t *testing.T) *Client {
	t.Helper()
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var c Command
		if e := json.NewDecoder(r.Body).Decode(&c); e != nil || r.Header.Get("X-Engine-Secret") != testKey {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(Result{EffectID: c.EffectID, Kind: c.Kind, Symbol: c.Symbol, EvidenceID: c.EvidenceID, IncidentID: c.IncidentID, Version: 4, Status: "applied"})
	}))
	t.Cleanup(h.Close)
	c, e := NewClient(h.URL, testKey)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(c.Close)
	return c
}
func TestVerifiedBookRebuildKeepsSamePricePriorityAndFilledSize(t *testing.T) {
	c := recoveryTestClient(t)
	w := &bookEvidence{}
	snapshot := recoveryFixture()
	created := time.Unix(1720000000, 0).UTC()
	updated := created.Add(time.Minute)
	snapshot.Orders[1].CreatedAt = created
	snapshot.Orders[1].UpdatedAt = updated
	for run := 0; run < 2; run++ {
		r, e := RestoreVerifiedBook(context.Background(), snapshot, w, c)
		if e != nil {
			t.Fatal(e)
		}
		orders := r.Engine.AllOrders()
		if len(orders) != 2 {
			r.Engine.Stop()
			t.Fatalf("unexpected restored orders: %d", len(orders))
		}
		for _, o := range orders {
			if o.ID == "z-first" && (!o.CreatedAt.Equal(created) || !o.UpdatedAt.Equal(updated) || o.PriorityAt.Equal(created) || o.Filled != fixedpoint.FromInt64(int64(3+run)) || o.RemainingQty() != fixedpoint.FromInt64(int64(5-run)) || o.Status != models.StatusPartiallyFilled) {
				r.Engine.Stop()
				t.Fatalf("partial order damaged: %+v", o)
			}
		}
		q := fixedpoint.MustFromString("1")
		if e = r.Settlement.Bind(Binding{"buy-fresh", "buyer", "new-buy-lot", models.Buy, 1, q, false}); e != nil {
			r.Engine.Stop()
			t.Fatal(e)
		}
		fills, _, e := r.Engine.SubmitSnapshot(order("buy-fresh", "buyer", models.Buy, "1", false, false))
		if e != nil || len(fills) != 1 || fills[0].MakerOrderID != "z-first" {
			r.Engine.Stop()
			t.Fatalf("restored FIFO selected wrong maker: %v %+v", e, fills)
		}
		w.mu.Lock()
		got := w.x
		w.mu.Unlock()
		if got.SellVersion != int64(3+run) || got.SellOrderID != "z-first" || got.SellLotID != allocatedLot(ReleaseOpeningLotBase(testSymbol, "seller-first", "z-first"), fills[0].ID) {
			r.Engine.Stop()
			t.Fatalf("restored sell proof inconsistent: %+v", got)
		}
		r.Engine.Stop()
		// Independently project the successful fill as the next snapshot's
		// durable state; a restart does not reset version or filled quantity.
		snapshot.Orders[1].QuantityRaw -= int64(q)
		snapshot.Orders[1].Version++
		snapshot.ThroughSequence++
	}
}
func TestVerifiedBookRejectsUnsafeSnapshotsAndBindsOnlyOwnedLot(t *testing.T) {
	c := recoveryTestClient(t)
	for _, tc := range []struct {
		name   string
		mutate func(*RecoverySnapshot)
	}{
		{"unverified", func(s *RecoverySnapshot) { s.Verified = false }},
		{"zero-watermark", func(s *RecoverySnapshot) { s.ThroughSequence = 0 }},
		{"bad-version", func(s *RecoverySnapshot) { s.Version = 1 }},
		{"ambiguous-priority", func(s *RecoverySnapshot) { s.Orders[1].Priority = s.Orders[0].Priority }},
		{"unsettled-IOC", func(s *RecoverySnapshot) { s.Orders[0].TimeInForce = "IOC" }},
		{"crossed", func(s *RecoverySnapshot) { s.Orders[0].Side = "LONG" }},
		{"extra-filled", func(s *RecoverySnapshot) { s.Orders[0].OriginalQuantityRaw-- }},
		{"stale-partial", func(s *RecoverySnapshot) { s.Orders[1].Version = 1 }},
		{"duplicate-lot", func(s *RecoverySnapshot) { s.Lots = append(s.Lots, s.Lots[0]) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := recoveryFixture()
			tc.mutate(&s)
			r, e := RestoreVerifiedBook(context.Background(), s, &bookEvidence{}, c)
			if e == nil || r != nil {
				if r != nil {
					r.Engine.Stop()
				}
				t.Fatalf("unsafe reconstruction %s succeeded", tc.name)
			}
		})
	}
	r, e := RestoreVerifiedBook(context.Background(), recoveryFixture(), &bookEvidence{}, c)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Engine.Stop()
	p := fixedpoint.MustFromString("100")
	if _, _, e = r.RecoveredReduceOnly("reduce", "another-user", "older-lot-lease", 100000000, p); e == nil {
		t.Fatal("cross-wallet reducer accepted")
	}
	if _, _, e = r.RecoveredReduceOnly("reduce", "seller-first", "older-lot-lease", 300000001, p); e == nil {
		t.Fatal("excess quantity accepted")
	}
	o, b, e := r.RecoveredReduceOnly("reduce", "seller-first", "older-lot-lease", 100000000, p)
	if e != nil || b.Version != 4 || b.Remaining != 300000000 || o.ReduceOnlyGeneration != "older-lot-lease" || o.Side != models.Buy || o.TimeInForce != models.IOCInForce {
		t.Fatalf("invalid reconstruction of reducer origin: %+v %+v %v", o, b, e)
	}
	if e = r.Settlement.Bind(b); e != nil {
		t.Fatal(e)
	}
	if q, g := r.Settlement.ReduceOnlyCapacity(o); q != 300000000 || g != "older-lot-lease" {
		t.Fatalf("bad native reduce capacity %v %q", q, g)
	}
}
