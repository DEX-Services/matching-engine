package clientorder

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

func baseOrder() *models.Order {
	return &models.Order{
		Symbol:      "BTC-PERP",
		Market:      models.Futures,
		Side:        models.Buy,
		Type:        models.Market,
		TimeInForce: models.GTC,
		Quantity:    fixedpoint.FromInt64(1),
		Budget:      fixedpoint.FromInt64(10),
		Leverage:    10,
	}
}

func fpOf(t *testing.T, o *models.Order, ex Extras) string {
	t.Helper()
	fp, err := Fingerprint(o, ex)
	if err != nil {
		t.Fatalf("Fingerprint: %v", err)
	}
	return fp
}

func TestFingerprint_EquivalentNumericSpellingsMatch(t *testing.T) {
	a := baseOrder()
	b := baseOrder()
	b.Quantity = fixedpoint.MustFromString("1.000000")
	if fpOf(t, a, Extras{Slippage: "50"}) != fpOf(t, b, Extras{Slippage: "50.0"}) {
		t.Fatal("equivalent numeric inputs produced different fingerprints")
	}
}

func TestFingerprint_BehaviorChangesAlterFingerprint(t *testing.T) {
	base := fpOf(t, baseOrder(), Extras{})
	cases := map[string]func() (*models.Order, Extras){
		"side": func() (*models.Order, Extras) {
			o := baseOrder()
			o.Side = models.Sell
			return o, Extras{}
		},
		"budget": func() (*models.Order, Extras) {
			o := baseOrder()
			o.Budget = fixedpoint.FromInt64(11)
			return o, Extras{}
		},
		"leverage": func() (*models.Order, Extras) {
			o := baseOrder()
			o.Leverage = 5
			return o, Extras{}
		},
		"timeInForce": func() (*models.Order, Extras) {
			o := baseOrder()
			o.TimeInForce = models.GTD
			return o, Extras{}
		},
		"slippage": func() (*models.Order, Extras) {
			return baseOrder(), Extras{Slippage: "50"}
		},
		"attached": func() (*models.Order, Extras) {
			return baseOrder(), Extras{Attached: true}
		},
		"takeProfit": func() (*models.Order, Extras) {
			return baseOrder(), Extras{Attached: true, TakeProfitPresent: true, TakeProfitPrice: fixedpoint.FromInt64(60000)}
		},
		"stopLoss": func() (*models.Order, Extras) {
			return baseOrder(), Extras{Attached: true, StopLossPresent: true, StopLossPrice: fixedpoint.FromInt64(40000)}
		},
	}
	seen := map[string]string{"base": base}
	for name, mk := range cases {
		o, ex := mk()
		fp := fpOf(t, o, ex)
		if fp == base {
			t.Errorf("%s: fingerprint did not change", name)
		}
		for prev, pfp := range seen {
			if pfp == fp {
				t.Errorf("%s collides with %s", name, prev)
			}
		}
		seen[name] = fp
	}
}

func TestFingerprint_InvalidSlippageRejected(t *testing.T) {
	if _, err := Fingerprint(baseOrder(), Extras{Slippage: "not-a-number"}); err == nil {
		t.Fatal("expected error for invalid slippage")
	}
}

func TestFingerprint_HasVersionPrefix(t *testing.T) {
	if fp := fpOf(t, baseOrder(), Extras{}); !strings.HasPrefix(fp, "v1:") {
		t.Fatalf("fingerprint %q lacks version prefix", fp)
	}
}

func TestMemoryStore_ConcurrentDuplicatesClaimOnce(t *testing.T) {
	s := NewMemoryStore()
	var claims int32
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			claimed, _, err := s.Reserve(context.Background(), "acct", "cid-1", "v1:x")
			if err != nil {
				t.Errorf("Reserve: %v", err)
				return
			}
			if claimed {
				atomic.AddInt32(&claims, 1)
			}
		}()
	}
	wg.Wait()
	if claims != 1 {
		t.Fatalf("expected exactly one claim, got %d", claims)
	}
}

func TestMemoryStore_FinalizeOnce(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, _, err := s.Reserve(ctx, "acct", "cid-2", "v1:x"); err != nil {
		t.Fatal(err)
	}
	if err := s.Finalize(ctx, "acct", "cid-2", Outcome{HTTPStatus: 200, OrderID: "o1"}); err != nil {
		t.Fatalf("first Finalize: %v", err)
	}
	if err := s.Finalize(ctx, "acct", "cid-2", Outcome{HTTPStatus: 200, OrderID: "o2"}); !errors.Is(err, ErrNotPending) {
		t.Fatalf("second Finalize: want ErrNotPending, got %v", err)
	}
	claimed, prior, err := s.Reserve(ctx, "acct", "cid-2", "v1:x")
	if err != nil || claimed {
		t.Fatalf("reserve after finish: claimed=%v err=%v", claimed, err)
	}
	if prior.OrderID != "o1" {
		t.Fatalf("outcome overwritten: got %q", prior.OrderID)
	}
}

func TestMemoryStore_SameIDDifferentAccountsAreIndependent(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	c1, _, _ := s.Reserve(ctx, "acct-a", "cid", "v1:x")
	c2, _, _ := s.Reserve(ctx, "acct-b", "cid", "v1:x")
	if !c1 || !c2 {
		t.Fatalf("same client ID on different accounts should both claim: %v %v", c1, c2)
	}
}
