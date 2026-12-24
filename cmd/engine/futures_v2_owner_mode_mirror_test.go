package main

import (
	"context"
	"strings"
	"testing"
	"time"

	fp "github.com/dex/matching-engine/internal/fixedpoint"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

func TestStandardV2OwnerModeActualMirrorComparison(t *testing.T) {
	s := standardExecutionScope()
	ref := matching.NewEngine(s.Symbol, models.Futures, standardV2MirrorEvents{}, nil, nil, 0)
	defer ref.Stop()
	maker := func(id string, side models.OrderSide, price, qty, ns int64) *models.Order {
		return &models.Order{ID: id, AccountID: "owner-" + id, ClientOrderID: id, Symbol: s.Symbol, Market: models.Futures,
			Type: models.Limit, TimeInForce: models.GTC, Side: side, Price: fp.Fixed(price), Quantity: fp.Fixed(qty),
			Leverage: 10, MarginMode: models.MarginIsolated, QuoteCurrency: "BI2XUSD", Status: models.StatusOpen, CreatedAt: time.Unix(0, ns)}
	}
	if err := ref.Restore([]*models.Order{maker("old", models.Sell, 99, 3, 1), maker("later", models.Sell, 99, 2, 2),
		maker("worse", models.Sell, 101, 5, 3)}); err != nil {
		t.Fatal(err)
	}
	d := strings.Repeat("a", 64)
	effect := func(id string) *wallet.OwnerModeEffectV3 {
		return &wallet.OwnerModeEffectV3{EffectID: id, CommandSHA256: d}
	}
	newPlan := func() wallet.OwnerModePlanV3 {
		i := wallet.OwnerModeIntentV3{Version: 3, Symbol: s.Symbol, ReleaseRef: s.Release, ReleaseEpoch: 9,
			OwnerID: "owner-taker", ClientID: "taker", IntentRef: "fixture-intent", PolicyRef: "fixture-policy",
			PolicySHA256: d, CustodyRef: "fixture-custody", CustodyVersion: 1, CustodySHA256: d, Side: "LONG",
			OrderType: "LIMIT", TimeInForce: "IOC", MarginMode: "ISOLATED", QtyRaw: 8, Leverage: 10, LimitPriceRaw: 100,
			MaxPriceRaw: 100, NotBeforeUnix: 90, ExpiresUnix: 130}
		i.OrderID = wallet.OwnerModeOrderIDV3(i.Symbol, i.ReleaseRef, i.OwnerID, i.ClientID)
		fill := func(id string, qty int64) wallet.OwnerModeFillV3 {
			return wallet.OwnerModeFillV3{MakerOrderID: id, MakerOwnerID: "owner-" + id, MakerOrderVersion: 1,
				MakerCustodyVersion: 1, MakerCustodySHA256: d, MakerPolicySHA256: d, MakerSide: "SHORT",
				MakerAvailableQtyRaw: qty, TradeID: "trade-" + id, EvidenceID: "evidence-" + id, EvidenceSHA256: d,
				Effect: *effect("effect-" + id), PriceRaw: 99, QtyRaw: qty}
		}
		return wallet.OwnerModePlanV3{Version: 3, PlanRef: "fixture-plan", Intent: i, ApprovalRef: "fixture-approval",
			ApprovalSHA256: d, WriterID: s.Writer, WriterGeneration: s.Epoch, CheckpointRef: s.Checkpoint,
			CheckpointSequence: 1, SourceHeadSHA256: d, BookHeadSHA256: d, BookSequence: 1,
			ObservedUnix: 100, ExpiresUnix: 120, MatchableQtyRaw: 5, Reserve: effect("reserve"),
			Fills: []wallet.OwnerModeFillV3{fill("old", 3), fill("later", 2)}, Remainder: effect("remainder")}
	}
	for _, tc := range []struct {
		name   string
		change func(*wallet.OwnerModePlanV3)
		want   bool
	}{
		{"IOC partial", func(*wallet.OwnerModePlanV3) {}, true},
		{"same-price wrong FIFO", func(p *wallet.OwnerModePlanV3) { p.Fills[0], p.Fills[1] = p.Fills[1], p.Fills[0] }, false},
		{"wrong available size", func(p *wallet.OwnerModePlanV3) {
			p.Fills[0].MakerAvailableQtyRaw = 2
			p.Fills[0].QtyRaw = 2
			p.MatchableQtyRaw = 4
		}, false},
		{"mismatched owner", func(p *wallet.OwnerModePlanV3) { p.Fills[0].MakerOwnerID = "other" }, false},
		{"FOK full", func(p *wallet.OwnerModePlanV3) { p.Intent.TimeInForce = "FOK"; p.Intent.QtyRaw = 5; p.Remainder = nil }, true},
		{"FOK refusal", func(p *wallet.OwnerModePlanV3) {
			p.Intent.TimeInForce = "FOK"
			p.RefusalReason = "FOK_UNFILLABLE"
			p.Fills = []wallet.OwnerModeFillV3{}
			p.Reserve, p.Remainder = nil, nil
		}, true},
		{"wrong FOK capacity", func(p *wallet.OwnerModePlanV3) {
			p.Intent.TimeInForce = "FOK"
			p.RefusalReason = "FOK_UNFILLABLE"
			p.Fills = []wallet.OwnerModeFillV3{}
			p.Reserve, p.Remainder = nil, nil
			p.MatchableQtyRaw = 4
		}, false},
		{"post-only rest", func(p *wallet.OwnerModePlanV3) {
			p.Intent.TimeInForce = "GTC"
			p.Intent.PostOnly = true
			p.Intent.LimitPriceRaw, p.Intent.MaxPriceRaw = 98, 98
			p.BestOpposingPriceRaw = 99
			p.MatchableQtyRaw = 0
			p.Fills = []wallet.OwnerModeFillV3{}
			p.Remainder = nil
		}, true},
		{"post-only cross", func(p *wallet.OwnerModePlanV3) {
			p.Intent.TimeInForce = "GTC"
			p.Intent.PostOnly = true
			p.BestOpposingPriceRaw = 99
			p.MatchableQtyRaw = 0
			p.Fills = []wallet.OwnerModeFillV3{}
			p.Reserve, p.Remainder = nil, nil
			p.RefusalReason = "POST_ONLY_CROSS"
		}, true},
		{"post-only false empty", func(p *wallet.OwnerModePlanV3) {
			p.Intent.TimeInForce = "GTC"
			p.Intent.PostOnly = true
			p.BestOpposingPriceRaw = 0
			p.MatchableQtyRaw = 0
			p.Fills = []wallet.OwnerModeFillV3{}
			p.Remainder = nil
		}, false},
		{"bounded market", func(p *wallet.OwnerModePlanV3) {
			p.Intent.OrderType = "MARKET"
			p.Intent.LimitPriceRaw = 0
			p.Intent.MarketWorstPriceRaw = 100
		}, true},
		{"reduce-only mirror not lot proof", func(p *wallet.OwnerModePlanV3) {
			p.Intent.ReduceOnly = true
			p.Intent.LotID = "fixture-lot"
			p.Intent.LotVersion = 1
			p.Intent.LotSide = "SHORT"
			p.Intent.LotQtyRaw = 8
			p.Reserve = nil
		}, true},
		{"wrong writer", func(p *wallet.OwnerModePlanV3) { p.WriterGeneration++ }, false},
		{"wrong order id", func(p *wallet.OwnerModePlanV3) { p.Intent.OrderID = "wrong-order" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPlan()
			tc.change(&p)
			digest, err := wallet.OwnerModeIntentDigestV3(p.Intent)
			if err != nil {
				if tc.want {
					t.Fatal("unexpected invalid intent", err)
				}
				return
			}
			p.IntentSHA256 = digest
			if got := checkStandardV2OwnerModeMirror(ref, s, 9, p, 110) == nil; got != tc.want {
				t.Fatal("mirror observation mismatch", got)
			}
		})
	}
	p := newPlan()
	p.IntentSHA256, _ = wallet.OwnerModeIntentDigestV3(p.Intent)
	if checkStandardV2OwnerModeMirror(ref, s, 9, p, 120) == nil || checkStandardV2OwnerModeMirror(ref, s, 10, p, 110) == nil {
		t.Fatal("stale or different release observation accepted")
	}
	// The same synthetic Book and correctly shaped plan still have neither
	// genuine protected authority nor any V3 execution path.
	lane := &standardV2OwnedBook{ref: ref, scope: s}
	if lane.observeOwnerModeMirror(context.Background(), p) == nil {
		t.Fatal("unprotected mirror accepted")
	}
	if len(ref.AllOrders()) != 3 {
		t.Fatal("observation changed actual mirror")
	}
	for _, o := range ref.AllOrders() {
		if o.Filled != 0 {
			t.Fatal("observation filled a maker")
		}
	}
	// Even a more favorable bid above the approved SHORT price cap is not
	// skipped to produce a misleading partial execution. The entire mirror
	// comparison must refuse.
	shortRef := matching.NewEngine(s.Symbol, models.Futures, standardV2MirrorEvents{}, nil, nil, 0)
	defer shortRef.Stop()
	if err := shortRef.Restore([]*models.Order{maker("high-bid", models.Buy, 101, 3, 1), maker("lower-bid", models.Buy, 99, 3, 2)}); err != nil {
		t.Fatal(err)
	}
	p = newPlan()
	p.Intent.Side = "SHORT"
	p.Intent.OrderType = "MARKET"
	p.Intent.LimitPriceRaw = 0
	p.Intent.MarketWorstPriceRaw = 99
	p.IntentSHA256, _ = wallet.OwnerModeIntentDigestV3(p.Intent)
	p.MatchableQtyRaw = 0
	p.Fills = []wallet.OwnerModeFillV3{}
	if p.ValidateEnvelope() != nil {
		t.Fatal("synthetic zero-fill plan malformed")
	}
	if checkStandardV2OwnerModeMirror(shortRef, s, 9, p, 110) == nil {
		t.Fatal("over-cap best bid silently skipped")
	}
}
