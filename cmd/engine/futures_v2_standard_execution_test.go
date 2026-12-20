package main

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	fp "github.com/dex/matching-engine/internal/fixedpoint"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

func standardExecutionScope() futuresV2Scope {
	return futuresV2Scope{Symbol: "BTC-BI2XUSD", Release: "release-1", Writer: "writer-a", Checkpoint: "wallet-checkpoint-1", Epoch: 7}
}

func standardExecutionCheckpoint() standardV2CutoverCheckpoint {
	return standardV2CutoverCheckpoint{Scope: standardExecutionScope(), ApprovalRef: "authority-approval-1",
		Product: "LIMIT_GTC", Cash: "BI2XUSD", CanonicalBookDigest: strings.Repeat("ab", 32), V1Drained: true, Sealed: true}
}

func TestStandardV2CutoverDoesNotTrustScopeOrAnOpenV1Book(t *testing.T) {
	p := standardExecutionCheckpoint()
	if e := verifyStandardV2Cutover(p.Scope, p, p.CanonicalBookDigest); e != nil {
		t.Fatal(e)
	}
	if e := verifyStandardV2Cutover(p.Scope, p, strings.Repeat("cd", 32)); !errors.Is(e, errV2LaneAuthority) {
		t.Fatal("checkpoint does not bind separately recovered Book")
	}
	changes := map[string]func(*standardV2CutoverCheckpoint){
		"wrong grant":             func(x *standardV2CutoverCheckpoint) { x.Scope.Release = "wrong" },
		"no operator approval":    func(x *standardV2CutoverCheckpoint) { x.ApprovalRef = "" },
		"stale generation":        func(x *standardV2CutoverCheckpoint) { x.Scope.Epoch-- },
		"no custody denomination": func(x *standardV2CutoverCheckpoint) { x.Cash = "BI2XUSDB" },
		"market order scope":      func(x *standardV2CutoverCheckpoint) { x.Product = "MARKET" },
		"provisional checkpoint":  func(x *standardV2CutoverCheckpoint) { x.Sealed = false },
		"V1 not drained":          func(x *standardV2CutoverCheckpoint) { x.V1Drained = false },
		"V1 orders":               func(x *standardV2CutoverCheckpoint) { x.V1Orders = 1 },
		"V1 positions":            func(x *standardV2CutoverCheckpoint) { x.V1Positions = 1 },
		"V1 order locks":          func(x *standardV2CutoverCheckpoint) { x.V1OrderLocks = 1 },
		"V1 cash locks":           func(x *standardV2CutoverCheckpoint) { x.V1CashLocks = 1 },
		"V1 unknown result":       func(x *standardV2CutoverCheckpoint) { x.V1UnreconciledEffects = 1 },
		"nondigest":               func(x *standardV2CutoverCheckpoint) { x.CanonicalBookDigest = strings.Repeat("?", 64) },
		"zero digest":             func(x *standardV2CutoverCheckpoint) { x.CanonicalBookDigest = strings.Repeat("0", 64) },
	}
	for k, change := range changes {
		t.Run(k, func(t *testing.T) {
			x := p
			change(&x)
			if e := verifyStandardV2Cutover(p.Scope, x, p.CanonicalBookDigest); !errors.Is(e, errV2LaneAuthority) {
				t.Fatalf("accepted %+v: %v", x, e)
			}
		})
	}
	for _, s := range []string{"BI2X-BI2XUSD", "btc-BI2XUSD", "BTC-USDT", "BTC-BI2XUSDB"} {
		q := p
		q.Scope.Symbol = s
		if e := verifyStandardV2Cutover(q.Scope, q, q.CanonicalBookDigest); !errors.Is(e, errV2LaneAuthority) {
			t.Fatalf("accepted excluded scope %q", s)
		}
	}
}

func standardExecutionOrder(id, acct string, side models.OrderSide) *models.Order {
	return &models.Order{ID: id, ClientOrderID: "client-" + id, AccountID: acct,
		Symbol: "BTC-BI2XUSD", Market: models.Futures, Type: models.Limit, TimeInForce: models.GTC, Side: side,
		Price: fp.FromInt64(100), Quantity: fp.FromInt64(1), Status: models.StatusPending,
		Leverage: 10, MarginMode: models.MarginIsolated, QuoteCurrency: "BI2XUSD", CreatedAt: time.Now(),
	}
}

func standardExecutionTrade() *models.Trade {
	buy := standardExecutionOrder("maker-bid", "buyer", models.Buy)
	sell := standardExecutionOrder("taker-ask", "seller", models.Sell)
	return &models.Trade{ID: "trade-1", Symbol: buy.Symbol, Market: buy.Market, MakerOrderID: buy.ID, TakerOrderID: sell.ID, MakerSide: buy.Side,
		Price: buy.Price, Quantity: fp.MustFromString("0.25"), ExecutedAt: time.Now(), BuyOrder: buy, SellOrder: sell}
}

func TestStandardV2ProofMatchesOwnedTermsAndStableEffect(t *testing.T) {
	scope := standardExecutionScope()
	tr := standardExecutionTrade()
	first, e := standardV2ExecutionCandidateFor(scope, tr)
	if e != nil {
		t.Fatal(e)
	}
	if first.Buyer.ID != "maker-bid" || first.Seller.ID != "taker-ask" || first.QtyRaw != 25_000_000 || first.PriceRaw != 10_000_000_000 {
		t.Fatalf("wrong candidate: %+v", first)
	}
	scope.Epoch++
	scope.Writer = "writer-b"
	retry := *tr
	retry.ID = "new-local-book-id"
	retry.ExecutedAt = retry.ExecutedAt.Add(time.Second)
	second, e := standardV2ExecutionCandidateFor(scope, &retry)
	if e != nil || first.effectID() != second.effectID() || first == second {
		t.Fatalf("unstable effect or unbound candidate: %v", e)
	}
	retry.Quantity = fp.MustFromString("0.50")
	changedTerms, e := standardV2ExecutionCandidateFor(scope, &retry)
	if e != nil || second.effectID() != changedTerms.effectID() || second == changedTerms {
		t.Fatalf("changed terms could evade exact same-pair replay: %v", e)
	}
	retry.BuyOrder.Filled = tr.Quantity
	later, e := standardV2ExecutionCandidateFor(scope, &retry)
	if e != nil || first.effectID() == later.effectID() {
		t.Fatalf("distinct before-fill counter reused effect: %v", e)
	}
	for _, s := range []string{"cross", "reduce-only", "nonlimit", "excess qty", "wrong currency", "self-match", "outside maker price", "changed maker", "peer cancellation", "budget"} {
		t.Run(s, func(t *testing.T) {
			tr := standardExecutionTrade()
			switch s {
			case "cross":
				tr.SellOrder.MarginMode = models.MarginCross
			case "reduce-only":
				tr.BuyOrder.ReduceOnly = true
			case "nonlimit":
				tr.SellOrder.Type = models.Market
			case "excess qty":
				tr.BuyOrder.Filled = fp.MustFromString("0.8")
			case "wrong currency":
				tr.SellOrder.QuoteCurrency = "USDT"
			case "self-match":
				tr.SellOrder.AccountID = tr.BuyOrder.AccountID
			case "outside maker price":
				tr.Price = fp.FromInt64(101)
			case "changed maker":
				tr.MakerOrderID = tr.SellOrder.ID
			case "peer cancellation":
				tr.PeerReductions = []models.PeerReduction{{}}
			case "budget":
				tr.SellOrder.Budget = fp.FromInt64(1)
			}
			if _, e := standardV2ExecutionCandidateFor(scope, tr); !errors.Is(e, errV2Conflict) {
				t.Fatal("invalid or nonlaunch terms accepted")
			}
		})
	}
}

type standardExecutionMock struct {
	scope      futuresV2Scope
	trace      []string
	fault      string
	candidate  standardV2ExecutionCandidate
	digest     string
	commits    int
	assertions int
}

func (m *standardExecutionMock) RecoverCutover(context.Context, futuresV2Scope) (standardV2CutoverCheckpoint, error) {
	return standardExecutionCheckpoint(), nil
}

type standardV2TestPublisher struct {
	mu      sync.Mutex
	trades  []string
	refused int
}

func (p *standardV2TestPublisher) Publish(e *models.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e.Type == models.EventTrade && e.Trade != nil {
		p.trades = append(p.trades, e.Trade.ID)
	}
	if e.Type == models.EventTradeSettlementFailed {
		p.refused++
	}
}

func (m *standardExecutionMock) AssertCurrent(context.Context, futuresV2Scope) error {
	m.trace = append(m.trace, "fence")
	m.assertions++
	if m.fault == "stale before proof" || (m.fault == "lost after commit" && m.assertions > 1) {
		return errV2LaneAuthority
	}
	return nil
}
func (m *standardExecutionMock) PrepareExecution(_ context.Context, c standardV2ExecutionCandidate, d string) (standardV2PreparedExecution, error) {
	m.trace = append(m.trace, "persist proof")
	m.candidate, m.digest = c, d
	proof := standardV2PreparedExecution{Fence: m.scope, CandidateDigest: d, EffectID: c.effectID(), EvidenceID: "evidence"}
	if m.fault == "proof mismatched" {
		proof.CandidateDigest = "bad"
	}
	if m.fault == "wrong effect" {
		proof.EffectID = "different"
	}
	return proof, nil
}
func (m *standardExecutionMock) Execute(_ context.Context, _ wallet.Lease, cmd wallet.Command) (wallet.Receipt, error) {
	m.trace = append(m.trace, "execute")
	if m.fault == "unfunded" {
		return wallet.Receipt{}, &wallet.Rejected{Status: 409}
	}
	want := wallet.Command{Version: 2, Kind: "execute", Symbol: m.scope.Symbol, EffectID: m.candidate.effectID(), EvidenceID: "evidence"}
	if cmd != want {
		return wallet.Receipt{}, errors.New("unexpected command; proof-only type violated")
	}
	m.commits++
	r := wallet.Receipt{EffectID: cmd.EffectID, Kind: cmd.Kind, Symbol: cmd.Symbol, EvidenceID: cmd.EvidenceID, Status: "applied", Version: 1}
	if m.fault == "ambiguous cash" {
		return wallet.Receipt{}, wallet.ErrUnknown
	}
	if m.fault == "receipt mismatched" {
		r.Symbol = "ETH-BI2XUSD"
	}
	return r, nil
}
func (m *standardExecutionMock) ConfirmExecution(_ context.Context, _ futuresV2Scope, id string) (standardV2CommittedExecution, error) {
	m.trace = append(m.trace, "verify durable outbox")
	c := standardV2CommittedExecution{Fence: m.scope, CandidateDigest: m.digest, EffectID: id, EvidenceID: "evidence", TradeID: m.candidate.TradeID}
	if m.fault == "wrong outbox" {
		c.TradeID = "different"
	}
	return c, nil
}

// Run the standard production component inside the genuine per-fill Book
// callback. Injected custody is synthetic; nothing here asserts authority
// exists in production or that the test event bus is the production outbox.
func TestStandardV2ProofGateNativeBookRefusesUnknownEffects(t *testing.T) {
	cases := []struct {
		name  string
		trace []string
		count int
	}{
		{"ok", []string{"fence", "persist proof", "execute", "verify durable outbox", "fence"}, 1},
		{"stale before proof", []string{"fence"}, 0},
		{"proof mismatched", []string{"fence", "persist proof"}, 0},
		{"wrong effect", []string{"fence", "persist proof"}, 0},
		{"unfunded", []string{"fence", "persist proof", "execute"}, 0},
		{"ambiguous cash", []string{"fence", "persist proof", "execute"}, 1},
		{"receipt mismatched", []string{"fence", "persist proof", "execute"}, 1},
		{"wrong outbox", []string{"fence", "persist proof", "execute", "verify durable outbox"}, 1},
		{"lost after commit", []string{"fence", "persist proof", "execute", "verify durable outbox", "fence"}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scope := standardExecutionScope()
			m := &standardExecutionMock{scope: scope, fault: tc.name}
			g := &standardV2BookSettlement{ctx: context.Background(), scope: scope, authority: m, client: m}
			pub := new(standardV2TestPublisher)
			engine := matching.NewEngine(scope.Symbol, models.Futures, pub, g, nil, 0)
			defer engine.Stop()
			maker := standardExecutionOrder("maker-bid", "buyer", models.Buy)
			taker := standardExecutionOrder("taker-ask", "seller", models.Sell)
			taker.Quantity = fp.MustFromString("0.25")
			if _, _, e := engine.SubmitSnapshot(maker); e != nil {
				t.Fatal(e)
			}
			fills, _, _ := engine.SubmitSnapshot(taker)
			want := tc.name == "ok"
			remaining := engine.AllOrders()
			if len(remaining) != 1 || remaining[0].ID != maker.ID || engine.IsHalted() == want || !reflect.DeepEqual(m.trace, tc.trace) || m.commits != tc.count {
				t.Fatalf("effect/order boundary violated: halted=%v remaining=%+v trace=%v commit=%d", engine.IsHalted(), remaining, m.trace, m.commits)
			}
			pub.mu.Lock()
			defer pub.mu.Unlock()
			if want {
				if len(fills) != 1 || len(pub.trades) != 1 || remaining[0].Filled != taker.Quantity || pub.refused != 0 {
					t.Fatal("verified settlement did not publish one partial fill")
				}
			} else {
				if len(fills) != 0 || len(pub.trades) != 0 || remaining[0].Filled != 0 || pub.refused != 1 {
					t.Fatal("failed or ambiguous settlement escaped into the Book")
				}
				if e := g.Settle(standardExecutionTrade()); !errors.Is(e, errV2LaneAuthority) || !reflect.DeepEqual(m.trace, tc.trace) {
					t.Fatal("halted gate still attempted a wallet write")
				}
			}
		})
	}
}
