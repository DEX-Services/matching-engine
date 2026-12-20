package isolatedlabflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	lab "github.com/dex/matching-engine/internal/isolatedlab"
	admin "github.com/dex/matching-engine/internal/isolatedlabadmin"
	j "github.com/dex/matching-engine/internal/isolatedlabstore"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"github.com/jackc/pgx/v5/pgxpool"
)

const dollar = lab.Scale
const contract = "BI2X-PERP"

func env(t *testing.T) (context.Context, *j.Store) {
	t.Helper()
	dsn := os.Getenv("DEX_ISOLATED_LAB_PG_URL")
	if dsn == "" {
		t.Skip("isolated test Postgres not supplied")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	cfg, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		t.Fatal("invalid lab fixture")
	}
	cfg.MaxConns = 8
	pool, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(pool.Close)
	s, e := j.Open(ctx, pool)
	if e != nil {
		t.Fatal(e)
	}
	return ctx, s
}
func schedule(t *testing.T) lab.Schedule {
	t.Helper()
	s, e := lab.MakeSchedule("candidate-v1", 1_000_000, 1_000_000, 2_000_000, 2_000_000, 2_000_000, 500_000, 0, lab.EntryNotional)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func bounded(side lab.Side, qty int64) lab.Ticket {
	return lab.Ticket{Side: side, Leverage: 10, Qty: qty, QtyStep: 100_000, Limit: 100 * dollar, Ceiling: 100 * dollar, Isolated: true, Enabled: true}
}
func prefix() string { return fmt.Sprintf("s%d", time.Now().UnixNano()) }
func info(ctx context.Context, s *j.Store, stream string) (j.Snapshot, Scenario, error) {
	n, e := s.Load(ctx, stream)
	var z Scenario
	if e == nil {
		e = json.Unmarshal(n.State, &z)
	}
	return n, z, e
}
func total(b map[string]int64) int64 {
	var n int64
	for _, a := range b {
		n += a
	}
	return n
}

// executeBook uses the unmodified matching loop with a synthetic settlement
// gate; it cannot submit to any service. Its result provides real price/time
// and size evidence, not an editable displayed mark or the submitted limit.
type syntheticPositionGate struct{}
type discardSyntheticEvents struct{}

func (discardSyntheticEvents) Publish(*models.Event) {}

func (syntheticPositionGate) Settle(*models.Trade) error { return nil }
func (syntheticPositionGate) ReduceOnlyCapacity(o *models.Order) (fixedpoint.Fixed, string) {
	return fixedpoint.FromInt64(10), "test-position-" + o.AccountID
}
func executeBook(prefix string, participantSide models.OrderSide, quotePrice, makerQty, takerQty, collisionPrice int64, reduce bool) ([]*models.Trade, error) {
	if lab.Scale != fixedpoint.Scale {
		return nil, errors.New("lab precision differs from fixture market")
	}
	engine := matching.NewEngine(contract, models.Futures, discardSyntheticEvents{}, syntheticPositionGate{}, nil, 0)
	defer engine.Stop()
	makerSide := models.Sell
	if participantSide == models.Sell {
		makerSide = models.Buy
	}
	order := func(id, account string, side models.OrderSide, typ models.OrderType, tif models.TimeInForce, price, qty int64) *models.Order {
		return &models.Order{ID: id, AccountID: account, Symbol: contract, Market: models.Futures, Side: side, Type: typ, Price: fixedpoint.Fixed(price),
			Quantity: fixedpoint.Fixed(qty), TimeInForce: tif, Status: models.StatusPending, CreatedAt: time.Now()}
	}
	if makerQty > 0 {
		if _, e := engine.Submit(order(prefix+"-maker", "test-maker", makerSide, models.Limit, models.GTC, quotePrice, makerQty)); e != nil {
			return nil, e
		}
	}
	take := order(prefix+"-ioc", "test-taker", participantSide, models.IOC, models.IOCInForce, collisionPrice, takerQty)
	take.ReduceOnly = reduce
	trades, _, e := engine.SubmitSnapshot(take)
	return trades, e
}

func TestNativeThirtyAccountsOpenPartialCancelAndNormalClose(t *testing.T) {
	ctx, db := env(t)
	schedule := schedule(t)
	root := prefix()
	var wg sync.WaitGroup
	fail := make(chan error, 30)
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			p := fmt.Sprintf("%s-a%02d", root, i)
			owner := "owner"
			oid := p + "-order"
			lot := p + "-lot"
			first := p + "-fill"
			last := p + "-close"
			side := lab.Long
			if i%2 != 0 {
				side = lab.Short
			}
			tk := bounded(side, 5*dollar)
			bookSide := models.Buy
			if side == lab.Short {
				bookSide = models.Sell
			}
			opening, e := executeBook(p+"-open-book", bookSide, 100*dollar, 3*dollar, 5*dollar, 100*dollar, false)
			if e != nil || len(opening) != 1 {
				fail <- fmt.Errorf("opening order book: %v (%d fills)", e, len(opening))
				return
			}
			closingSide := models.Sell
			if bookSide == models.Sell {
				closingSide = models.Buy
			}
			closing, e := executeBook(p+"-close-book", closingSide, 100*dollar, 3*dollar, 3*dollar, 100*dollar, true)
			if e != nil || len(closing) != 1 {
				fail <- fmt.Errorf("closing order book: %v (%d fills)", e, len(closing))
				return
			}
			tr, cl := opening[0], closing[0]
			proofs := map[string]MatchProof{
				first: {Kind: Fill, Account: owner, Contract: contract, OrderID: oid, LotID: lot, Quantity: int64(tr.Quantity), Price: int64(tr.Price), Sequence: 1, ObservedAt: tr.ExecutedAt, ExpiresAt: tr.ExecutedAt.Add(time.Minute)},
				last:  {Kind: Close, Account: owner, Contract: contract, LotID: lot, ExpectedLotVersion: 1, Quantity: int64(cl.Quantity), Price: int64(cl.Price), CloseKind: lab.Ordinary, ObservedAt: cl.ExecutedAt, ExpiresAt: cl.ExecutedAt.Add(time.Minute)},
			}
			balances := map[string]int64{Wallet(owner): 100 * dollar, Lock(oid): 0, Risk(lot): 0, Reserve(lot): 0, feeTreasury: 0, clearing: 0}
			if e := Seed(ctx, db, p, Scenario{Contract: contract, Matches: proofs}, balances); e != nil {
				fail <- e
				return
			}
			cmds := []Command{
				{Kind: Place, ID: p + "-1", Account: owner, OrderID: oid, Ticket: &tk, Schedule: &schedule},
				{Kind: Fill, ID: p + "-2", Account: owner, OrderID: oid, LotID: lot, ProofID: first},
				{Kind: Cancel, ID: p + "-3", Account: owner, OrderID: oid},
				{Kind: Close, ID: p + "-4", Account: owner, LotID: lot, ProofID: last},
			}
			for n, c := range cmds {
				result, e := Run(ctx, db, p, c)
				if e != nil || result.Version != int64(n+1) || result.Replayed {
					fail <- fmt.Errorf("%s stage %d result %+v: %w", p, n, result, e)
					return
				}
			}
			// A repeated checkout/event after a lost response never charges twice.
			result, e := Run(ctx, db, p, cmds[1])
			if e != nil || !result.Replayed || result.Version != 2 {
				fail <- fmt.Errorf("fill retry: %+v %v", result, e)
				return
			}
			wrong := cmds[1]
			wrong.Account = "wrong"
			if _, e = Run(ctx, db, p, wrong); !errors.Is(e, j.ErrConflict) {
				fail <- fmt.Errorf("account replay mismatch %v", e)
				return
			}
			n, z, e := info(ctx, db, p)
			if e != nil || total(n.Balances) != 100*dollar || n.Balances[Wallet(owner)] != 94*dollar || n.Balances[feeTreasury] != 6*dollar || n.Balances[Lock(oid)] != 0 || n.Balances[Reserve(lot)] != 0 || len(z.Lots) != 0 {
				fail <- fmt.Errorf("amount reconciliation %+v %+v %v", n, z.Lots, e)
				return
			}
		}(i)
	}
	wg.Wait()
	close(fail)
	for e := range fail {
		t.Error(e)
	}
}

func TestNativeBankruptcyPairNoExtraFeeAndStableReplay(t *testing.T) {
	ctx, db := env(t)
	s := schedule(t)
	p := prefix()
	now := time.Now()
	normal, bookErr := executeBook(p+"-pre-adl-book", models.Sell, 89*dollar, 10*dollar, 10*dollar, 90*dollar, true)
	if bookErr != nil || len(normal) != 0 {
		t.Fatalf("normal execution not exhausted at protection price: %v (%d fills)", bookErr, len(normal))
	}
	adminPolicy, e := admin.Open(ctx, db, p, true)
	if e != nil {
		t.Fatal(e)
	}
	cap, e := adminPolicy.SnapshotForIncident(ctx, p+"-incident")
	if e != nil || cap.CapAtoms != 20_000_000 {
		t.Fatal(cap, e)
	}
	req := lab.RecoveryRequest{Enabled: true, IncidentID: p + "-incident", Contract: contract, DebtorAccountID: "debtor", ExpectedIncidentRevision: 1,
		DebtorSide: lab.RecoveryLong, FailedOpenQuantity: 10 * dollar, NormalExecutionExhausted: true,
		MaxExecutionAge: time.Minute, ProfitCap: lab.RecoveryCapPolicy{Enabled: cap.Enabled, Version: fmt.Sprint(cap.Version), ProfitCapAtoms: cap.CapAtoms},
		Candidates: []lab.RecoveryCandidate{{
			AccountID: "opposite", Contract: contract, PositionID: "opp", PositionVersion: "1", Side: lab.RecoveryShort, OpenQuantity: 10 * dollar, Rank: 1,
			Execution: lab.RecoveryExecution{ProofID: p + "-adl", IncidentID: p + "-incident", Contract: contract, PositionID: "opp", PositionVersion: "1", ObservedAt: now, ExpiresAt: now.Add(time.Minute),
				Quantity: 10 * dollar, Price: 90 * dollar, Profit: lab.RecoveryProfit{FundedNetAmount: 50 * dollar, FundingProofID: p + "-escrow", ConfirmedFunded: true, FreshCloseOnly: true}},
		}},
	}
	casebook := Scenario{Contract: contract,
		Lots:      map[string]Lot{"opp": {Account: "opposite", Side: lab.Short, Schedule: s, Open: lab.OpenLot{Qty: 10 * dollar, EntryNotional: 950 * dollar, RiskMargin: 95 * dollar, ForcedReserve: 19 * dollar}, Version: 1}},
		Matches:   map[string]MatchProof{p + "-open": {Kind: Fill, Account: "debtor", Contract: contract, OrderID: "open", LotID: "debt", Quantity: 10 * dollar, Price: 100 * dollar, Sequence: 1, ObservedAt: now, ExpiresAt: now.Add(time.Minute)}},
		Incidents: map[string]Incident{req.IncidentID: {Candidate: req, DebtorLotID: "debt", DebtorLotVersion: 1, DebtorMark: 90 * dollar}},
	}
	b := map[string]int64{Wallet("debtor"): 130 * dollar, Wallet("opposite"): 0, Lock("open"): 0, Risk("debt"): 0, Reserve("debt"): 0, Risk("opp"): 95 * dollar, Reserve("opp"): 19 * dollar, Funds(p + "-escrow"): 50 * dollar, feeTreasury: 0, clearing: 0, benefit(req.IncidentID): 0}
	if e = Seed(ctx, db, p, casebook, b); e != nil {
		t.Fatal(e)
	}
	o := bounded(lab.Long, 10*dollar)
	cmds := []Command{{Kind: Place, ID: p + "-1", Account: "debtor", OrderID: "open", Ticket: &o, Schedule: &s},
		{Kind: Fill, ID: p + "-2", Account: "debtor", OrderID: "open", LotID: "debt", ProofID: p + "-open"},
		{Kind: Recover, ID: p + "-3", IncidentID: req.IncidentID}}
	for _, c := range cmds {
		if _, e = Run(ctx, db, p, c); e != nil {
			t.Fatal(e)
		}
	}
	rr, e := Run(ctx, db, p, cmds[2])
	if e != nil || !rr.Replayed {
		t.Fatal(rr, e)
	}
	n, z, e := info(ctx, db, p)
	if e != nil || len(z.Lots) != 0 || n.Balances[Wallet("debtor")] != 0 || n.Balances[Wallet("opposite")] != 164*dollar || n.Balances[feeTreasury] != 30*dollar || n.Balances[clearing] != 100*dollar || total(n.Balances) != total(b) || z.Incidents[req.IncidentID].Completion.ADLFilledQuantity != 10*dollar {
		t.Fatalf("native ADL reconciliation %+v %+v %v", n.Balances, z.Lots, e)
	}
}

func TestNativeCompletedFillDeficitWaterfall(t *testing.T) {
	ctx, db := env(t)
	s := schedule(t)
	for _, tc := range []struct {
		name                    string
		first, second, treasury int64
		ready                   bool
	}{
		{"8-plus-12", 40, 60, 0, true}, {"12-plus-8-treasury", 0, 60, 8, true}, {"12-plus-5-unfunded", 0, 60, 5, false}, {"12-plus-0-unfunded", 0, 60, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := prefix()
			old, be := executeBook(p+"-bankrupt-normal", models.Sell, 88*dollar, 10*dollar, 10*dollar, 88*dollar, true)
			if be != nil || len(old) != 1 {
				t.Fatalf("normal orderbook fill: %v (%d fills)", be, len(old))
			}
			historical := old[0]
			now := time.Now()
			ap, e := admin.Open(ctx, db, p, true)
			if e != nil {
				t.Fatal(e)
			}
			id := p + "-incident"
			cap, e := ap.SnapshotForIncident(ctx, id)
			if e != nil {
				t.Fatal(e)
			}
			// Send the candidate admin route through HTTP before executing the
			// existing incident. The old 20% snapshot, not the newer 30%, applies.
			h := ap.Handler(func(*http.Request) (admin.Principal, bool) {
				return admin.Principal{Actor: "synthetic-admin", Admin: true}, true
			})
			httpReq := httptest.NewRequest(http.MethodPut, "http://lab/internal/isolated-lab/profit-cap", strings.NewReader(`{"expectedVersion":1,"capRate":"0.30","requestId":"tc-updated-rate"}`))
			httpReq.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httpReq)
			if w.Code != 200 {
				t.Fatalf("admin update %d %s", w.Code, w.Body.String())
			}
			again, e := ap.SnapshotForIncident(ctx, id)
			if e != nil || again != cap || again.CapAtoms != 20_000_000 {
				t.Fatal(again, e)
			}
			uf, e := ap.SnapshotForIncident(ctx, p+"-future")
			if e != nil || uf.CapAtoms != 30_000_000 {
				t.Fatal(uf, e)
			}
			req := lab.RecoveryRequest{Enabled: true, IncidentID: id, Contract: contract, DebtorAccountID: "debtor", ExpectedIncidentRevision: 1,
				DebtorSide: lab.RecoveryLong, FailedOpenQuantity: 10 * dollar, NormalExecutionExhausted: true, MaxExecutionAge: time.Minute,
				ProfitCap:   lab.RecoveryCapPolicy{Enabled: cap.Enabled, Version: fmt.Sprint(cap.Version), ProfitCapAtoms: cap.CapAtoms},
				NormalFills: []lab.NormalFillEvidence{{FillID: historical.ID, IncidentID: id, Contract: contract, Quantity: 10 * dollar, Committed: true}},
				Treasury:    lab.RecoveryTreasury{IncidentID: id, Contract: contract, ReservationID: p + "-treasury", FreeAllocated: tc.treasury * dollar, ConfirmedFunded: tc.treasury > 0},
			}
			lot := Lot{Account: "debtor", Side: lab.Long, Schedule: s, Open: lab.OpenLot{Qty: 10 * dollar, EntryNotional: 1000 * dollar, RiskMargin: 100 * dollar, ForcedReserve: 20 * dollar}, Version: 1}
			b := map[string]int64{Wallet("debtor"): 0, Wallet("unrelated"): 355 * dollar, benefit(id): 0, treasury(p + "-treasury"): tc.treasury * dollar}
			for i, amt := range []int64{tc.first, tc.second} {
				if amt == 0 {
					continue
				}
				a := fmt.Sprintf("giver%d", i)
				proof := p + "-" + a
				b[Wallet(a)] = 100 * dollar
				b[Funds(proof)] = amt * dollar
				req.IndependentFundedCloses = append(req.IndependentFundedCloses, lab.IndependentFundedClose{
					CloseID: proof + "-close", AccountID: a, IncidentID: id, Contract: contract, Rank: int64(i), ExecutedAt: now, ExpiresAt: now.Add(time.Minute), Committed: true, IndependentlyChosen: true, PendingCredit: true,
					Profit: lab.RecoveryProfit{FundedNetAmount: amt * dollar, FundingProofID: proof, ConfirmedFunded: true, FreshCloseOnly: true},
				})
			}
			sc := Scenario{Contract: contract, Incidents: map[string]Incident{id: {Candidate: req, CompletedLossSlices: []LossSlice{{FillID: historical.ID, Original: lot, Quantity: 10 * dollar, ExecutedPrice: int64(historical.Price)}}}}}
			if e := Seed(ctx, db, p, sc, b); e != nil {
				t.Fatal(e)
			}
			c := Command{Kind: Recover, ID: p + "-transition", IncidentID: id}
			_, e = Run(ctx, db, p, c)
			n, state, err := info(ctx, db, p)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.ready {
				wantOpen := fmt.Sprintf("%d cash", (20-12-tc.treasury)*dollar)
				if e == nil || !strings.Contains(e.Error(), wantOpen) || n.Version != 0 || n.Balances[benefit(id)] != 0 || state.Incidents[id].Completion != nil {
					t.Fatal("unfunded cash was finalized", n, e)
				}
				for k, v := range b {
					if n.Balances[k] != v {
						t.Fatalf("unfunded case moved %s", k)
					}
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			if n.Version != 1 || n.Balances[benefit(id)] != 20*dollar || n.Balances[Wallet("unrelated")] != 355*dollar || total(n.Balances) != total(b) {
				t.Fatal(n.Balances)
			}
			plan := state.Incidents[id].Completion
			if plan == nil || plan.ADLFilledQuantity != 0 || plan.NormalFilledQuantity != 10*dollar || plan.TreasuryRecovery != tc.treasury*dollar || plan.RecoveredProfit != (20-tc.treasury)*dollar {
				t.Fatalf("bad waterfall: %+v", plan)
			}
			if tc.first > 0 && n.Balances[Wallet("giver0")] != 132*dollar {
				t.Fatal("first donor cash net")
			}
			if n.Balances[Wallet("giver1")] != 148*dollar {
				t.Fatal("second donor cash net")
			}
			if n.Balances[Funds(p+"-giver1")] != 0 || n.Balances[treasury(p+"-treasury")] != 0 || n.Balances[Wallet("debtor")] != 0 {
				t.Fatalf("donor or treasury commitments not reconciled: %v", n.Balances)
			}
			committed, _, e := db.ReadEffect(ctx, p, c.ID)
			if e != nil {
				t.Fatal(e)
			}
			paid := make(map[string]int64)
			for _, tr := range committed.Transfers {
				if tr.To == benefit(id) {
					paid[tr.From] += tr.Atoms
				}
			}
			if len(paid) != 2 || paid[Funds(p+"-giver1")] != 12*dollar ||
				(tc.first > 0 && paid[Funds(p+"-giver0")] != 8*dollar) ||
				(tc.treasury > 0 && paid[treasury(p+"-treasury")] != 8*dollar) {
				t.Fatalf("durable benefit sources were not the proven profit / funded treasury: %v", paid)
			}
			replay, e := Run(ctx, db, p, c)
			if e != nil || !replay.Replayed {
				t.Fatal(replay, e)
			}
			// An alternative event ID for an already covered historical loss may
			// not cause another credit (store-level claims also span streams).
			c.ID = p + "-different"
			if _, e = Run(ctx, db, p, c); !errors.Is(e, j.ErrNotFound) {
				t.Fatal(e)
			}
		})
	}
}

func TestNativePartialNormalThenRankedADLTwoDirections(t *testing.T) {
	ctx, db := env(t)
	s := schedule(t)
	for _, side := range []lab.Side{lab.Long, lab.Short} {
		t.Run(string(side), func(t *testing.T) {
			p := prefix()
			inc := p + "-incident"
			adlPrice, oldPrice := 90*dollar, 80*dollar
			srcSide, target := models.Sell, lab.Short
			if side == lab.Short {
				adlPrice, oldPrice = 110*dollar, 120*dollar
				srcSide, target = models.Buy, lab.Long
			}
			old, e := executeBook(p+"-normal-200", srcSide, oldPrice, 2*dollar, 10*dollar, oldPrice, true)
			if e != nil || len(old) != 1 || int64(old[0].Quantity) != 2*dollar {
				t.Fatalf("expected exactly two prior native fills' units: %v %d", e, len(old))
			}
			now := time.Now()
			req := lab.RecoveryRequest{Enabled: true, IncidentID: inc, Contract: contract, DebtorAccountID: "debtor", ExpectedIncidentRevision: 1,
				DebtorSide: lab.RecoverySide(side), FailedOpenQuantity: 10 * dollar, NormalExecutionExhausted: true,
				MaxExecutionAge: time.Minute, ProfitCap: lab.RecoveryCapPolicy{Enabled: true, Version: "lab-v1", ProfitCapAtoms: 20_000_000},
				NormalFills: []lab.NormalFillEvidence{{FillID: old[0].ID, IncidentID: inc, Contract: contract, Quantity: 2 * dollar, Committed: true}},
				Treasury:    lab.RecoveryTreasury{IncidentID: inc, Contract: contract, ReservationID: p + "-reserve", FreeAllocated: 4 * dollar, ConfirmedFunded: true},
			}
			b := map[string]int64{Wallet("debtor"): 0, Risk("residual"): 80 * dollar, Reserve("residual"): 16 * dollar,
				clearing: 0, feeTreasury: 0, benefit(inc): 0, treasury(p + "-reserve"): 4 * dollar, Wallet("unrelated"): 100 * dollar}
			lots := map[string]Lot{"residual": {Account: "debtor", Side: side, Schedule: s, Open: lab.OpenLot{Qty: 8 * dollar, EntryNotional: 800 * dollar, RiskMargin: 80 * dollar, ForcedReserve: 16 * dollar}, Version: 2}}
			for _, rank := range []int64{2, 1} {
				actor := fmt.Sprintf("selected%d", rank)
				pf := p + "-" + actor
				req.Candidates = append(req.Candidates, lab.RecoveryCandidate{AccountID: actor, Contract: contract, PositionID: actor, PositionVersion: "8",
					Side: lab.RecoverySide(target), OpenQuantity: 4 * dollar, Rank: rank,
					Execution: lab.RecoveryExecution{ProofID: pf + "-execution", IncidentID: inc, Contract: contract, PositionID: actor, PositionVersion: "8", ObservedAt: now, ExpiresAt: now.Add(time.Minute), Quantity: 4 * dollar,
						Price: adlPrice, Profit: lab.RecoveryProfit{FundedNetAmount: 40 * dollar, FundingProofID: pf + "-profit", ConfirmedFunded: true, FreshCloseOnly: true}},
				})
				lots[actor] = Lot{Account: actor, Side: target, Schedule: s, Open: lab.OpenLot{Qty: 4 * dollar, EntryNotional: 400 * dollar, RiskMargin: 40 * dollar, ForcedReserve: 8 * dollar}, Version: 8}
				b[Wallet(actor)] = 0
				b[Risk(actor)] = 40 * dollar
				b[Reserve(actor)] = 8 * dollar
				b[Funds(pf+"-profit")] = 40 * dollar
			}
			orig := Lot{Account: "debtor", Side: side, Schedule: s, Open: lab.OpenLot{Qty: 10 * dollar, EntryNotional: 1000 * dollar, RiskMargin: 100 * dollar, ForcedReserve: 20 * dollar}, Version: 1}
			sc := Scenario{Contract: contract, Lots: lots, Incidents: map[string]Incident{inc: {Candidate: req,
				CompletedLossSlices: []LossSlice{{FillID: old[0].ID, Original: orig, Quantity: 2 * dollar, ExecutedPrice: int64(old[0].Price)}},
				DebtorLotID:         "residual", DebtorLotVersion: 2, DebtorMark: adlPrice,
			}}}
			if e = Seed(ctx, db, p, sc, b); e != nil {
				t.Fatal(e)
			}
			if _, e = Run(ctx, db, p, Command{Kind: Recover, ID: p + "-fire", IncidentID: inc}); e != nil {
				t.Fatal(e)
			}
			n, state, e := info(ctx, db, p)
			if e != nil || len(state.Lots) != 0 || n.Balances[benefit(inc)] != 20*dollar || n.Balances[Wallet("selected1")] != 80*dollar || n.Balances[Wallet("selected2")] != 80*dollar ||
				n.Balances[Wallet("unrelated")] != 100*dollar || n.Balances[feeTreasury] != 16*dollar || n.Balances[clearing] != 80*dollar || total(n.Balances) != total(b) {
				t.Fatal(n.Balances, state.Lots, e)
			}
			plan := state.Incidents[inc].Completion
			if plan == nil || plan.NormalFilledQuantity != 2*dollar || plan.ADLFilledQuantity != 8*dollar || len(plan.Closes) != 2 || plan.Closes[0].AccountID != "selected1" || plan.RecoveredProfit != 16*dollar || plan.TreasuryRecovery != 4*dollar {
				t.Fatalf("native ranked recovery %+v", plan)
			}
		})
	}
}

func TestNativeAdverseFourUnitProposalCannotSpendFeeLock(t *testing.T) {
	ctx, db := env(t)
	s := schedule(t)
	p := prefix()
	l := lab.OpenLot{Qty: 4 * dollar, EntryNotional: 400 * dollar, RiskMargin: 40 * dollar, ForcedReserve: 8 * dollar}
	draft, e := lab.PlanClose(l, s, lab.Long, lab.Liquidation, 4*dollar, 85*dollar, false)
	if e != nil || draft.PnL != -60*dollar || draft.TradingDeficit != 20*dollar || draft.ForcedFee != 8*dollar {
		t.Fatalf("incorrect hypothetical adverse close: %+v %v", draft, e)
	}
	now := time.Now()
	matchID, incident := p+"-adverse", p+"-incident"
	fixture := Scenario{Contract: contract,
		Lots: map[string]Lot{"at-risk": {Account: "debtor", Side: lab.Long, Schedule: s, Open: l, Version: 1}},
		Matches: map[string]MatchProof{matchID: {Kind: Close, Account: "debtor", Contract: contract, LotID: "at-risk", IncidentID: incident, Quantity: 4 * dollar, Price: 85 * dollar, Mark: 85 * dollar,
			CloseKind: lab.Liquidation, ObservedAt: now, ExpiresAt: now.Add(time.Minute), ExpectedLotVersion: 1}},
	}
	b := map[string]int64{Wallet("debtor"): 0, Risk("at-risk"): 40 * dollar, Reserve("at-risk"): 8 * dollar, feeTreasury: 0, clearing: 0, benefit(incident): 0}
	if e = Seed(ctx, db, p, fixture, b); e != nil {
		t.Fatal(e)
	}
	c := Command{Kind: Close, ID: p + "-bad-fill", Account: "debtor", LotID: "at-risk", IncidentID: incident, ProofID: matchID}
	for i := 0; i < 2; i++ {
		if _, e = Run(ctx, db, p, c); e == nil || !strings.Contains(e.Error(), "unfunded trading deficit") {
			t.Fatalf("unfunded proposal accepted: %v", e)
		}
	}
	n, recovered, e := info(ctx, db, p)
	if e != nil || n.Version != 0 || recovered.Lots["at-risk"].Open != l {
		t.Fatalf("unfunded proposal mutated the position or ledger: %v", e)
	}
	for account, v := range b {
		if n.Balances[account] != v {
			t.Fatalf("unfunded entry mutated %s", account)
		}
	}
	if _, _, e = db.ReadEffect(ctx, p, c.ID); !errors.Is(e, j.ErrNotFound) {
		t.Fatalf("unfunded proposal wrote a successful receipt: %v", e)
	}
}
