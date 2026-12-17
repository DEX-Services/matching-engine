package settlement

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/settlejournal"
	"github.com/dex/matching-engine/internal/testpg"
	"github.com/jackc/pgx/v5/pgxpool"
)

// fakeFillBackend stands in for Dex-Backend's /internal/settlement/fill. It
// models the backend's idempotency: a key that already committed replays and
// is not applied twice. loseAcks makes the first N calls commit and then
// return 500, which is a committed write with a lost response.
type fakeFillBackend struct {
	mu        sync.Mutex
	srv       *httptest.Server
	requests  []fillRequestRecord
	applied   map[string]bool
	loseAcks  int
	alwaysErr bool
}

type fillRequestRecord struct {
	Key  string
	Legs []backendclient.FillLeg
	Fees []backendclient.FillFee
}

func newFakeFillBackend(t *testing.T) *fakeFillBackend {
	t.Helper()
	fb := &fakeFillBackend{applied: map[string]bool{}}
	fb.srv = httptest.NewServer(http.HandlerFunc(fb.serve))
	t.Cleanup(fb.srv.Close)
	t.Setenv("DEX_BACKEND_URL", fb.srv.URL)
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", "test-secret")
	return fb
}

func (fb *fakeFillBackend) serve(w http.ResponseWriter, r *http.Request) {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	var req struct {
		Legs []backendclient.FillLeg `json:"legs"`
		Fees []backendclient.FillFee `json:"fees"`
	}
	_ = json.Unmarshal(body, &req)
	key := r.Header.Get("Idempotency-Key")
	fb.requests = append(fb.requests, fillRequestRecord{Key: key, Legs: req.Legs, Fees: req.Fees})
	if fb.alwaysErr {
		http.Error(w, "injected failure", http.StatusInternalServerError)
		return
	}
	if fb.applied[key] {
		w.WriteHeader(http.StatusOK)
		return
	}
	fb.applied[key] = true
	if fb.loseAcks > 0 {
		fb.loseAcks--
		http.Error(w, "committed but ack lost", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (fb *fakeFillBackend) snapshot() []fillRequestRecord {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	return append([]fillRequestRecord(nil), fb.requests...)
}

// journalTestPool connects to the isolated temporary PostgreSQL named by
// DEX_TEMP_PG_URL and recreates the journal table. Tests skip without it and
// refuse any DSN that points at the live dexdb database.
func journalTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	return testpg.Open(t, settlejournal.Schema)
}

func journaledFixture(t *testing.T, pool *pgxpool.Pool, funded ...string) (*risk.Ledger, *FuturesSettlement) {
	t.Helper()
	ledger, f := batchFixture(t, funded...)
	f.backend = backendclient.New()
	f.SetJournal(settlejournal.New(pool))
	return ledger, f
}

func rowState(t *testing.T, pool *pgxpool.Pool, effectID string) string {
	t.Helper()
	var state string
	if err := pool.QueryRow(context.Background(), `SELECT state FROM settlement_journal WHERE effect_id=$1`, effectID).Scan(&state); err != nil {
		t.Fatalf("read state %s: %v", effectID, err)
	}
	return state
}

func TestJournaledSettleSendsOneAtomicCallAndMarksApplied(t *testing.T) {
	pool := journalTestPool(t)
	fb := newFakeFillBackend(t)
	ledger, f := journaledFixture(t, pool, "buyer", "seller")
	trades := []*models.Trade{batchTrade("t-ok-1", "buyer", "seller", 1)}

	if _, err := f.SettleBatch(trades); err != nil {
		t.Fatalf("SettleBatch: %v", err)
	}
	f.WaitFinalized()

	reqs := fb.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("backend calls = %d, want 1", len(reqs))
	}
	effectID := batchEffectID(trades)
	if reqs[0].Key != effectID {
		t.Errorf("idempotency key = %q, want stable effect id %q", reqs[0].Key, effectID)
	}
	if len(reqs[0].Legs) == 0 || len(reqs[0].Fees) == 0 {
		t.Errorf("legs=%d fees=%d, want both non-empty", len(reqs[0].Legs), len(reqs[0].Fees))
	}
	if got := rowState(t, pool, effectID); got != settlejournal.StateApplied {
		t.Errorf("journal state = %s, want applied", got)
	}
	if len(f.BlockedAccounts()) != 0 {
		t.Errorf("accounts blocked after success: %v", f.BlockedAccounts())
	}
	if ledger.Balance("buyer", models.Futures, "USDC").Equal(fixedpoint.FromInt64(1_000_000)) {
		t.Error("in-memory buyer balance unchanged")
	}
}

func TestJournaledDuplicateBatchIsRefusedWithoutSecondEffect(t *testing.T) {
	pool := journalTestPool(t)
	fb := newFakeFillBackend(t)
	ledger, f := journaledFixture(t, pool, "buyer", "seller")
	trades := []*models.Trade{batchTrade("t-dup-1", "buyer", "seller", 1)}

	if _, err := f.SettleBatch(trades); err != nil {
		t.Fatalf("first SettleBatch: %v", err)
	}
	f.WaitFinalized()
	before := ledger.Balance("buyer", models.Futures, "USDC")

	if _, err := f.SettleBatch(trades); err == nil {
		t.Fatal("duplicate batch was accepted")
	}
	f.WaitFinalized()
	if got := len(fb.snapshot()); got != 1 {
		t.Errorf("backend calls after duplicate = %d, want 1", got)
	}
	if !ledger.Balance("buyer", models.Futures, "USDC").Equal(before) {
		t.Error("duplicate changed the in-memory buyer balance")
	}
}

func TestJournaledLostAckReplaysSameKeyWithoutDoubleApply(t *testing.T) {
	pool := journalTestPool(t)
	fb := newFakeFillBackend(t)
	fb.loseAcks = 1
	_, f := journaledFixture(t, pool, "buyer", "seller")
	trades := []*models.Trade{batchTrade("t-ack-1", "buyer", "seller", 1)}

	if _, err := f.SettleBatch(trades); err != nil {
		t.Fatalf("SettleBatch: %v", err)
	}
	f.WaitFinalized()

	reqs := fb.snapshot()
	if len(reqs) != 2 {
		t.Fatalf("backend calls = %d, want 2 (lost ack then replay)", len(reqs))
	}
	if reqs[0].Key != reqs[1].Key {
		t.Errorf("retry used a different key: %q vs %q", reqs[0].Key, reqs[1].Key)
	}
	if got := rowState(t, pool, batchEffectID(trades)); got != settlejournal.StateApplied {
		t.Errorf("journal state = %s, want applied", got)
	}
}

func TestJournaledExhaustedRetriesBlockOnlyAffectedAccounts(t *testing.T) {
	pool := journalTestPool(t)
	fb := newFakeFillBackend(t)
	fb.alwaysErr = true
	_, f := journaledFixture(t, pool, "buyer", "seller", "bystander", "other-seller")
	trades := []*models.Trade{batchTrade("t-block-1", "buyer", "seller", 1)}

	if _, err := f.SettleBatch(trades); err != nil {
		t.Fatalf("SettleBatch: %v", err)
	}
	f.WaitFinalized()

	if got := rowState(t, pool, batchEffectID(trades)); got != settlejournal.StateBlocked {
		t.Errorf("journal state = %s, want blocked", got)
	}
	blocked := f.BlockedAccounts()
	if strings.Join(blocked, ",") != "buyer,seller" {
		t.Fatalf("blocked accounts = %v, want [buyer seller]", blocked)
	}
	if _, err := f.SettleBatch([]*models.Trade{batchTrade("t-block-2", "buyer", "other-seller", 1)}); err == nil {
		t.Error("settlement for a blocked account was accepted")
	}
	if !f.AccountBlocked("buyer") || !f.AccountBlocked("seller") {
		t.Error("affected accounts must report AccountBlocked for admission")
	}
	if f.AccountBlocked("unrelated-trader") {
		t.Error("unrelated account must not be blocked")
	}
	fb.mu.Lock()
	fb.alwaysErr = false
	fb.mu.Unlock()
	if _, err := f.SettleBatch([]*models.Trade{batchTrade("t-free-1", "bystander", "other-seller", 1)}); err != nil {
		t.Errorf("unrelated accounts should settle: %v", err)
	}
	f.WaitFinalized()
}

func TestJournaledFailedBatchPersistsNoIntent(t *testing.T) {
	pool := journalTestPool(t)
	fb := newFakeFillBackend(t)
	_, f := journaledFixture(t, pool, "buyer")
	// The seller is unfunded, so the second fill fails before any intent is
	// written. Nothing may reach the journal or the backend.
	trades := []*models.Trade{batchTrade("t-fail-1", "buyer", "unfunded", 1)}

	if _, err := f.SettleBatch(trades); err == nil {
		t.Fatal("expected settlement to fail")
	}
	f.WaitFinalized()
	if got := len(fb.snapshot()); got != 0 {
		t.Errorf("backend calls = %d, want 0", got)
	}
	var n int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM settlement_journal`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("journal rows = %d, want 0", n)
	}
}

func TestJournaledMultiFillBatchIsOneAtomicCall(t *testing.T) {
	pool := journalTestPool(t)
	fb := newFakeFillBackend(t)
	_, f := journaledFixture(t, pool, "buyer", "s1", "s2")
	trades := []*models.Trade{batchTrade("t-m-1", "buyer", "s1", 1), batchTrade("t-m-2", "buyer", "s2", 1)}

	if _, err := f.SettleBatch(trades); err != nil {
		t.Fatalf("SettleBatch: %v", err)
	}
	f.WaitFinalized()

	reqs := fb.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("backend calls = %d, want one call for the whole FOK batch", len(reqs))
	}
	if len(reqs[0].Fees) < 2 {
		t.Errorf("fees = %d, want fees for both fills in the batch", len(reqs[0].Fees))
	}
}

func TestJournaledRestartReplaysPendingRowWithStoredPayload(t *testing.T) {
	pool := journalTestPool(t)
	fb := newFakeFillBackend(t)
	trades := []*models.Trade{batchTrade("t-restart-1", "buyer", "seller", 1)}
	effectID := batchEffectID(trades)

	// Simulate a crash after the intent was persisted but before settlement
	// was acknowledged: a pending row with the exact payload.
	legs := []backendclient.FillLeg{{UserID: "buyer", Market: "FUTURES", Asset: "USDC", Op: "settle_locked", Amount: "1000"}}
	fees := []backendclient.FillFee{{PayerUserID: "buyer", Asset: "USDC", Amount: "5", Category: "futures", TradeRef: "t-restart-1"}}
	payload, fp, err := encodeIntent(legs, fees)
	if err != nil {
		t.Fatal(err)
	}
	store := settlejournal.New(pool)
	if _, _, err := store.Begin(context.Background(), effectID, []string{"buyer", "seller"}, fp, payload); err != nil {
		t.Fatalf("seed pending row: %v", err)
	}

	_, restarted := journaledFixture(t, pool, "buyer", "seller")
	if err := restarted.Recover(context.Background()); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	restarted.WaitFinalized()

	reqs := fb.snapshot()
	if len(reqs) != 1 || reqs[0].Key != effectID {
		t.Fatalf("replay calls = %+v, want one call with key %s", reqs, effectID)
	}
	if len(reqs[0].Legs) != 1 || reqs[0].Legs[0].Amount != "1000" || reqs[0].Fees[0].Amount != "5" {
		t.Errorf("replay did not use the stored payload: %+v", reqs[0])
	}
	if got := rowState(t, pool, effectID); got != settlejournal.StateApplied {
		t.Errorf("state after replay = %s, want applied", got)
	}
	if len(restarted.BlockedAccounts()) != 0 {
		t.Errorf("accounts still blocked after proven replay: %v", restarted.BlockedAccounts())
	}
}

func TestJournaledReplayEffectClearsBlockOnlyAfterProof(t *testing.T) {
	pool := journalTestPool(t)
	fb := newFakeFillBackend(t)
	fb.alwaysErr = true
	trades := []*models.Trade{batchTrade("t-replay-1", "buyer", "seller", 1)}
	effectID := batchEffectID(trades)
	payload, fp, err := encodeIntent(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := settlejournal.New(pool).Begin(context.Background(), effectID, []string{"buyer", "seller"}, fp, payload); err != nil {
		t.Fatal(err)
	}
	_, restarted := journaledFixture(t, pool, "buyer", "seller")
	if err := restarted.Recover(context.Background()); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if err := restarted.ReplayEffect(context.Background(), effectID); err == nil {
		t.Fatal("replay while backend is failing must be refused")
	}
	if !restarted.AccountBlocked("buyer") {
		t.Fatal("buyer must stay blocked while unproven")
	}
	fb.alwaysErr = false
	if err := restarted.ReplayEffect(context.Background(), effectID); err != nil {
		t.Fatalf("replay after backend recovers: %v", err)
	}
	if got := rowState(t, pool, effectID); got != settlejournal.StateApplied {
		t.Errorf("state = %s, want applied", got)
	}
	if restarted.AccountBlocked("buyer") || restarted.AccountBlocked("seller") {
		t.Error("accounts must unblock once the row is applied")
	}
	if err := restarted.ReplayEffect(context.Background(), effectID); err == nil {
		t.Error("replay of an applied effect must be refused")
	}
}

func TestJournaledRecoverKeepsUnprovableRowBlocked(t *testing.T) {
	pool := journalTestPool(t)
	fb := newFakeFillBackend(t)
	fb.alwaysErr = true
	trades := []*models.Trade{batchTrade("t-unproven-1", "buyer", "seller", 1)}
	effectID := batchEffectID(trades)
	payload, fp, err := encodeIntent(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := settlejournal.New(pool).Begin(context.Background(), effectID, []string{"buyer", "seller"}, fp, payload); err != nil {
		t.Fatal(err)
	}

	_, restarted := journaledFixture(t, pool, "buyer", "seller")
	if err := restarted.Recover(context.Background()); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if got := rowState(t, pool, effectID); got != settlejournal.StateBlocked {
		t.Errorf("state = %s, want blocked", got)
	}
	if got := strings.Join(restarted.BlockedAccounts(), ","); got != "buyer,seller" {
		t.Errorf("blocked = %q, want buyer,seller", got)
	}
}

func TestForcedLiquidationLostWalletAckRollsBackUntilReplayProvesEffect(t *testing.T) {
	pool := journalTestPool(t)
	fb := newFakeFillBackend(t)
	ledger, f := journaledFixture(t, pool, "customer", "peer")
	open := batchTrade("forced-open", "customer", "peer", 2)
	if err := f.Settle(open); err != nil {
		t.Fatal(err)
	}
	f.WaitFinalized()
	old := f.SetLiquidationPending(f.GetPosition("customer", open.Symbol), true)
	before := ledger.Balance("customer", models.Futures, "USDC")
	forced := batchTrade("forced-close", "peer", "customer", 1)
	forced.SellOrder.ID = "forced-ioc"
	forced.SellOrder.Type = models.IOC
	forced.SellOrder.ReduceOnly = true
	forced.SellOrder.InternalLiquidation = true
	forced.SellOrder.ReduceOnlyGeneration = old.ReduceOnlyGeneration()
	forced.SellOrder.LiquidationFeeRate = fixedpoint.MustFromString("0.02")
	forced.TakerOrderID = forced.SellOrder.ID
	forced.MakerSide = models.Buy
	fb.mu.Lock()
	fb.loseAcks = 1
	fb.mu.Unlock()

	if err := f.Settle(forced); err == nil || !strings.Contains(err.Error(), "outcome unproven") {
		t.Fatalf("expected an unproven wallet outcome, got %v", err)
	}
	if after := f.GetPosition("customer", open.Symbol); after == nil || after.Size != old.Size || !after.LiquidationPending {
		t.Fatalf("unproven wallet changed position: %#v", after)
	}
	if ledger.Balance("customer", models.Futures, "USDC") != before || !f.AccountBlocked("customer") || !f.AccountBlocked("peer") {
		t.Fatal("unproven wallet changed the ledger or did not quarantine both accounts")
	}
	if !forced.TakerFeePaid.IsZero() {
		t.Fatal("unproven wallet populated a published trade fee")
	}
	id := batchEffectID([]*models.Trade{forced})
	if got := rowState(t, pool, id); got != settlejournal.StateBlocked {
		t.Fatalf("journal state = %s, want blocked", got)
	}
	if err := f.ReplayEffect(context.Background(), id); err == nil || !strings.Contains(err.Error(), "requires restart") {
		t.Fatalf("running process must not unblock a rolled-back fill: %v", err)
	}
	if err := f.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !f.AccountBlocked("customer") || !f.AccountBlocked("peer") {
		t.Fatal("wallet proof alone released the original process before state repair")
	}
	if got := rowState(t, pool, id); got != settlejournal.StateApplied {
		t.Fatalf("journal state after replay = %s, want applied", got)
	}
	reqs := fb.snapshot()
	if len(reqs) != 3 || reqs[1].Key != id || reqs[2].Key != id {
		t.Fatalf("forced settle and recovery did not use one stable key: %#v", reqs)
	}
	foundPenalty := false
	for _, fee := range reqs[1].Fees {
		if fee.PayerUserID == "customer" && fee.Category == "liquidation" && fee.FromAvailable &&
			fee.Amount == backendclient.ToRawUnits(fixedpoint.FromInt64(1000)) {
			foundPenalty = true
		}
	}
	if !foundPenalty {
		t.Fatalf("wrong liquidation fee: %#v", reqs[1].Fees)
	}
}

// A later successful voluntary finalizer on the same account must not lift a
// forced-fill restart hold.
func TestForcedLiquidationRestartHoldSurvivesOrdinaryUnblock(t *testing.T) {
	_, f := batchFixture(t, "customer", "peer")
	f.blockAccounts([]string{"customer"})
	f.holdLiquidationUntilRestart([]string{"customer", "peer"})
	f.unblockAccounts([]string{"customer", "peer"})
	if !f.AccountBlocked("customer") || !f.AccountBlocked("peer") || len(f.BlockedAccounts()) != 2 {
		t.Fatal("ordinary finalization lifted a forced-fill restart hold")
	}
}
