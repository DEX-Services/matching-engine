package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

type acctSnapshot struct {
	Engine        engineAcct
	BackendTotal  string
	BackendLocked string
	Positions     []enginePos
	Orders        []engineOrder
}

// rawToUnits renders backend raw (6 decimals) as the engine's decimal string.
func rawToUnits(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "0" {
		return "0"
	}
	neg := strings.HasPrefix(raw, "-")
	raw = strings.TrimPrefix(raw, "-")
	for len(raw) <= 6 {
		raw = "0" + raw
	}
	i, f := raw[:len(raw)-6], strings.TrimRight(raw[len(raw)-6:], "0")
	out := i
	if f != "" {
		out += "." + f
	}
	if neg {
		out = "-" + out
	}
	return out
}

func (s *e2eStack) snapshot(acct string) acctSnapshot {
	s.t.Helper()
	total, locked := s.backendRow(acct)
	return acctSnapshot{
		Engine: s.engineBalance(acct), BackendTotal: total, BackendLocked: locked,
		Positions: s.enginePositions(acct), Orders: s.engineOrders(acct),
	}
}

// requireConsistent checks the engine and backend agree for one account.
func (s *e2eStack) requireConsistent(acct string) {
	s.t.Helper()
	sn := s.snapshot(acct)
	if got, want := sn.Engine.Reserved, rawToUnits(sn.BackendLocked); got != want {
		s.t.Errorf("%s: engine reserved %s != backend locked %s", acct, got, want)
	}
	if got, want := sn.Engine.Balance, rawToUnits(sn.BackendTotal); got != want {
		s.t.Errorf("%s: engine balance %s != backend total %s", acct, got, want)
	}
}

func mustOK(t *testing.T, what string, code int, body string) {
	t.Helper()
	if code != http.StatusOK {
		t.Fatalf("%s: status %d: %s", what, code, body)
	}
}

func orderTrades(t *testing.T, body string) int {
	t.Helper()
	var r struct {
		Trades int `json:"trades"`
	}
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		t.Fatalf("decode %q: %v", body, err)
	}
	return r.Trades
}

// TestE2E_KillRestartRestoresOrdersPositionsAndLocks runs the real engine and
// backend, SIGKILLs the engine with a resting partially filled order and open
// positions, restarts it, and checks every restored fact against the backend.
func TestE2E_KillRestartRestoresOrdersPositionsAndLocks(t *testing.T) {
	s := newE2EStack(t)
	s.startBackend()
	s.addUser("u-a", "10000000000")
	s.addUser("u-b", "10000000000")
	s.migrateClientOrders()

	st := s.startEngineVerified()
	if !st.Verified {
		t.Fatalf("fresh, empty deployment should verify: %+v", st.Detail)
	}

	code, body := s.place("u-a", "SELL", "LIMIT", "50000", "1", "a-1")
	mustOK(t, "maker", code, body)
	code, body = s.place("u-b", "BUY", "IOC", "50000", "0.4", "b-1")
	mustOK(t, "taker", code, body)
	if n := orderTrades(t, body); n != 1 {
		t.Fatalf("taker trades = %d, want 1: %s", n, body)
	}
	s.waitJournalApplied(t, 1)

	pre := map[string]acctSnapshot{"u-a": s.snapshot("u-a"), "u-b": s.snapshot("u-b")}
	if len(pre["u-a"].Orders) != 1 || len(pre["u-a"].Positions) != 1 || len(pre["u-b"].Positions) != 1 {
		t.Fatalf("scenario did not produce an open order and positions: %+v", pre)
	}
	// Before the restart the engine's reservation for a partially filled
	// maker is lower than the backend's lock by the fee charged against it
	// (the engine takes the fee out of the reservation; the backend does not).
	// Record it; recovery must not mistake this routine drift for corruption.
	t.Logf("pre-kill maker: engine reserved=%s backend locked=%s", pre["u-a"].Engine.Reserved, rawToUnits(pre["u-a"].BackendLocked))

	s.killEngine()
	st = s.startEngineVerified()
	if !st.Verified {
		t.Fatalf("restart not verified: state=%s issues=%v accounts=%v", st.State, st.Detail.GlobalIssues, st.Detail.AccountIssues)
	}
	if st.Detail.RestoredOrders != 1 || st.Detail.RestoredPositions != 2 {
		t.Fatalf("restored orders=%d positions=%d, want 1 and 2", st.Detail.RestoredOrders, st.Detail.RestoredPositions)
	}

	for _, a := range []string{"u-a", "u-b"} {
		got := s.snapshot(a)
		if !reflect.DeepEqual(got.Orders, pre[a].Orders) || !reflect.DeepEqual(got.Positions, pre[a].Positions) ||
			got.BackendTotal != pre[a].BackendTotal || got.BackendLocked != pre[a].BackendLocked {
			t.Errorf("%s changed across kill/restart:\n before %+v\n after  %+v", a, pre[a], got)
		}
		if got.Engine.Balance != pre[a].Engine.Balance {
			t.Errorf("%s engine balance %s -> %s across restart", a, pre[a].Engine.Balance, got.Engine.Balance)
		}
	}
	// After recovery the engine's ledger agrees with the backend exactly.
	s.requireConsistent("u-a")
	s.requireConsistent("u-b")

	// A retry of the already-executed taker request replays its outcome; it
	// must not trade again.
	code, body = s.place("u-b", "BUY", "IOC", "50000", "0.4", "b-1")
	if code != http.StatusOK {
		t.Fatalf("duplicate retry: %d %s", code, body)
	}
	if got := s.enginePositions("u-b"); !reflect.DeepEqual(got, pre["u-b"].Positions) {
		t.Fatalf("duplicate request traded again: %+v", got)
	}

	// The restored order is live and settles against the backend.
	code, body = s.place("u-b", "BUY", "IOC", "50000", "0.6", "b-2")
	mustOK(t, "second taker", code, body)
	if n := orderTrades(t, body); n != 1 {
		t.Fatalf("restored maker did not trade: %s", body)
	}
	s.waitJournalApplied(t, 2)
	if got := s.engineOrders("u-a"); len(got) != 0 {
		t.Fatalf("maker order still resting: %+v", got)
	}
	if pos := s.enginePositions("u-b"); len(pos) != 1 || pos[0].Size != "1" {
		t.Fatalf("taker position = %+v, want size 1", pos)
	}
	s.requireConsistent("u-a")
	s.requireConsistent("u-b")
	if n := s.fillKeyCount(); n != 2 {
		t.Fatalf("backend fill idempotency keys = %d, want 2 (one per trade)", n)
	}
}

func (s *e2eStack) waitJournalApplied(t *testing.T, want int) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if s.journalCount("applied") >= want && s.journalCount("pending") == 0 {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	var rows []string
	r, _ := s.direct.Query(context.Background(), `SELECT effect_id, state FROM settlement_journal`)
	for r.Next() {
		var id, st string
		_ = r.Scan(&id, &st)
		rows = append(rows, fmt.Sprintf("%s=%s", id[:20], st))
	}
	r.Close()
	t.Fatalf("journal did not reach %d applied with none pending: %v", want, rows)
}
