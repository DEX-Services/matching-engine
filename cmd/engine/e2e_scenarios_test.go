package main

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

// dropFillAckThenKill makes the next settlement call reach the backend and
// commit, then discards the backend's response and SIGKILLs the engine at that
// instant: a genuine lost acknowledgement combined with a crash.
func (s *e2eStack) dropFillAckThenKill() {
	s.fault.dropAck = func(path string) bool { return path == "/internal/settlement/fill" }
	s.fault.afterDrop = s.killEngine
}

func (s *e2eStack) clearFaults() {
	s.fault.dropAck = nil
	s.fault.afterDrop = nil
}

func (s *e2eStack) waitFor(t *testing.T, what string, timeout time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func (s *e2eStack) twoUsers() {
	s.addUser("u-a", "10000000000")
	s.addUser("u-b", "10000000000")
	s.migrateClientOrders()
}

// A committed settlement whose acknowledgement is lost, with the engine killed
// at that moment. The backend applied the fill exactly once; the engine never
// learned that. After restart the journal replay must not apply it twice, the
// store must be brought forward, and the order, positions and balances must
// match the backend.
func TestE2E_LostAckAfterBackendCommitThenKill(t *testing.T) {
	s := newE2EStack(t)
	s.startBackend()
	s.twoUsers()
	if st := s.startEngineVerified(); !st.Verified {
		t.Fatalf("fresh start: %+v", st.Detail)
	}
	code, body := s.place("u-a", "SELL", "LIMIT", "50000", "1", "a-1")
	mustOK(t, "maker", code, body)

	s.dropFillAckThenKill()
	code, body = s.place("u-b", "BUY", "IOC", "50000", "0.4", "b-1")
	t.Logf("order response before asynchronous settlement fault: %d %s", code, strings.TrimSpace(body))
	s.waitFor(t, "settlement acknowledgement to be dropped", 60*time.Second, func() bool { return s.fault.drops.Load() == 1 })
	time.Sleep(time.Second) // allow the proxy's kill callback to finish
	s.clearFaults()
	if got := s.fault.drops.Load(); got != 1 {
		t.Fatalf("acknowledgements dropped = %d, want exactly 1", got)
	}
	if n := s.fillKeyCount(); n != 1 {
		t.Fatalf("backend applied the fill %d times, want exactly once", n)
	}
	if n := s.journalCount("pending"); n != 1 {
		t.Fatalf("journal pending = %d, want 1 (the engine never learned the outcome)", n)
	}
	beTotalB, beLockedB := s.backendRow("u-b")

	st := s.startEngineVerified()
	if !st.Verified {
		t.Fatalf("restart after lost ack not verified: %v %v", st.Detail.GlobalIssues, st.Detail.AccountIssues)
	}
	s.waitFor(t, "journal replay to mark the effect applied", 60*time.Second, func() bool { return s.journalCount("pending") == 0 })
	if n := s.journalCount("applied"); n != 1 {
		t.Fatalf("journal applied = %d, want 1", n)
	}
	if n := s.fillKeyCount(); n != 1 {
		t.Fatalf("replay applied the fill again: %d idempotency keys", n)
	}
	if total, locked := s.backendRow("u-b"); total != beTotalB || locked != beLockedB {
		t.Fatalf("taker balances moved on replay: %s/%s -> %s/%s", beTotalB, beLockedB, total, locked)
	}

	if got := s.engineOrders("u-a"); len(got) != 1 || got[0].Filled != "0.4" {
		t.Fatalf("maker order after recovery = %+v, want one order filled 0.4", got)
	}
	if pos := s.enginePositions("u-b"); len(pos) != 1 || pos[0].Size != "0.4" || pos[0].Side != "BUY" {
		t.Fatalf("taker position = %+v", pos)
	}
	if pos := s.enginePositions("u-a"); len(pos) != 1 || pos[0].Size != "0.4" || pos[0].Side != "SELL" {
		t.Fatalf("maker position = %+v", pos)
	}
	s.requireConsistent("u-a")
	s.requireConsistent("u-b")

	// The retried request has an unknown outcome. It must never trade again.
	code, body = s.place("u-b", "BUY", "IOC", "50000", "0.4", "b-1")
	t.Logf("retry of the uncertain request: %d %s", code, strings.TrimSpace(body))
	if pos := s.enginePositions("u-b"); len(pos) != 1 || pos[0].Size != "0.4" {
		t.Fatalf("retry of an uncertain order traded again: %+v", pos)
	}

	// The recovered book is live.
	code, body = s.place("u-b", "BUY", "IOC", "50000", "0.6", "b-2")
	mustOK(t, "post-recovery taker", code, body)
	s.waitJournalApplied(t, 2)
	if pos := s.enginePositions("u-b"); len(pos) != 1 || pos[0].Size != "1" {
		t.Fatalf("taker position after recovered maker filled = %+v, want 1", pos)
	}
	s.requireConsistent("u-a")
	s.requireConsistent("u-b")
}

// The engine's PostgreSQL connections are severed while an order rests. The
// order exists in memory and the backend locked funds for it, but the state
// store never saw it. After a kill and restart the lock has no order behind
// it: that account is held, an unrelated account trades, and the operator's
// cancel-account releases the stale lock.
func TestE2E_PostgresInterruptionLeavesStaleLockHeldThenOperatorRelease(t *testing.T) {
	s := newE2EStack(t)
	s.startBackend()
	s.twoUsers()
	if st := s.startEngineVerified(); !st.Verified {
		t.Fatalf("fresh start: %+v", st.Detail)
	}

	s.engPG.Cut()

	// With a clientOrderId the durable reservation cannot be written, so the
	// engine must refuse before reserving or matching anything.
	code, body := s.place("u-a", "SELL", "LIMIT", "50000", "1", "a-with-id")
	if code != http.StatusServiceUnavailable {
		t.Fatalf("order with clientOrderId during the outage: %d %s, want 503", code, body)
	}
	if _, locked := s.backendRow("u-a"); locked != "0" {
		t.Fatalf("a refused order left a backend lock: %s", locked)
	}
	if got := s.engineOrders("u-a"); len(got) != 0 {
		t.Fatalf("a refused order is resting: %+v", got)
	}

	// Without one, the order rests in memory and locks funds, but its durable
	// record cannot be written: the client is told so and trading is held.
	code, body = s.place("u-a", "SELL", "LIMIT", "50000", "1", "")
	if code != http.StatusServiceUnavailable {
		t.Fatalf("resting order whose state could not be stored: %d %s, want 503", code, body)
	}
	if st, ok := s.status(); !ok || !st.FlushHold || st.State != "held_state_store_write_failed" {
		t.Fatalf("status during outage = %+v", st)
	}
	if code, _ = s.place("u-b", "BUY", "LIMIT", "40000", "0.1", ""); code != http.StatusServiceUnavailable {
		t.Fatalf("new orders must be held while state cannot be stored: %d", code)
	}
	if _, locked := s.backendRow("u-a"); locked == "0" {
		t.Fatal("expected the unrecorded order to have locked funds in the backend")
	}

	s.killEngine() // the unrecorded order is lost with the process
	s.engPG.Restore()

	st := s.startEngineVerified()
	if !st.Verified {
		t.Fatalf("an account-level mismatch must not hold all trading: %v", st.Detail.GlobalIssues)
	}
	if len(st.Detail.HeldAccounts) != 1 || st.Detail.HeldAccounts[0] != "u-a" {
		t.Fatalf("held accounts = %v, want only u-a (issues: %v)", st.Detail.HeldAccounts, st.Detail.AccountIssues)
	}
	if got := s.engineOrders("u-a"); len(got) != 0 {
		t.Fatalf("an unprovable order must not be restored: %+v", got)
	}

	if code, _ = s.place("u-a", "SELL", "LIMIT", "50000", "1", ""); code != http.StatusConflict {
		t.Fatalf("held account order: %d, want 409", code)
	}
	if code, body = s.place("u-b", "BUY", "LIMIT", "40000", "0.1", "b-ok"); code != http.StatusOK {
		t.Fatalf("an unrelated account must keep trading: %d %s", code, body)
	}

	// Operator resolution releases the stale lock and closes the account's
	// stored orders. It cancels; it never resubmits.
	if code, body = s.engineDo(http.MethodPost, "/admin/recovery/cancel-account?account=u-a&operator=ops&reason=lock+with+no+order+after+PG+outage"); code != http.StatusOK {
		t.Fatalf("cancel-account: %d %s", code, body)
	}
	if total, locked := s.backendRow("u-a"); locked != "0" || total != "10000000000" {
		t.Fatalf("after release backend total/locked = %s/%s", total, locked)
	}
	s.requireConsistent("u-a")
	var audits int
	if err := s.direct.QueryRow(context.Background(), `SELECT count(*) FROM engine_state_audit WHERE action = 'cancel-account'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("audit rows = %d err=%v", audits, err)
	}
	if code, body = s.place("u-a", "SELL", "LIMIT", "50000", "1", "a-after"); code != http.StatusOK {
		t.Fatalf("released account cannot trade: %d %s", code, body)
	}
}

// A multi-fill FOK order settles as one backend transaction. With the
// acknowledgement lost and the engine killed, the result after recovery is all
// three fills or none, never a prefix.
func TestE2E_MultiFillFOKAllOrNothingAcrossLostAckAndKill(t *testing.T) {
	s := newE2EStack(t)
	s.startBackend()
	s.twoUsers()
	if st := s.startEngineVerified(); !st.Verified {
		t.Fatalf("fresh start: %+v", st.Detail)
	}
	for i, p := range []string{"50000", "50010", "50020"} {
		code, body := s.place("u-a", "SELL", "LIMIT", p, "0.1", "a-"+string(rune('1'+i)))
		mustOK(t, "maker level "+p, code, body)
	}

	// A FOK that cannot fill completely changes nothing.
	code, body := s.place("u-b", "BUY", "FOK", "50020", "0.5", "b-big")
	t.Logf("oversized FOK: %d %s", code, strings.TrimSpace(body))
	if pos := s.enginePositions("u-b"); len(pos) != 0 {
		t.Fatalf("an unfillable FOK opened a position: %+v", pos)
	}
	if got := s.engineOrders("u-a"); len(got) != 3 {
		t.Fatalf("an unfillable FOK disturbed the book: %+v", got)
	}

	s.dropFillAckThenKill()
	code, body = s.place("u-b", "BUY", "FOK", "50020", "0.3", "b-fok")
	t.Logf("FOK response before asynchronous settlement fault: %d %s", code, strings.TrimSpace(body))
	s.waitFor(t, "FOK settlement acknowledgement to be dropped", 60*time.Second, func() bool { return s.fault.drops.Load() == 1 })
	time.Sleep(time.Second) // allow the proxy's kill callback to finish
	s.clearFaults()
	if n := s.fillKeyCount(); n != 1 {
		t.Fatalf("the three fills must settle as one backend transaction, got %d keys", n)
	}

	st := s.startEngineVerified()
	if !st.Verified {
		t.Fatalf("restart not verified: %v %v", st.Detail.GlobalIssues, st.Detail.AccountIssues)
	}
	s.waitFor(t, "journal replay", 60*time.Second, func() bool { return s.journalCount("pending") == 0 })
	s.waitFor(t, "FOK balances to reconcile", 30*time.Second, func() bool {
		for _, acct := range []string{"u-a", "u-b"} {
			sn := s.snapshot(acct)
			if sn.Engine.Reserved != rawToUnits(sn.BackendLocked) || sn.Engine.Balance != rawToUnits(sn.BackendTotal) {
				return false
			}
		}
		return true
	})
	if n := s.fillKeyCount(); n != 1 {
		t.Fatalf("replay applied the batch again: %d", n)
	}

	pos := s.enginePositions("u-b")
	if len(pos) != 1 || pos[0].Size != "0.3" {
		t.Fatalf("FOK buyer position = %+v, want exactly 0.3 (all three fills)", pos)
	}
	if apos := s.enginePositions("u-a"); len(apos) != 1 || apos[0].Size != "0.3" || apos[0].Side != "SELL" {
		t.Fatalf("maker position = %+v", apos)
	}
	if got := s.engineOrders("u-a"); len(got) != 0 {
		t.Fatalf("all three makers should be consumed, still resting: %+v", got)
	}
	s.requireConsistent("u-a")
	s.requireConsistent("u-b")
	if !reflect.DeepEqual(s.engineOrders("u-b"), []engineOrder(nil)) {
		t.Fatalf("FOK taker rested: %+v", s.engineOrders("u-b"))
	}
}

// The backend's database fails while a settlement is in flight. The engine must
// not lose the fill or apply it twice: it journals the intent, and the next
// start replays it under the same key.
func TestE2E_BackendDatabaseInterruptionDuringSettlement(t *testing.T) {
	s := newE2EStack(t)
	s.startBackend()
	s.twoUsers()
	if st := s.startEngineVerified(); !st.Verified {
		t.Fatalf("fresh start: %+v", st.Detail)
	}
	code, body := s.place("u-a", "SELL", "LIMIT", "50000", "1", "a-1")
	mustOK(t, "maker", code, body)

	s.bePG.Cut()
	code, body = s.place("u-b", "BUY", "IOC", "50000", "0.4", "b-1")
	t.Logf("taker during backend DB outage: %d %s", code, strings.TrimSpace(body))
	if n := s.fillKeyCount(); n != 0 {
		t.Fatalf("backend applied a fill while its database was down: %d", n)
	}
	s.bePG.Restore()

	// Whatever the engine did in memory, a restart must converge on the
	// backend's truth with the fill applied at most once.
	s.killEngine()
	st := s.startEngineVerified()
	s.waitFor(t, "journal to settle", 90*time.Second, func() bool { return s.journalCount("pending") == 0 && s.journalCount("blocked") == 0 })
	if n := s.fillKeyCount(); n > 1 {
		t.Fatalf("fill applied %d times", n)
	}
	if !st.Verified && len(st.Detail.GlobalIssues) == 0 && len(st.Detail.HeldAccounts) == 0 {
		t.Fatalf("recovery neither verified nor explained itself: %+v", st)
	}
	for _, a := range []string{"u-a", "u-b"} {
		total, locked := s.backendRow(a)
		t.Logf("%s backend total=%s locked=%s", a, total, locked)
	}
}
