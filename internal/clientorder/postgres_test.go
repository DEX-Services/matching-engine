package clientorder

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// These tests need a PostgreSQL server. They run only when
// CLIENTORDER_PG_TEST=1 and libpq PG* variables point at a disposable
// cluster (for example one started by pg_virtualenv). They never run against
// a shared database: the schema is created and the stub orders table is
// created by the test itself.
func pgTestPool(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()
	if os.Getenv("CLIENTORDER_PG_TEST") != "1" {
		t.Skip("set CLIENTORDER_PG_TEST=1 with PG* env vars for a disposable cluster")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, "")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS orders (
		id TEXT PRIMARY KEY, account_id TEXT NOT NULL, client_order_id TEXT NOT NULL DEFAULT '')`); err != nil {
		t.Fatalf("stub orders table: %v", err)
	}
	// Disposable cluster only: apply the reviewed schema (same text as the
	// migration draft), then verify it read-only as the engine does.
	if _, err := pool.Exec(ctx, Schema); err != nil {
		t.Fatalf("apply schema: %v", err)
	}
	if err := VerifySchema(ctx, pool); err != nil {
		t.Fatalf("VerifySchema: %v", err)
	}
	// Unique account per test so runs never share reservations.
	return pool, fmt.Sprintf("pgtest-%d", time.Now().UnixNano())
}

// VerifySchema must fail, and must not create anything, when the table is
// absent. An empty search_path schema isolates this from the shared table.
func TestPostgres_VerifySchemaFailsWhenTableMissing(t *testing.T) {
	if os.Getenv("CLIENTORDER_PG_TEST") != "1" {
		t.Skip("set CLIENTORDER_PG_TEST=1 with PG* env vars for a disposable cluster")
	}
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig("")
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	schema := fmt.Sprintf("noreservations_%d", time.Now().UnixNano())
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatalf("create empty schema: %v", err)
	}
	t.Cleanup(func() {
		ctx2 := context.Background()
		p2, err := pgxpool.New(ctx2, "")
		if err == nil {
			_, _ = p2.Exec(ctx2, `DROP SCHEMA IF EXISTS `+schema+` CASCADE`)
			p2.Close()
		}
	})
	if err := VerifySchema(ctx, pool); err == nil {
		t.Fatalf("VerifySchema succeeded with no reservation table")
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_tables WHERE schemaname = $1`, schema).Scan(&n); err != nil {
		t.Fatalf("count tables: %v", err)
	}
	if n != 0 {
		t.Fatalf("VerifySchema created %d table(s); it must be read-only", n)
	}
}

func TestPostgres_ConcurrentDuplicatesClaimOnce(t *testing.T) {
	pool, acct := pgTestPool(t)
	s := NewPostgresStore(pool)
	var claims int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			claimed, _, err := s.Reserve(context.Background(), acct, "cid-dup", "v1:same")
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

func TestPostgres_RetryAfterLostResponseReturnsOutcome(t *testing.T) {
	pool, acct := pgTestPool(t)
	ctx := context.Background()
	s := NewPostgresStore(pool)
	if claimed, _, err := s.Reserve(ctx, acct, "cid-lost", "v1:a"); err != nil || !claimed {
		t.Fatalf("first reserve: claimed=%v err=%v", claimed, err)
	}
	body := []byte("{\"orderId\":\"ord-1\",\"tradeIds\":[\"t1\"]}\n")
	if err := s.Finalize(ctx, acct, "cid-lost", Outcome{HTTPStatus: 200, OrderID: "ord-1", OrderJSON: []byte(`{"id":"ord-1"}`), ResponseBody: body}); err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	// Simulates a client that never saw the first response and retries.
	claimed, prior, err := s.Reserve(ctx, acct, "cid-lost", "v1:a")
	if err != nil || claimed {
		t.Fatalf("retry: claimed=%v err=%v", claimed, err)
	}
	if prior.State != "done" || prior.OrderID != "ord-1" || prior.HTTPStatus != 200 || string(prior.OrderJSON) != `{"id":"ord-1"}` {
		t.Fatalf("retry did not return the stored outcome: %+v", prior)
	}
	if string(prior.ResponseBody) != string(body) {
		t.Fatalf("stored response body = %q, want %q", prior.ResponseBody, body)
	}
	if prior.Fingerprint != "v1:a" {
		t.Fatalf("stored fingerprint %q", prior.Fingerprint)
	}
}

func TestPostgres_DifferentFingerprintSeesConflict(t *testing.T) {
	pool, acct := pgTestPool(t)
	ctx := context.Background()
	s := NewPostgresStore(pool)
	if _, _, err := s.Reserve(ctx, acct, "cid-conflict", "v1:original"); err != nil {
		t.Fatal(err)
	}
	claimed, prior, err := s.Reserve(ctx, acct, "cid-conflict", "v1:other")
	if err != nil || claimed {
		t.Fatalf("conflict reserve: claimed=%v err=%v", claimed, err)
	}
	if prior.Fingerprint != "v1:original" {
		t.Fatalf("existing fingerprint %q", prior.Fingerprint)
	}
}

func TestPostgres_FinalizeOnlyOnce(t *testing.T) {
	pool, acct := pgTestPool(t)
	ctx := context.Background()
	s := NewPostgresStore(pool)
	if _, _, err := s.Reserve(ctx, acct, "cid-once", "v1:x"); err != nil {
		t.Fatal(err)
	}
	if err := s.Finalize(ctx, acct, "cid-once", Outcome{HTTPStatus: 200, OrderID: "first"}); err != nil {
		t.Fatalf("first Finalize: %v", err)
	}
	if err := s.Finalize(ctx, acct, "cid-once", Outcome{HTTPStatus: 500, OrderID: "second"}); err != ErrNotPending {
		t.Fatalf("second Finalize: want ErrNotPending, got %v", err)
	}
	_, prior, _ := s.Reserve(ctx, acct, "cid-once", "v1:x")
	if prior.OrderID != "first" {
		t.Fatalf("outcome overwritten: %q", prior.OrderID)
	}
}

// A crash after the reservation but before matching leaves a pending row with
// no order. Recovery reports it and changes nothing, and a retry is refused
// as pending rather than matched again.
func TestPostgres_CrashBeforeMatchingStaysPending(t *testing.T) {
	pool, acct := pgTestPool(t)
	ctx := context.Background()
	s := NewPostgresStore(pool)
	if _, _, err := s.Reserve(ctx, acct, "cid-prematch", "v1:x"); err != nil {
		t.Fatal(err)
	}
	pending, err := PendingReport(ctx, pool)
	if err != nil {
		t.Fatalf("PendingReport: %v", err)
	}
	if !hasPending(pending, acct, "cid-prematch", "") {
		t.Fatalf("pre-match reservation not reported as pending without order: %+v", pending)
	}
	claimed, prior, err := s.Reserve(ctx, acct, "cid-prematch", "v1:x")
	if err != nil || claimed {
		t.Fatalf("retry after crash: claimed=%v err=%v", claimed, err)
	}
	if prior.State != StatePending {
		t.Fatalf("expected pending, got %q", prior.State)
	}
}

// A crash after matching: the order row exists but Finalize never ran. An
// orders row is only evidence, not a complete outcome, so recovery must NOT
// finish the reservation. The retry is refused as pending, and the report
// shows the order ID for the operator.
func TestPostgres_CrashAfterMatchingStaysPendingForReconciliation(t *testing.T) {
	pool, acct := pgTestPool(t)
	ctx := context.Background()
	s := NewPostgresStore(pool)
	if _, _, err := s.Reserve(ctx, acct, "cid-postmatch", "v1:x"); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO orders (id, account_id, client_order_id) VALUES ($1, $2, $3)`,
		"ord-postmatch", acct, "cid-postmatch"); err != nil {
		t.Fatalf("insert order: %v", err)
	}
	pending, err := PendingReport(ctx, pool)
	if err != nil {
		t.Fatalf("PendingReport: %v", err)
	}
	if !hasPending(pending, acct, "cid-postmatch", "ord-postmatch") {
		t.Fatalf("expected pending with order evidence, got %+v", pending)
	}
	claimed, prior, err := s.Reserve(ctx, acct, "cid-postmatch", "v1:x")
	if err != nil || claimed {
		t.Fatalf("retry: claimed=%v err=%v", claimed, err)
	}
	if prior.State != StatePending {
		t.Fatalf("orders row must not complete the reservation, got %+v", prior)
	}
}

func hasPending(list []PendingReservation, acct, cid, orderID string) bool {
	for _, p := range list {
		if p.AccountID == acct && p.ClientOrderID == cid && p.OrderID == orderID {
			return true
		}
	}
	return false
}

// If the database is unavailable the reservation state is unknown. Reserve
// must return an error and must not report a claim, so the order is not matched.
func TestPostgres_ReserveFailureDoesNotClaim(t *testing.T) {
	pool, acct := pgTestPool(t)
	s := NewPostgresStore(pool)
	pool.Close()
	claimed, _, err := s.Reserve(context.Background(), acct, "cid-down", "v1:x")
	if err == nil {
		t.Fatal("expected error from closed pool")
	}
	if claimed {
		t.Fatal("closed pool must not report a claim")
	}
}

// A database interruption during finalization (the request context is done
// before the UPDATE commits) must leave the reservation pending. A retry is
// then refused as pending and never claimed, so the order cannot be
// resubmitted. Finalizing later with a live context records the outcome once.
func TestPostgres_InterruptedFinalizeStaysPendingThenRecordsOnce(t *testing.T) {
	pool, acct := pgTestPool(t)
	ctx := context.Background()
	s := NewPostgresStore(pool)
	if claimed, _, err := s.Reserve(ctx, acct, "cid-interrupt", "v1:i"); err != nil || !claimed {
		t.Fatalf("reserve: claimed=%v err=%v", claimed, err)
	}
	dead, cancel := context.WithCancel(ctx)
	cancel()
	out := Outcome{HTTPStatus: 200, OrderID: "ord-i", OrderJSON: []byte(`{"id":"ord-i"}`), ResponseBody: []byte("ok")}
	if err := s.Finalize(dead, acct, "cid-interrupt", out); err == nil {
		t.Fatal("Finalize with a done context must fail")
	}
	claimed, prior, err := s.Reserve(ctx, acct, "cid-interrupt", "v1:i")
	if err != nil || claimed || prior.State != StatePending {
		t.Fatalf("after interrupted finalize: claimed=%v state=%q err=%v", claimed, prior.State, err)
	}
	if err := s.Finalize(ctx, acct, "cid-interrupt", out); err != nil {
		t.Fatalf("recovery Finalize: %v", err)
	}
	if err := s.Finalize(ctx, acct, "cid-interrupt", Outcome{HTTPStatus: 500, ErrorText: "second"}); !errors.Is(err, ErrNotPending) {
		t.Fatalf("second Finalize must be refused, got %v", err)
	}
	_, final, err := s.Reserve(ctx, acct, "cid-interrupt", "v1:i")
	if err != nil || final.State != StateDone || final.HTTPStatus != 200 || final.OrderID != "ord-i" {
		t.Fatalf("stored outcome changed: %+v err=%v", final, err)
	}
}

// A lost acknowledgement: the UPDATE committed but the client saw an error.
// The retry must return the committed outcome, and a repeated Finalize from
// the same process must not overwrite it.
func TestPostgres_LostFinalizeAckReturnsCommittedOutcome(t *testing.T) {
	pool, acct := pgTestPool(t)
	ctx := context.Background()
	s := NewPostgresStore(pool)
	if _, _, err := s.Reserve(ctx, acct, "cid-ack", "v1:a"); err != nil {
		t.Fatal(err)
	}
	if err := s.Finalize(ctx, acct, "cid-ack", Outcome{HTTPStatus: 200, OrderID: "ord-a"}); err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	// The client treats its own Finalize as failed and calls again.
	if err := s.Finalize(ctx, acct, "cid-ack", Outcome{HTTPStatus: 503, ErrorText: "retry"}); !errors.Is(err, ErrNotPending) {
		t.Fatalf("repeat Finalize: %v", err)
	}
	claimed, prior, err := s.Reserve(ctx, acct, "cid-ack", "v1:a")
	if err != nil || claimed || prior.State != StateDone || prior.OrderID != "ord-a" || prior.HTTPStatus != 200 {
		t.Fatalf("committed outcome lost: claimed=%v %+v err=%v", claimed, prior, err)
	}
}
