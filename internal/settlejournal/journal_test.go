package settlejournal

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// openTempPG connects to the isolated test cluster named by DEX_TEMP_PG_URL.
// It refuses the live database name so the tests can never touch dexdb.
func openTempPG(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("DEX_TEMP_PG_URL")
	if dsn == "" {
		t.Skip("DEX_TEMP_PG_URL not set; skipping PostgreSQL journal tests")
	}
	if strings.Contains(dsn, "/dexdb") {
		t.Fatal("refusing to run against live dexdb")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, `DROP TABLE IF EXISTS settlement_journal`); err != nil {
		t.Fatalf("drop: %v", err)
	}
	if _, err := pool.Exec(ctx, Schema); err != nil {
		t.Fatalf("schema: %v", err)
	}
	return pool
}

func TestJournalBeginIsIdempotentAndFingerprintChecked(t *testing.T) {
	pool := openTempPG(t)
	ctx := context.Background()
	s := New(pool)

	ins, st, err := s.Begin(ctx, "fill-1", []string{"alice", "bob"}, "fp-a", "{}")
	if err != nil || !ins || st != StatePending {
		t.Fatalf("first begin: ins=%v st=%s err=%v", ins, st, err)
	}
	ins, st, err = s.Begin(ctx, "fill-1", []string{"alice", "bob"}, "fp-a", "{}")
	if err != nil || ins || st != StatePending {
		t.Fatalf("duplicate begin: ins=%v st=%s err=%v", ins, st, err)
	}
	if _, _, err = s.Begin(ctx, "fill-1", []string{"alice", "bob"}, "fp-DIFFERENT", "{}"); err != ErrFingerprintMismatch {
		t.Fatalf("mismatch: want ErrFingerprintMismatch, got %v", err)
	}
}

func TestJournalBlocksAccountsUntilApplied(t *testing.T) {
	pool := openTempPG(t)
	ctx := context.Background()
	s := New(pool)

	if _, _, err := s.Begin(ctx, "fill-2", []string{"carol", "dave"}, "fp", "{}"); err != nil {
		t.Fatal(err)
	}
	blocked, err := s.BlockedAccounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := blocked["carol"]; !ok {
		t.Fatal("pending effect must block carol")
	}

	if err := s.MarkBlocked(ctx, "fill-2", "lost response"); err != nil {
		t.Fatal(err)
	}
	blocked, _ = s.BlockedAccounts(ctx)
	if _, ok := blocked["dave"]; !ok {
		t.Fatal("blocked effect must keep dave blocked")
	}

	if err := s.MarkApplied(ctx, "fill-2"); err != nil {
		t.Fatal(err)
	}
	blocked, _ = s.BlockedAccounts(ctx)
	if len(blocked) != 0 {
		t.Fatalf("applied effect must unblock all accounts, still blocked: %v", blocked)
	}
	// Applied is terminal: a later MarkBlocked must not reopen it.
	if err := s.MarkBlocked(ctx, "fill-2", "late"); err == nil {
		t.Fatal("applied effect must not move to blocked")
	}
}

func TestJournalUnknownEffectIsNotFound(t *testing.T) {
	pool := openTempPG(t)
	if err := New(pool).MarkApplied(context.Background(), "missing"); err != ErrNotFound {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}
