package persistence

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// schemaPool gives each test its own schema on the disposable cluster so the
// tests cannot see each other's tables. Gated: run only with PERSIST_PG_TEST=1.
func schemaPool(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()
	if os.Getenv("PERSIST_PG_TEST") != "1" {
		t.Skip("set PERSIST_PG_TEST=1 with PG* env vars for a disposable cluster")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, "")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	name := fmt.Sprintf("verify_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+name); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+name+" CASCADE")
		admin.Close()
	})
	cfg, err := pgxpool.ParseConfig("")
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = name
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool, name
}

func TestVerifySchema_CurrentSchemaPasses(t *testing.T) {
	pool, _ := schemaPool(t)
	ctx := context.Background()
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate on disposable schema: %v", err)
	}
	if err := VerifySchema(ctx, pool); err != nil {
		t.Fatalf("VerifySchema after Migrate: %v", err)
	}
}

func TestVerifySchema_MissingTableFailsWithoutCreating(t *testing.T) {
	pool, _ := schemaPool(t)
	ctx := context.Background()
	err := VerifySchema(ctx, pool)
	if err == nil || !strings.Contains(err.Error(), "orders") {
		t.Fatalf("want error naming missing orders table, got %v", err)
	}
	var n int
	if qerr := pool.QueryRow(ctx,
		`SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema()`).Scan(&n); qerr != nil {
		t.Fatal(qerr)
	}
	if n != 0 {
		t.Fatalf("VerifySchema created %d tables; it must be read-only", n)
	}
}

func TestVerifySchema_MissingColumnFails(t *testing.T) {
	pool, _ := schemaPool(t)
	ctx := context.Background()
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if _, err := pool.Exec(ctx, `ALTER TABLE trades DROP COLUMN maker_fee_paid`); err != nil {
		t.Fatalf("drop column: %v", err)
	}
	err := VerifySchema(ctx, pool)
	if err == nil || !strings.Contains(err.Error(), "trades.maker_fee_paid") {
		t.Fatalf("want error naming trades.maker_fee_paid, got %v", err)
	}
}
