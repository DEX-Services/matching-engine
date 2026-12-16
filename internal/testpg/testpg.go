// Package testpg gives PostgreSQL tests an isolated schema so packages and
// tests can run in parallel without dropping each other's tables.
package testpg

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Open connects to the temporary PostgreSQL named by DEX_TEMP_PG_URL, creates
// a uniquely named schema for this test, runs ddl inside it, and returns a pool
// whose search_path is that schema. The schema is dropped on cleanup. Tests
// skip without DEX_TEMP_PG_URL and refuse any DSN that names the live dexdb.
func Open(t *testing.T, ddl string) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("DEX_TEMP_PG_URL")
	if dsn == "" {
		t.Skip("DEX_TEMP_PG_URL not set; skipping PostgreSQL test")
	}
	if strings.Contains(dsn, "/dexdb") {
		t.Fatal("DEX_TEMP_PG_URL points at live dexdb; refusing to run")
	}
	ctx := context.Background()

	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("schema name: %v", err)
	}
	schema := "t_" + hex.EncodeToString(buf)

	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(admin.Close)
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE"); err != nil {
			t.Errorf("drop schema %s: %v", schema, err)
		}
	})

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("parse dsn: %v", err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("connect scoped: %v", err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, ddl); err != nil {
		t.Fatalf("schema ddl: %v", err)
	}
	return pool
}
