// Package persistence provides asynchronous Postgres writers that consume from
// Kafka and durably store orders, trades, and events in the database.
// Postgres is never on the hot matching path; it is an asynchronous replica of
// the Kafka event log.
package persistence

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// NewPool creates a pgx connection pool from POSTGRES_SERVICE_URI.
func NewPool(ctx context.Context) (*pgxpool.Pool, error) {
	uri := os.Getenv("POSTGRES_SERVICE_URI")
	if uri == "" {
		uri = fmt.Sprintf("postgres://%s:%s@%s:%s/%s?sslmode=require",
			os.Getenv("POSTGRES_USER"),
			os.Getenv("POSTGRES_PASSWORD"),
			os.Getenv("POSTGRES_HOST"),
			os.Getenv("POSTGRES_PORT"),
			os.Getenv("POSTGRES_DB"),
		)
	}
	cfg, err := pgxpool.ParseConfig(uri)
	if err != nil {
		return nil, fmt.Errorf("parse postgres config: %w", err)
	}
	// Shared Aiven instance's connection limit dropped from 100 to 25
	// (2026-10-06) — see Dex-Backend's internal/db/db.go for the full
	// rebalanced split (backend 10, matching-engine 6, bots 4,
	// prediction-service 4, 1 spare).
	cfg.MaxConns = 6
	// Release idle connections quickly so they don't sit against the limit.
	cfg.MaxConnIdleTime = 30 * time.Second
	// Safe behind PgBouncer in transaction mode: cache statement
	// descriptions client-side instead of server-side prepared statements
	// (which a transaction-mode pooler can't pin to one backend connection).
	// Works identically against a direct Postgres connection.
	cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("open postgres pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		return nil, fmt.Errorf("postgres ping: %w", err)
	}
	slog.Info("postgres connected", "host", os.Getenv("POSTGRES_HOST"))
	return pool, nil
}

// Migrate runs the DDL statements needed by the matching engine.
// Idempotent — safe to call on every startup.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := pool.Exec(ctx, schema)
	return err
}

const schema = `
CREATE TABLE IF NOT EXISTS orders (
    id             TEXT PRIMARY KEY,
    client_order_id TEXT,
    account_id     TEXT        NOT NULL,
    symbol         TEXT        NOT NULL,
    market         TEXT        NOT NULL,
    side           TEXT        NOT NULL,
    type           TEXT        NOT NULL,
    time_in_force  TEXT,
    price          NUMERIC,
    quantity       NUMERIC     NOT NULL,
    filled         NUMERIC     NOT NULL DEFAULT 0,
    status         TEXT        NOT NULL,
    reject_reason  TEXT,
    created_at     TIMESTAMPTZ NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL
);

-- reject_reason is added via ALTER for deployments whose orders table
-- already exists from before this column was introduced; CREATE TABLE IF
-- NOT EXISTS above is a no-op on an existing table, so new columns need
-- their own idempotent migration statement.
ALTER TABLE orders ADD COLUMN IF NOT EXISTS reject_reason TEXT;

CREATE INDEX IF NOT EXISTS orders_account_symbol_market ON orders (account_id, symbol, market, created_at DESC);

CREATE TABLE IF NOT EXISTS trades (
    id              TEXT PRIMARY KEY,
    symbol          TEXT        NOT NULL,
    market          TEXT        NOT NULL,
    maker_order_id  TEXT        NOT NULL,
    taker_order_id  TEXT        NOT NULL,
    maker_side      TEXT        NOT NULL,
    price           NUMERIC     NOT NULL,
    quantity        NUMERIC     NOT NULL,
    maker_fee_paid  NUMERIC     NOT NULL DEFAULT 0,
    taker_fee_paid  NUMERIC     NOT NULL DEFAULT 0,
    executed_at     TIMESTAMPTZ NOT NULL,
    sequence_number BIGINT      NOT NULL
);

-- See the orders table's reject_reason comment above: ALTER..IF NOT EXISTS
-- covers deployments where the trades table predates these fee columns.
ALTER TABLE trades ADD COLUMN IF NOT EXISTS maker_fee_paid NUMERIC NOT NULL DEFAULT 0;
ALTER TABLE trades ADD COLUMN IF NOT EXISTS taker_fee_paid NUMERIC NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS trades_symbol_seq ON trades (symbol, sequence_number);
CREATE INDEX IF NOT EXISTS trades_orders ON trades (maker_order_id, taker_order_id);

CREATE TABLE IF NOT EXISTS events (
    id             BIGSERIAL   PRIMARY KEY,
    symbol         TEXT        NOT NULL,
    market         TEXT        NOT NULL,
    sequence_number BIGINT     NOT NULL,
    type           TEXT        NOT NULL,
    payload        JSONB       NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS events_symbol_seq ON events (symbol, sequence_number);

CREATE TABLE IF NOT EXISTS funding_payments (
    id          BIGSERIAL   PRIMARY KEY,
    account_id  TEXT        NOT NULL,
    symbol      TEXT        NOT NULL,
    rate        NUMERIC     NOT NULL,
    amount      NUMERIC     NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS funding_payments_account ON funding_payments (account_id, symbol);

CREATE TABLE IF NOT EXISTS realized_pnl (
    id              BIGSERIAL   PRIMARY KEY,
    account_id      TEXT        NOT NULL,
    symbol          TEXT        NOT NULL,
    closed_qty      NUMERIC     NOT NULL,
    pnl             NUMERIC     NOT NULL,
    margin_returned NUMERIC     NOT NULL,
    is_liquidation  BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS realized_pnl_account ON realized_pnl (account_id, symbol, created_at DESC);

CREATE TABLE IF NOT EXISTS option_positions (
    account_id   TEXT        NOT NULL,
    symbol       TEXT        NOT NULL,
    option_type  TEXT        NOT NULL,
    strike_price NUMERIC     NOT NULL,
    expiry       TIMESTAMPTZ NOT NULL,
    size         NUMERIC     NOT NULL,
    premium      NUMERIC     NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, symbol, option_type, strike_price, expiry)
);

-- event_outbox is the durable fallback for KafkaPublisher: when a broker is
-- slow or unreachable long enough that the bounded publish call (see
-- events.KafkaPublisher.publish) gives up, the event is written here
-- directly from the matching-engine process instead of being silently
-- dropped. OutboxSweeper (this package) periodically drains it into the
-- same orders/trades/events/etc. tables the normal Kafka-consuming Writer
-- populates, then deletes delivered rows. This is what the doc comments on
-- TopicOutbox / persistence.Writer previously promised but never actually
-- implemented — Kafka was never in the loop for this path, so an outage
-- there can't affect it.
CREATE TABLE IF NOT EXISTS event_outbox (
    id         BIGSERIAL   PRIMARY KEY,
    payload    JSONB       NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- M3: durable record of a Dex-Backend balance-sync call (Lock/Unlock/Settle/
-- Credit/SettleFee) that failed even after backendclient.Async's retries.
-- Previously such a failure was only logged — on a sustained Dex-Backend
-- outage this let the engine's in-memory ledger (source of truth for
-- trading) and Dex-Backend's Postgres balances drift apart with no automatic
-- recovery. idempotency_key lets a replay be sent safely even if the
-- original attempt actually landed on Dex-Backend before the failure that
-- triggered this row (see Dex-Backend's internal_idempotency_keys table).
CREATE TABLE IF NOT EXISTS pending_backend_sync (
    id              BIGSERIAL   PRIMARY KEY,
    op              TEXT        NOT NULL,
    account_id      TEXT        NOT NULL,
    asset           TEXT        NOT NULL,
    amount          TEXT        NOT NULL,
    category        TEXT,
    idempotency_key TEXT        NOT NULL,
    attempts        INT         NOT NULL DEFAULT 0,
    last_error      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_pending_backend_sync_created ON pending_backend_sync (created_at);

-- Wallet separation (Spot/Futures/Options partition): a replayed lock/
-- unlock/settle/credit must target the SAME market pool the original call
-- did, or a Futures/Options sync that exhausted its retries would replay
-- into Dex-Backend's SPOT pool instead on the next sweep. Empty defaults to
-- SPOT so rows written before this column existed replay exactly as before.
ALTER TABLE pending_backend_sync ADD COLUMN IF NOT EXISTS market TEXT NOT NULL DEFAULT '';
`
