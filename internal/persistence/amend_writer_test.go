package persistence

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestAmendWriterPostgresSingleHistoryRow(t *testing.T) {
	dsn := os.Getenv("BITDX_AMEND_LOCAL_PG")
	if dsn == "" {
		t.Skip("requires isolated loopback PostgreSQL fixture")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1", cfg.ConnConfig.Host)
	require.Equal(t, "amend_fixture", cfg.ConnConfig.Database)
	cfg.MaxConns = 1
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	p, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer p.Close()
	schema := fmt.Sprintf("history_amend_%d", time.Now().UnixNano())
	_, err = p.Exec(ctx, "CREATE SCHEMA "+schema+"; SET search_path TO "+schema)
	require.NoError(t, err)
	defer p.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
	_, err = p.Exec(ctx, `CREATE TABLE events(symbol text,market text,sequence_number bigint,type text,payload jsonb,PRIMARY KEY(symbol,sequence_number));
        CREATE TABLE orders(id text primary key,client_order_id text,account_id text,symbol text,market text,side text,type text,
             time_in_force text,price numeric,quantity numeric,filled numeric,status text,reject_reason text,created_at timestamptz,updated_at timestamptz);
        CREATE TABLE trades(maker_order_id text,taker_order_id text,price numeric,quantity numeric,maker_fee_paid numeric,taker_fee_paid numeric);
        INSERT INTO trades VALUES ('original','counterparty',12.48,1,0.02,0.04);`)
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Microsecond)
	f := fixedpoint.MustFromString
	row := &models.Order{ID: "original", AccountID: "owner", Symbol: "BI2X-BI2XUSD", Market: models.Spot, Side: models.Sell, Type: models.Limit,
		TimeInForce: models.GTC, Price: f("12.48"), Quantity: f("3"), Filled: f("1"), Status: models.StatusPartiallyFilled, CreatedAt: now, UpdatedAt: now}
	apply := func(seq uint64, event models.EventType, order *models.Order) {
		t.Helper()
		evt := &models.Event{Type: event, Symbol: row.Symbol, Market: "SPOT", SequenceNumber: seq, Order: order}
		stmts, e := eventStmts(evt)
		require.NoError(t, e)
		tx, e := p.Begin(ctx)
		require.NoError(t, e)
		defer tx.Rollback(ctx)
		require.NoError(t, applyEvent(ctx, tx, evt, stmts))
		require.NoError(t, tx.Commit(ctx))
	}
	apply(1, models.EventOrderPartial, row)
	next := row.Copy()
	next.Price = f("12.47")
	next.Quantity = f("6")
	next.UpdatedAt = now.Add(time.Second)
	apply(2, models.EventOrderAmended, next)
	apply(2, models.EventOrderAmended, next)
	// An older projection reaching a writer late cannot roll back new terms.
	apply(3, models.EventOrderPartial, row)
	history, err := OrderHistory(ctx, p, OrderHistoryFilter{Account: "owner"})
	require.NoError(t, err)
	require.Len(t, history, 1)
	require.Equal(t, "original", history[0].ID)
	require.Equal(t, "PARTIALLY_FILLED", history[0].Status)
	require.Empty(t, history[0].RejectReason)
	require.Equal(t, f("12.47"), history[0].Price)
	require.Equal(t, f("6"), history[0].Quantity)
	require.Equal(t, f("1"), history[0].Filled)
	require.Equal(t, f("12.48"), history[0].AvgFillPrice)
	require.Equal(t, f("0.02"), history[0].FeePaid)
	require.True(t, now.Equal(history[0].CreatedAt))
}
