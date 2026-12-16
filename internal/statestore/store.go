// Package statestore makes the engine's resting orders, futures positions and
// ledger reservations durable, so a restart can rebuild them and prove the
// result against independent evidence instead of trusting memory.
//
// Every flush writes orders, positions, reservations and settled trade IDs in
// one PostgreSQL transaction, so the store never holds half of a flush. Rows
// carry a version that only increases; an older write can never replace a
// newer one when two flushes race. Closed orders and positions stay as
// tombstones for the same reason.
package statestore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/orderbook"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/settlement"
)

// Schema is applied by the reviewed migration. VerifySchema fails closed if it
// is missing.
const Schema = `
CREATE TABLE IF NOT EXISTS engine_state_orders (
    order_id   TEXT PRIMARY KEY,
    symbol     TEXT NOT NULL,
    market     TEXT NOT NULL,
    account_id TEXT NOT NULL,
    open       BOOLEAN NOT NULL,
    order_json JSONB,
    ver        BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS engine_state_orders_open ON engine_state_orders (symbol, market) WHERE open;
CREATE TABLE IF NOT EXISTS engine_state_positions (
    pos_key  TEXT PRIMARY KEY,
    closed   BOOLEAN NOT NULL,
    pos_json JSONB,
    ver      BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS engine_state_reservations (
    account_id TEXT NOT NULL,
    market     TEXT NOT NULL,
    asset      TEXT NOT NULL,
    amount     TEXT NOT NULL,
    ver        BIGINT NOT NULL,
    PRIMARY KEY (account_id, market, asset)
);
CREATE TABLE IF NOT EXISTS engine_state_fills (
    trade_id    TEXT PRIMARY KEY,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS engine_state_meta (
    id             SMALLINT PRIMARY KEY CHECK (id = 1),
    tracking_since TIMESTAMPTZ NOT NULL DEFAULT now(),
    generation     BIGINT NOT NULL DEFAULT 0,
    last_flush_at  TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS engine_state_audit (
    id         BIGSERIAL PRIMARY KEY,
    at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    operator   TEXT NOT NULL,
    action     TEXT NOT NULL,
    detail     TEXT NOT NULL
);
`

var tables = []string{"engine_state_orders", "engine_state_positions", "engine_state_reservations", "engine_state_fills", "engine_state_meta", "engine_state_audit"}

// VerifySchema is read-only and fails if any table is missing.
func VerifySchema(ctx context.Context, pool *pgxpool.Pool) error {
	for _, t := range tables {
		var n int
		if err := pool.QueryRow(ctx, `
			SELECT count(*) FROM information_schema.tables
			 WHERE table_schema = current_schema() AND table_name = $1`, t).Scan(&n); err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("%s not found; apply the reviewed migration", t)
		}
	}
	return nil
}

type pendingOrder struct {
	state orderbook.OrderState
	sym   string
	mkt   models.MarketType
	ver   uint64
}

// Store collects changes in memory (cheap, called on the engine goroutines) and
// writes them with Flush.
type Store struct {
	pool *pgxpool.Pool
	led  *risk.Ledger
	fut  *settlement.FuturesSettlement

	mu      sync.Mutex
	ver     uint64
	pending map[string]pendingOrder
	trades  map[string]struct{}

	flushMu sync.Mutex
}

// New returns a store. led and fut are the sources of reservation and position
// changes; either may be nil in tests.
func New(pool *pgxpool.Pool, led *risk.Ledger, fut *settlement.FuturesSettlement) *Store {
	return &Store{pool: pool, led: led, fut: fut, pending: map[string]pendingOrder{}, trades: map[string]struct{}{}}
}

// Collect implements matching.StateCollector.
func (s *Store) Collect(symbol string, market models.MarketType, orders []orderbook.OrderState, tradeIDs []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range orders {
		s.ver++
		s.pending[o.ID] = pendingOrder{state: o, sym: symbol, mkt: market, ver: s.ver}
	}
	for _, id := range tradeIDs {
		s.trades[id] = struct{}{}
	}
}

// Flush writes everything collected so far in one transaction. When it returns
// nil, every change made before the call is durable. On error nothing was
// written and the changes are kept for the next flush.
func (s *Store) Flush(ctx context.Context) error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	s.mu.Lock()
	orders := s.pending
	trades := s.trades
	s.pending = map[string]pendingOrder{}
	s.trades = map[string]struct{}{}
	s.mu.Unlock()

	var resv []risk.ReservedSnapshot
	var pos []settlement.PositionSnapshot
	if s.led != nil {
		resv = s.led.DrainReserved()
	}
	if s.fut != nil {
		pos = s.fut.DrainPositions()
	}
	if len(orders) == 0 && len(trades) == 0 && len(resv) == 0 && len(pos) == 0 {
		return nil
	}

	if err := s.write(ctx, orders, trades, resv, pos); err != nil {
		s.requeue(orders, trades)
		if s.led != nil {
			s.led.RequeueReserved(resv)
		}
		if s.fut != nil {
			s.fut.RequeuePositions(pos)
		}
		return err
	}
	return nil
}

func (s *Store) requeue(orders map[string]pendingOrder, trades map[string]struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, o := range orders {
		if cur, ok := s.pending[id]; !ok || cur.ver < o.ver {
			s.pending[id] = o
		}
	}
	for id := range trades {
		s.trades[id] = struct{}{}
	}
}

func (s *Store) write(ctx context.Context, orders map[string]pendingOrder, trades map[string]struct{}, resv []risk.ReservedSnapshot, pos []settlement.PositionSnapshot) error {
	// Every statement is queued in one batch so a flush costs a constant number
	// of round trips however many orders it carries.
	batch := &pgx.Batch{}
	for id, o := range orders {
		var raw []byte
		open := o.state.Order != nil
		account := ""
		if open {
			var err error
			if raw, err = json.Marshal(o.state.Order); err != nil {
				return fmt.Errorf("statestore encode order %s: %w", id, err)
			}
			account = o.state.Order.AccountID
		}
		batch.Queue(`
			INSERT INTO engine_state_orders (order_id, symbol, market, account_id, open, order_json, ver)
			VALUES ($1,$2,$3,$4,$5,$6,$7)
			ON CONFLICT (order_id) DO UPDATE
			   SET open = EXCLUDED.open, order_json = EXCLUDED.order_json,
			       account_id = CASE WHEN EXCLUDED.open THEN EXCLUDED.account_id ELSE engine_state_orders.account_id END,
			       ver = EXCLUDED.ver
			 WHERE EXCLUDED.ver > engine_state_orders.ver`,
			id, o.sym, string(o.mkt), account, open, nullable(raw), int64(o.ver))
	}
	for _, p := range pos {
		var raw []byte
		if !p.Closed {
			var err error
			if raw, err = json.Marshal(p.Position); err != nil {
				return fmt.Errorf("statestore encode position %s: %w", p.Key, err)
			}
		}
		batch.Queue(`
			INSERT INTO engine_state_positions (pos_key, closed, pos_json, ver) VALUES ($1,$2,$3,$4)
			ON CONFLICT (pos_key) DO UPDATE SET closed = EXCLUDED.closed, pos_json = EXCLUDED.pos_json, ver = EXCLUDED.ver
			 WHERE EXCLUDED.ver > engine_state_positions.ver`,
			p.Key, p.Closed, nullable(raw), int64(p.Ver))
	}
	for _, r := range resv {
		batch.Queue(`
			INSERT INTO engine_state_reservations (account_id, market, asset, amount, ver) VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (account_id, market, asset) DO UPDATE SET amount = EXCLUDED.amount, ver = EXCLUDED.ver
			 WHERE EXCLUDED.ver > engine_state_reservations.ver`,
			r.Key.Account, string(r.Key.Market), r.Key.Asset, r.Amount.String(), int64(r.Ver))
	}
	for id := range trades {
		batch.Queue(`INSERT INTO engine_state_fills (trade_id) VALUES ($1) ON CONFLICT DO NOTHING`, id)
	}
	batch.Queue(`UPDATE engine_state_meta SET last_flush_at = now() WHERE id = 1`)

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("statestore begin: %w", err)
	}
	defer tx.Rollback(ctx)
	br := tx.SendBatch(ctx, batch)
	for i := 0; i < batch.Len(); i++ {
		if _, err := br.Exec(); err != nil {
			br.Close()
			return fmt.Errorf("statestore write: %w", err)
		}
	}
	if err := br.Close(); err != nil {
		return fmt.Errorf("statestore write: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("statestore commit: %w", err)
	}
	return nil
}

func nullable(b []byte) any {
	if b == nil {
		return nil
	}
	return b
}

// Meta describes the store at startup.
type Meta struct {
	// Fresh is true when the store had never been used. A fresh store carries
	// no evidence about orders or positions that existed before it.
	Fresh      bool
	Generation int64
}

// Begin registers a new engine generation. The first call on an empty store
// reports Fresh.
func (s *Store) Begin(ctx context.Context) (Meta, error) {
	var gen int64
	var inserted bool
	err := s.pool.QueryRow(ctx, `
		INSERT INTO engine_state_meta (id, generation) VALUES (1, 1)
		ON CONFLICT (id) DO UPDATE SET generation = engine_state_meta.generation + 1
		RETURNING generation, (xmax = 0)`).Scan(&gen, &inserted)
	if err != nil {
		return Meta{}, fmt.Errorf("statestore begin generation: %w", err)
	}
	// Versions only increase across restarts. Without this a new process would
	// start counting from zero and every write would be rejected as older than
	// the row it replaces.
	var floor int64
	if err := s.pool.QueryRow(ctx, `
		SELECT GREATEST(
		  COALESCE((SELECT max(ver) FROM engine_state_orders), 0),
		  COALESCE((SELECT max(ver) FROM engine_state_positions), 0),
		  COALESCE((SELECT max(ver) FROM engine_state_reservations), 0))`).Scan(&floor); err != nil {
		return Meta{}, fmt.Errorf("statestore version floor: %w", err)
	}
	s.mu.Lock()
	if uint64(floor) > s.ver {
		s.ver = uint64(floor)
	}
	s.mu.Unlock()
	if s.led != nil {
		s.led.SetVersionFloor(uint64(floor))
	}
	if s.fut != nil {
		s.fut.SetVersionFloor(uint64(floor))
	}
	return Meta{Fresh: inserted, Generation: gen}, nil
}

// Snapshot is the durable state read at startup.
type Snapshot struct {
	Orders       []*models.Order
	Positions    []settlement.PositionSnapshot
	Reservations map[risk.ReservedKey]fixedpoint.Fixed
}

// Load reads the open orders, open positions and non-zero reservations.
func (s *Store) Load(ctx context.Context) (Snapshot, error) {
	snap := Snapshot{Reservations: map[risk.ReservedKey]fixedpoint.Fixed{}}

	rows, err := s.pool.Query(ctx, `SELECT order_json FROM engine_state_orders WHERE open ORDER BY symbol, order_id`)
	if err != nil {
		return snap, fmt.Errorf("statestore load orders: %w", err)
	}
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			rows.Close()
			return snap, err
		}
		var o models.Order
		if err := json.Unmarshal(raw, &o); err != nil {
			rows.Close()
			return snap, fmt.Errorf("statestore decode order: %w", err)
		}
		snap.Orders = append(snap.Orders, &o)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return snap, err
	}

	prow, err := s.pool.Query(ctx, `SELECT pos_key, pos_json, ver FROM engine_state_positions WHERE NOT closed ORDER BY pos_key`)
	if err != nil {
		return snap, fmt.Errorf("statestore load positions: %w", err)
	}
	for prow.Next() {
		var key string
		var raw []byte
		var ver int64
		if err := prow.Scan(&key, &raw, &ver); err != nil {
			prow.Close()
			return snap, err
		}
		var p settlement.Position
		if err := json.Unmarshal(raw, &p); err != nil {
			prow.Close()
			return snap, fmt.Errorf("statestore decode position %s: %w", key, err)
		}
		snap.Positions = append(snap.Positions, settlement.PositionSnapshot{Key: key, Position: p, Ver: uint64(ver)})
	}
	prow.Close()
	if err := prow.Err(); err != nil {
		return snap, err
	}

	rrow, err := s.pool.Query(ctx, `SELECT account_id, market, asset, amount FROM engine_state_reservations`)
	if err != nil {
		return snap, fmt.Errorf("statestore load reservations: %w", err)
	}
	defer rrow.Close()
	for rrow.Next() {
		var acct, mkt, asset, amt string
		if err := rrow.Scan(&acct, &mkt, &asset, &amt); err != nil {
			return snap, err
		}
		v, err := fixedpoint.FromString(amt)
		if err != nil {
			return snap, fmt.Errorf("statestore decode reservation %s/%s/%s: %w", acct, mkt, asset, err)
		}
		if v.IsPositive() {
			snap.Reservations[risk.ReservedKey{Account: acct, Market: models.MarketType(mkt), Asset: asset}] = v
		}
	}
	return snap, rrow.Err()
}

// ErrNoJournal means settlement_journal is absent, so fill coverage cannot be
// proven.
var ErrNoJournal = errors.New("statestore: settlement_journal not available")

// MissingFills returns settled trade IDs, taken from journal intents that are
// not aborted, that the state store has no record of. A non-empty result means
// the stored orders and positions are behind the settled fills and cannot be
// trusted. It lists at most limit IDs.
func (s *Store) MissingFills(ctx context.Context, limit int) ([]string, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT t.trade_id
		  FROM settlement_journal j
		  CROSS JOIN LATERAL jsonb_array_elements_text(COALESCE(j.payload::jsonb -> 'trade_ids', '[]'::jsonb)) AS t(trade_id)
		 WHERE j.state <> 'aborted'
		   AND NOT EXISTS (SELECT 1 FROM engine_state_fills f WHERE f.trade_id = t.trade_id)
		 ORDER BY t.trade_id LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoJournal, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
