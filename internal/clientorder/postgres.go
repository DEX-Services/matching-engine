package clientorder

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrNotPending is returned by Finalize when the reservation is missing or
// already finished. Finishing a reservation twice would overwrite a recorded
// outcome, so it is refused.
var ErrNotPending = errors.New("clientorder: reservation is not pending")

// Schema creates the reservation table. It is idempotent. The table is new,
// so creating it does not alter any existing table.
const Schema = `
CREATE TABLE IF NOT EXISTS client_order_reservations (
    account_id      TEXT        NOT NULL,
    client_order_id TEXT        NOT NULL,
    fingerprint     TEXT        NOT NULL,
    state           TEXT        NOT NULL CHECK (state IN ('pending', 'done')),
    order_id        TEXT,
    http_status     INTEGER,
    error_text      TEXT,
    order_json      TEXT,
    response_body   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, client_order_id)
);
CREATE INDEX IF NOT EXISTS client_order_reservations_pending
    ON client_order_reservations (created_at) WHERE state = 'pending';
`

// VerifySchema is read-only. It checks that the reservation table and its
// primary key exist, and fails if they do not. It never creates or alters
// anything. The table is created by the reviewed migration
// (Dex-Backend/docs/migrations/draft-client-order-reservations.sql), so a
// missing table makes protected orders fail closed instead of being created
// silently at startup.
func VerifySchema(ctx context.Context, pool *pgxpool.Pool) error {
	var pkCols string
	err := pool.QueryRow(ctx, `
		SELECT string_agg(a.attname, ',' ORDER BY array_position(i.indkey::int2[], a.attnum))
		  FROM pg_index i
		  JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
		 WHERE i.indrelid = 'client_order_reservations'::regclass AND i.indisprimary`).Scan(&pkCols)
	if err != nil {
		return fmt.Errorf("client_order_reservations not found; apply the reviewed migration: %w", err)
	}
	if pkCols != "account_id,client_order_id" {
		return fmt.Errorf("client_order_reservations primary key is (%s), want (account_id,client_order_id)", pkCols)
	}
	var have int
	err = pool.QueryRow(ctx, `
		SELECT count(*) FROM information_schema.columns
		 WHERE table_schema = current_schema() AND table_name = 'client_order_reservations'
		   AND column_name = 'response_body'`).Scan(&have)
	if err != nil {
		return fmt.Errorf("check client_order_reservations columns: %w", err)
	}
	if have != 1 {
		return fmt.Errorf("client_order_reservations lacks response_body; apply the reviewed migration")
	}
	return nil
}

// PostgresStore is the durable Store. Reserve is one INSERT ... ON CONFLICT
// statement, so the primary key decides the single winner. A caller that
// loses the race reads the winner's row in a second statement.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore wraps a pool. The schema must already exist (see VerifySchema).
func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

// Reserve implements Store. An error means the reservation may or may not
// exist, so the caller must not match the order.
func (s *PostgresStore) Reserve(ctx context.Context, account, cid, fp string) (bool, Record, error) {
	tag, err := s.pool.Exec(ctx,
		`INSERT INTO client_order_reservations (account_id, client_order_id, fingerprint, state)
		 VALUES ($1, $2, $3, 'pending')
		 ON CONFLICT (account_id, client_order_id) DO NOTHING`,
		account, cid, fp)
	if err != nil {
		return false, Record{}, fmt.Errorf("reserve clientOrderId: %w", err)
	}
	if tag.RowsAffected() == 1 {
		return true, Record{}, nil
	}
	var r Record
	var orderID, errText, orderJSON, respBody *string
	var status *int32
	err = s.pool.QueryRow(ctx,
		`SELECT fingerprint, state, order_id, http_status, error_text, order_json, response_body
		   FROM client_order_reservations
		  WHERE account_id = $1 AND client_order_id = $2`,
		account, cid).Scan(&r.Fingerprint, &r.State, &orderID, &status, &errText, &orderJSON, &respBody)
	if err != nil {
		// The row existed a moment ago and is never deleted, so a miss here
		// means the state is unknown. Refuse rather than match.
		return false, Record{}, fmt.Errorf("read existing reservation: %w", err)
	}
	if orderID != nil {
		r.OrderID = *orderID
	}
	if status != nil {
		r.HTTPStatus = int(*status)
	}
	if errText != nil {
		r.ErrorText = *errText
	}
	if orderJSON != nil {
		r.OrderJSON = []byte(*orderJSON)
	}
	if respBody != nil {
		r.ResponseBody = []byte(*respBody)
	}
	return false, r, nil
}

// Finalize implements Store. It moves a pending reservation to done exactly
// once. The WHERE clause makes a second call a no-op error instead of an
// overwrite.
func (s *PostgresStore) Finalize(ctx context.Context, account, cid string, out Outcome) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE client_order_reservations
		    SET state = 'done', order_id = $3, http_status = $4, error_text = $5,
		        order_json = $6, response_body = $7, updated_at = now()
		  WHERE account_id = $1 AND client_order_id = $2 AND state = 'pending'`,
		account, cid, out.OrderID, out.HTTPStatus, out.ErrorText, string(out.OrderJSON), string(out.ResponseBody))
	if err != nil {
		return fmt.Errorf("finalize reservation: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrNotPending
	}
	return nil
}

// PendingReservation is a reservation still pending. OrderID is set when an
// orders row exists for the same key. That is evidence only, not an outcome:
// the order row can be partial or rejected, and it cannot show the response
// the client was owed.
type PendingReservation struct {
	AccountID     string
	ClientOrderID string
	OrderID       string
}

// PendingReport lists pending reservations for operator reconciliation at
// startup. It changes no rows. A pending reservation is never completed
// automatically, because a complete, authoritative outcome cannot be
// reconstructed from the orders table alone. Retries of a pending key get 409
// until an operator resolves it.
func PendingReport(ctx context.Context, pool *pgxpool.Pool) ([]PendingReservation, error) {
	rows, err := pool.Query(ctx,
		`SELECT r.account_id, r.client_order_id,
		        COALESCE((SELECT min(o.id) FROM orders o
		                   WHERE o.account_id = r.account_id
		                     AND o.client_order_id = r.client_order_id), '')
		   FROM client_order_reservations r
		  WHERE r.state = 'pending'
		  ORDER BY r.created_at`)
	if err != nil {
		return nil, fmt.Errorf("list pending reservations: %w", err)
	}
	defer rows.Close()
	var out []PendingReservation
	for rows.Next() {
		var p PendingReservation
		if err := rows.Scan(&p.AccountID, &p.ClientOrderID, &p.OrderID); err != nil {
			return nil, fmt.Errorf("scan pending reservation: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
