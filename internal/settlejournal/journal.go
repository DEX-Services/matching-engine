// Package settlejournal durably records fill intents before settlement is
// requested from the backend. An intent is keyed by a stable fill or FOK batch
// ID, so a replay after a restart sends the same request and cannot create a
// second effect. An effect whose outcome cannot be proven blocks its accounts
// until an operator resolves it.
package settlejournal

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Status values stored in settlement_journal.state.
const (
	StatePending = "pending"
	StateApplied = "applied"
	StateBlocked = "blocked"
	// StateAborted means the intent was recorded but the in-memory settlement
	// failed before any backend effect was sent, so it must never be replayed.
	StateAborted = "aborted"
)

// ErrFingerprintMismatch means the same effect ID was journaled with different
// contents. Replaying it would apply a different effect, so it is refused.
var ErrFingerprintMismatch = errors.New("settlejournal: effect id reused with different fingerprint")

// ErrNotFound is returned when a transition targets an unknown effect.
var ErrNotFound = errors.New("settlejournal: effect not found")

// Schema creates the journal table. It is idempotent. It is applied by the
// reviewed migration, not at startup; VerifySchema fails closed if it is missing.
const Schema = `
CREATE TABLE IF NOT EXISTS settlement_journal (
    effect_id    TEXT        PRIMARY KEY,
    account_ids  TEXT[]      NOT NULL,
    fingerprint  TEXT        NOT NULL,
    payload      TEXT        NOT NULL,
    state        TEXT        NOT NULL CHECK (state IN ('pending', 'applied', 'blocked', 'aborted')),
    detail       TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS settlement_journal_unresolved
    ON settlement_journal (created_at) WHERE state IN ('pending', 'blocked');
CREATE TABLE IF NOT EXISTS attachment_outbox (
    id           TEXT PRIMARY KEY,
    effect_id    TEXT NOT NULL REFERENCES settlement_journal(effect_id),
    account_id   TEXT NOT NULL,
    symbol       TEXT NOT NULL,
    body         JSONB NOT NULL,
    state        TEXT NOT NULL CHECK (state IN ('pending','installing','done','blocked')),
    detail       TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS attachment_outbox_open
    ON attachment_outbox (created_at, id) WHERE state <> 'done';
`

// Store is a PostgreSQL-backed settlement journal.
type Store struct {
	pool *pgxpool.Pool
}

// New wraps a pool. It does not create or alter any table.
func New(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// VerifySchema is read-only and fails if the journal table is missing.
func VerifySchema(ctx context.Context, pool *pgxpool.Pool) error {
	var n int
	err := pool.QueryRow(ctx, `
		SELECT count(*) FROM information_schema.tables
		 WHERE table_schema = current_schema() AND table_name IN ('settlement_journal', 'attachment_outbox')`).Scan(&n)
	if err != nil {
		return err
	}
	if n != 2 {
		return errors.New("settlement journal or attachment outbox not found; apply the reviewed migration")
	}
	return nil
}

// Begin records an intent in the pending state. It returns inserted=false when
// the same effect already exists with the same fingerprint, so the caller can
// resume from the stored state. A different fingerprint is ErrFingerprintMismatch.
func (s *Store) Begin(ctx context.Context, effectID string, accounts []string, fingerprint, payload string) (inserted bool, state string, err error) {
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO settlement_journal (effect_id, account_ids, fingerprint, payload, state)
		VALUES ($1, $2, $3, $4, 'pending')
		ON CONFLICT (effect_id) DO NOTHING`, effectID, accounts, fingerprint, payload)
	if err != nil {
		return false, "", fmt.Errorf("settlejournal begin: %w", err)
	}
	if tag.RowsAffected() == 1 {
		return true, StatePending, nil
	}
	var storedFP, storedState string
	err = s.pool.QueryRow(ctx,
		`SELECT fingerprint, state FROM settlement_journal WHERE effect_id = $1`, effectID).
		Scan(&storedFP, &storedState)
	if err != nil {
		return false, "", fmt.Errorf("settlejournal read existing: %w", err)
	}
	if storedFP != fingerprint {
		return false, "", ErrFingerprintMismatch
	}
	return false, storedState, nil
}

// MarkApplied records that the backend reported a durable result for the effect.
// It is idempotent for an already-applied effect.
func (s *Store) MarkApplied(ctx context.Context, effectID string) error {
	return s.transition(ctx, effectID, StateApplied, "")
}

// MarkBlocked records that the outcome cannot be proven. The accounts stay
// blocked until an operator resolves the row.
func (s *Store) MarkBlocked(ctx context.Context, effectID, detail string) error {
	return s.transition(ctx, effectID, StateBlocked, detail)
}

// MarkAborted records that the settlement never committed in memory, so no
// backend effect was sent and the entry must not be replayed.
func (s *Store) MarkAborted(ctx context.Context, effectID, detail string) error {
	return s.transition(ctx, effectID, StateAborted, detail)
}

func (s *Store) transition(ctx context.Context, effectID, state, detail string) error {
	// An applied effect is terminal and must not be re-marked as blocked.
	tag, err := s.pool.Exec(ctx, `
		UPDATE settlement_journal
		   SET state = $2, detail = NULLIF($3, ''), updated_at = now()
		 WHERE effect_id = $1 AND state <> 'applied'`, effectID, state, detail)
	if err != nil {
		return fmt.Errorf("settlejournal transition: %w", err)
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var cur string
	err = s.pool.QueryRow(ctx, `SELECT state FROM settlement_journal WHERE effect_id = $1`, effectID).Scan(&cur)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("settlejournal read state: %w", err)
	}
	if cur == StateApplied && state == StateApplied {
		return nil
	}
	return fmt.Errorf("settlejournal: cannot move effect from %s to %s", cur, state)
}

// Entry is one journaled effect as stored.
type Entry struct {
	EffectID    string
	Accounts    []string
	Fingerprint string
	Payload     string
	State       string
}

// Get returns one journal row by effect ID, whatever its state.
func (s *Store) Get(ctx context.Context, effectID string) (Entry, error) {
	var e Entry
	err := s.pool.QueryRow(ctx, `
		SELECT effect_id, account_ids, fingerprint, payload, state FROM settlement_journal
		 WHERE effect_id = $1`, effectID).Scan(&e.EffectID, &e.Accounts, &e.Fingerprint, &e.Payload, &e.State)
	if err != nil {
		return Entry{}, fmt.Errorf("settlejournal get %s: %w", effectID, err)
	}
	return e, nil
}

// ListUnresolved returns every effect that is pending or blocked, oldest
// first. Recovery replays these with their stored payload and effect ID.
func (s *Store) ListUnresolved(ctx context.Context) ([]Entry, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT effect_id, account_ids, fingerprint, payload, state FROM settlement_journal
		 WHERE state IN ('pending', 'blocked') ORDER BY created_at, effect_id`)
	if err != nil {
		return nil, fmt.Errorf("settlejournal list: %w", err)
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.EffectID, &e.Accounts, &e.Fingerprint, &e.Payload, &e.State); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// BlockedAccounts returns every account that appears in an unresolved
// (pending or blocked) effect. Trading for these accounts must be refused.
func (s *Store) BlockedAccounts(ctx context.Context) (map[string]struct{}, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT unnest(account_ids) FROM settlement_journal
		 WHERE state IN ('pending', 'blocked')`)
	if err != nil {
		return nil, fmt.Errorf("settlejournal blocked accounts: %w", err)
	}
	defer rows.Close()
	out := map[string]struct{}{}
	for rows.Next() {
		var acct string
		if err := rows.Scan(&acct); err != nil {
			return nil, err
		}
		out[acct] = struct{}{}
	}
	return out, rows.Err()
}

// FinishFunding writes history from the immutable intent in the same statement
// as the state transition. A replay of an acknowledged commit returns the same
// clock without inserting a second set of history rows.
func (s *Store) FinishFunding(ctx context.Context, id, fingerprint string) (time.Time, error) {
	var at time.Time
	err := s.pool.QueryRow(ctx, `
      WITH completed AS (
        UPDATE settlement_journal SET state='applied', updated_at=now(), detail=NULL
        WHERE effect_id=$1 AND fingerprint=$2 AND state IN ('pending','blocked')
        RETURNING payload::jsonb AS body, created_at
      ), history AS (
        INSERT INTO funding_payments(account_id,symbol,rate,amount,created_at)
        SELECT p->>'accountId',body->>'symbol',(p->>'rate')::numeric,
               (p->>'payment')::numeric,created_at
        FROM completed CROSS JOIN LATERAL jsonb_array_elements(body->'payments') AS p
      )
      SELECT created_at FROM completed`, id, fingerprint).Scan(&at)
	if errors.Is(err, pgx.ErrNoRows) {
		err = s.pool.QueryRow(ctx, `SELECT created_at FROM settlement_journal
            WHERE effect_id=$1 AND fingerprint=$2 AND state='applied'`, id, fingerprint).Scan(&at)
	}
	return at, err
}
