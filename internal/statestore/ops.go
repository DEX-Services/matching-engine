package statestore

import (
	"context"
	"fmt"
)

// Audit durably records an operator action that changes recovery state.
func (s *Store) Audit(ctx context.Context, operator, action, detail string) error {
	if _, err := s.pool.Exec(ctx,
		`INSERT INTO engine_state_audit (operator, action, detail) VALUES ($1,$2,$3)`, operator, action, detail); err != nil {
		return fmt.Errorf("statestore audit: %w", err)
	}
	return nil
}

// AuditCount returns the number of audit rows with the given action.
func (s *Store) AuditCount(ctx context.Context, action string) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM engine_state_audit WHERE action = $1`, action).Scan(&n)
	return n, err
}

// JournalRows counts settlement journal rows of any state.
func (s *Store) JournalRows(ctx context.Context) (int64, error) {
	var n int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM settlement_journal`).Scan(&n); err != nil {
		return 0, fmt.Errorf("%w: %v", ErrNoJournal, err)
	}
	return n, nil
}

// CloseAccount marks every stored open order of the account closed and zeroes
// its stored reservations, in one transaction. It is the durable half of the
// operator's cancel-account action: the orders were not restored to the book,
// so nothing in memory needs to change.
func (s *Store) CloseAccount(ctx context.Context, account string) (orders int, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `
		UPDATE engine_state_orders SET open = false, order_json = NULL, ver = ver + 1
		 WHERE account_id = $1 AND open`, account)
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE engine_state_reservations SET amount = '0', ver = ver + 1 WHERE account_id = $1`, account); err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// JournalEffect is a settlement journal row, as read for recovery.
type JournalEffect struct {
	ID      string
	State   string
	Payload string
}

// EffectsForTrades returns, oldest first, every non-aborted journal effect that
// settles at least one of the given trades.
func (s *Store) EffectsForTrades(ctx context.Context, tradeIDs []string) ([]JournalEffect, error) {
	if len(tradeIDs) == 0 {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT effect_id, state, payload FROM settlement_journal
		 WHERE state <> 'aborted' AND COALESCE(payload::jsonb -> 'trade_ids', '[]'::jsonb) ?| $1::text[]
		 ORDER BY created_at, effect_id`, tradeIDs)
	if err != nil {
		return nil, fmt.Errorf("statestore effects for trades: %w", err)
	}
	defer rows.Close()
	var out []JournalEffect
	for rows.Next() {
		var e JournalEffect
		if err := rows.Scan(&e.ID, &e.State, &e.Payload); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
