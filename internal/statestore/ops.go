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
