package persistence

import (
	"context"
	"fmt"
	"sort"

	"github.com/jackc/pgx/v5/pgxpool"
)

// requiredColumns lists the tables and columns the engine's startup depends
// on. Verification is read-only: it reports what is missing and never changes
// the schema. The DDL in Migrate is only run when an operator sets
// ENGINE_APPLY_SCHEMA=1.
var requiredColumns = map[string][]string{
	"orders":               {"id", "client_order_id", "account_id", "status", "reject_reason"},
	"trades":               {"id", "maker_fee_paid", "taker_fee_paid", "sequence_number"},
	"events":               {"symbol", "sequence_number"},
	"pending_backend_sync": {"market", "created_at"},
	"event_outbox":         {},
}

// VerifySchema returns an error listing every missing required table or
// column. It does not create or alter anything.
func VerifySchema(ctx context.Context, pool *pgxpool.Pool) error {
	tables := make([]string, 0, len(requiredColumns))
	for t := range requiredColumns {
		tables = append(tables, t)
	}
	sort.Strings(tables)

	var missing []string
	for _, table := range tables {
		var exists bool
		if err := pool.QueryRow(ctx,
			`SELECT to_regclass($1) IS NOT NULL`, table).Scan(&exists); err != nil {
			return fmt.Errorf("persistence schema check for %s: %w", table, err)
		}
		if !exists {
			missing = append(missing, table)
			continue
		}
		for _, col := range requiredColumns[table] {
			var found bool
			if err := pool.QueryRow(ctx, `
				SELECT EXISTS (SELECT 1 FROM information_schema.columns
				                WHERE table_schema = current_schema()
				                  AND table_name = $1 AND column_name = $2)`,
				table, col).Scan(&found); err != nil {
				return fmt.Errorf("persistence column check %s.%s: %w", table, col, err)
			}
			if !found {
				missing = append(missing, table+"."+col)
			}
		}
	}

	var uniqueSeq bool
	if err := pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM pg_index i
		                 JOIN pg_class c ON c.oid = i.indexrelid
		                WHERE c.relname = 'events_symbol_seq' AND i.indisunique AND i.indisvalid)`,
	).Scan(&uniqueSeq); err != nil {
		return fmt.Errorf("persistence index check events_symbol_seq: %w", err)
	}
	if !uniqueSeq {
		missing = append(missing, "unique index events_symbol_seq")
	}

	if len(missing) > 0 {
		return fmt.Errorf("persistence schema incomplete, missing: %v; apply the reviewed migration (ENGINE_APPLY_SCHEMA=1 for a controlled run)", missing)
	}
	return nil
}
