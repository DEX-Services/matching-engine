package settlejournal

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/dex/matching-engine/internal/models"
)

const (
	ProtectionPending    = "pending"
	ProtectionInstalling = "installing"
	ProtectionDone       = "done"
	ProtectionBlocked    = "blocked"
)

// BeginWithProtection records the effect and its immutable outbox rows in
// one SQL statement. Work cannot become runnable before MarkApplied.
func (s *Store) BeginWithProtection(ctx context.Context, effectID string, accounts []string, fingerprint, payload string, work []models.ProtectionIntent) (bool, string, error) {
	if len(work) == 0 {
		return s.Begin(ctx, effectID, accounts, fingerprint, payload)
	}
	for _, item := range work {
		if err := item.Validate(); err != nil {
			return false, "", err
		}
	}
	raw, err := json.Marshal(work)
	if err != nil {
		return false, "", err
	}
	var inserted bool
	err = s.pool.QueryRow(ctx, `
		WITH effect AS (
			INSERT INTO settlement_journal (effect_id, account_ids, fingerprint, payload, state)
			VALUES ($1, $2, $3, $4, 'pending') ON CONFLICT (effect_id) DO NOTHING
			RETURNING effect_id
		), queued AS (
			INSERT INTO attachment_outbox (id, effect_id, account_id, symbol, body, state)
			SELECT source.item->>'id', effect_id, source.item->>'account', source.item->>'symbol', source.item, 'pending'
			FROM effect CROSS JOIN LATERAL jsonb_array_elements($5::jsonb) AS source(item)
			RETURNING id
		)
		SELECT EXISTS (SELECT 1 FROM queued)`, effectID, accounts, fingerprint, payload, string(raw)).Scan(&inserted)
	if err != nil {
		return false, "", fmt.Errorf("journal protection intent: %w", err)
	}
	if inserted {
		return true, StatePending, nil
	}
	prior, err := s.Get(ctx, effectID)
	if err != nil {
		return false, "", err
	}
	if prior.Fingerprint != fingerprint {
		return false, "", ErrFingerprintMismatch
	}
	return false, prior.State, nil
}

type ProtectionWork struct {
	ID, Account, Symbol, State, Detail string
	Body                               json.RawMessage
	Proven                             bool
}

const protectionRows = `SELECT q.id, q.account_id, q.symbol, q.state, COALESCE(q.detail,''), q.body,
    j.state='applied' AND EXISTS (
        SELECT 1 FROM jsonb_array_elements(COALESCE(j.payload::jsonb->'protection','[]'::jsonb)) AS source(proof)
        WHERE source.proof=q.body
    )
    FROM attachment_outbox q JOIN settlement_journal j ON j.effect_id=q.effect_id `

func (s *Store) ReadyProtection(ctx context.Context, limit int) ([]ProtectionWork, error) {
	return s.listProtection(ctx, protectionRows+`WHERE q.state='pending' AND j.state='applied' ORDER BY q.created_at, q.id LIMIT $1`, limit)
}

func (s *Store) listProtection(ctx context.Context, query string, args ...any) ([]ProtectionWork, error) {
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var work []ProtectionWork
	for rows.Next() {
		var w ProtectionWork
		if err := rows.Scan(&w.ID, &w.Account, &w.Symbol, &w.State, &w.Detail, &w.Body, &w.Proven); err != nil {
			return nil, err
		}
		work = append(work, w)
	}
	return work, rows.Err()
}

// ClaimProtection is the single gate before any funds are locked or any
// child is submitted. A crash after a claim never makes the claim pending.
func (s *Store) ClaimProtection(ctx context.Context, id string, observed json.RawMessage) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE attachment_outbox q SET state='installing'
		WHERE q.id=$1 AND q.body=$2::jsonb AND q.state='pending' AND EXISTS (
			SELECT 1 FROM settlement_journal j WHERE j.effect_id=q.effect_id AND j.state='applied')`, id, string(observed))
	return err == nil && tag.RowsAffected() == 1, err
}

func (s *Store) FinishProtection(ctx context.Context, id string, state string, detail string) error {
	if state != ProtectionDone && state != ProtectionBlocked {
		return fmt.Errorf("invalid protection transition %s", state)
	}
	tag, err := s.pool.Exec(ctx, `UPDATE attachment_outbox SET state=$2, detail=NULLIF($3,'')
		WHERE id=$1 AND state='installing'`, id, state, detail)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("protection %s not claimed", id)
	}
	return nil
}

// InterruptedProtection lists unfinished claims and explicit failures.
// Startup must hold these accounts unless protected state can be proved.
func (s *Store) InterruptedProtection(ctx context.Context) ([]ProtectionWork, error) {
	return s.listProtection(ctx, protectionRows+`WHERE q.state IN ('installing','blocked') ORDER BY q.created_at,q.id`)
}

func (s *Store) ProtectionBlocksResume(ctx context.Context, symbol string) (bool, error) {
	var blocked bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM attachment_outbox
		WHERE symbol=$1 AND state IN ('installing','blocked'))`, symbol).Scan(&blocked)
	return blocked, err
}

// RetireProtection is used only by the audited operator cancel-account
// recovery path, which cancels instead of recreating unproven orders.
func (s *Store) RetireProtection(ctx context.Context, account string) error {
	_, err := s.pool.Exec(ctx, `UPDATE attachment_outbox SET state='done', detail='operator cancelled account'
		WHERE account_id=$1 AND state IN ('pending','installing','blocked')`, account)
	return err
}
