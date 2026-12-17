package settlejournal

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/stretchr/testify/require"
)

func TestProtectionJournalProofAndExactlyOneClaim(t *testing.T) {
	pool := openTempPG(t)
	store := New(pool)
	ctx := context.Background()
	entry := &models.Order{ID: "parent", AccountID: "account", Symbol: "`C-USDC", Market: models.Spot,
		Side: models.Buy, ProtectionPlan: &models.ProtectionPlan{TakeProfit: fixedpoint.FromInt64(110)}}
	work, ok := models.NewProtectionIntent(entry, "fill", models.OpenedProtection{Quantity: fixedpoint.FromInt64(2)})
	require.True(t, ok)
	list := []models.ProtectionIntent{work}
	body, err := json.Marshal(map[string]any{"protection": list, "trade_ids": []string{"fill"}})
	require.NoError(t, err)
	inserted, state, err := store.BeginWithProtection(ctx, "effect", []string{entry.AccountID}, "fp", string(body), list)
	require.NoError(t, err)
	require.True(t, inserted)
	require.Equal(t, StatePending, state)
	rows, err := store.ReadyProtection(ctx, 10)
	require.NoError(t, err)
	require.Empty(t, rows)
	require.NoError(t, store.MarkApplied(ctx, "effect"))
	rows, err = store.ReadyProtection(ctx, 10)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.True(t, rows[0].Proven)
	claimed, err := store.ClaimProtection(ctx, work.ID, rows[0].Body)
	require.NoError(t, err)
	require.True(t, claimed)
	claimed, err = store.ClaimProtection(ctx, work.ID, rows[0].Body)
	require.NoError(t, err)
	require.False(t, claimed)
	interrupted, err := store.InterruptedProtection(ctx)
	require.NoError(t, err)
	require.Len(t, interrupted, 1)
	require.Equal(t, ProtectionInstalling, interrupted[0].State)
	require.NoError(t, store.FinishProtection(ctx, work.ID, ProtectionDone, "persisted"))
	rows, err = store.ReadyProtection(ctx, 10)
	require.NoError(t, err)
	require.Empty(t, rows)

	// Different work must not survive a conflicting duplicate ID, even if
	// the other effect has never been used. The CTE must roll back both.
	inserted, _, err = store.BeginWithProtection(ctx, "another-effect", []string{entry.AccountID}, "fp2", string(body), list)
	require.Error(t, err)
	require.False(t, inserted)
	_, err = store.Get(ctx, "another-effect")
	require.Error(t, err)
}

func TestProtectionJournalDetectsMutatedWork(t *testing.T) {
	pool := openTempPG(t)
	store := New(pool)
	ctx := context.Background()
	entry := &models.Order{ID: "parent", AccountID: "account", Symbol: "`C-USDC", Market: models.Spot,
		Side: models.Buy, ProtectionPlan: &models.ProtectionPlan{TakeProfit: fixedpoint.FromInt64(110)}}
	work, ok := models.NewProtectionIntent(entry, "fill", models.OpenedProtection{Quantity: fixedpoint.FromInt64(2)})
	require.True(t, ok)
	list := []models.ProtectionIntent{work}
	body, err := json.Marshal(map[string]any{"protection": list, "trade_ids": []string{"fill"}})
	require.NoError(t, err)
	_, _, err = store.BeginWithProtection(ctx, "effect", []string{entry.AccountID}, "fp", string(body), list)
	require.NoError(t, err)
	require.NoError(t, store.MarkApplied(ctx, "effect"))
	_, err = pool.Exec(ctx, `UPDATE attachment_outbox SET body=jsonb_set(body,'{size}','"5"') WHERE id=$1`, work.ID)
	require.NoError(t, err)
	rows, err := store.ReadyProtection(ctx, 10)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.False(t, rows[0].Proven)
}
