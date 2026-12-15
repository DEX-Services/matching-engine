package main

import (
	"context"
	"testing"

	"github.com/dex/matching-engine/internal/clientorder"
	"github.com/dex/matching-engine/internal/models"
)

// ctxCheckingStore behaves like the Postgres store: Finalize fails once its
// context is done, so a write tied to a dropped request cannot complete.
type ctxCheckingStore struct {
	*clientorder.MemoryStore
}

func (s ctxCheckingStore) Finalize(ctx context.Context, account, cid string, out clientorder.Outcome) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.MemoryStore.Finalize(ctx, account, cid, out)
}

// TestFinishClientOrderSurvivesCanceledRequest covers the case where the
// backend gateway times out after the engine has processed an order. The
// outcome must still be recorded, so the reservation does not stay pending.
func TestFinishClientOrderSurvivesCanceledRequest(t *testing.T) {
	store := ctxCheckingStore{clientorder.NewMemoryStore()}
	d := submitDeps{reservations: store}
	o := &models.Order{AccountID: "acct", ClientOrderID: "cid-cancel"}

	claimed, _, _, err := reserveClientOrder(context.Background(), d, o, clientorder.Extras{})
	if err != nil || !claimed {
		t.Fatalf("reserve: claimed=%v err=%v", claimed, err)
	}

	reqCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, ferr := finishClientOrder(reqCtx, d, o, nil, 200, nil, []byte(`{}`)); ferr != nil {
		t.Fatalf("finish with canceled request context: %v", ferr)
	}

	claimed, prior, _, err := reserveClientOrder(context.Background(), d, o, clientorder.Extras{})
	if err != nil || claimed || prior.State != clientorder.StateDone {
		t.Fatalf("retry should see done outcome: claimed=%v state=%v err=%v", claimed, prior.State, err)
	}
}
