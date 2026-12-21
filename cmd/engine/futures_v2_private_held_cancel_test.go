package main

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	fp "github.com/dex/matching-engine/internal/fixedpoint"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/models"
)

type exactCancelTestBook struct {
	order   *models.Order
	cancels int
}

func (b *exactCancelTestBook) OrderByID(id string) (*models.Order, bool) {
	return b.order, b.order != nil && b.order.ID == id
}
func (b *exactCancelTestBook) Cancel(id string) (*models.Order, error) {
	if b.order == nil || b.order.ID != id {
		return nil, errV2NotFound
	}
	r := *b.order
	r.Status = models.StatusCancelled
	b.order = nil
	b.cancels++
	return &r, nil
}

type exactCancelTestAuthority struct {
	fresh, settled                      wallet.OwnedCancelResult
	executed, read                      int
	committed, lose, wrong, unconfirmed bool
}

func (a *exactCancelTestAuthority) ResolveOwnedCancel(context.Context, wallet.Lease, wallet.OwnedCancelRequest) (wallet.OwnedCancelResult, bool, error) {
	a.read++
	if a.committed {
		if a.unconfirmed {
			return wallet.OwnedCancelResult{}, false, wallet.ErrUnknown
		}
		out := a.settled
		out.Receipt.Replayed = true
		return out, true, nil
	}
	return a.fresh, false, nil
}
func (a *exactCancelTestAuthority) ExecuteOwnedCancel(context.Context, wallet.Lease, wallet.OwnedCancelRequest) (wallet.OwnedCancelResult, error) {
	a.executed++
	a.committed = true
	if a.lose {
		return wallet.OwnedCancelResult{}, wallet.ErrUnknown
	}
	v := a.settled
	if a.wrong {
		v.PositionHoldAfterRaw++
	}
	return v, nil
}
func exactCancelFixture(t *testing.T) (futuresV2Scope, wallet.Lease, wallet.OwnedCancelRequest, *exactCancelTestBook, *exactCancelTestAuthority) {
	t.Helper()
	s := standardExecutionScope()
	l, e := wallet.NewLease(s.Symbol, s.Writer, s.Epoch, "synthetic-test-wallet-scope-for-cancel")
	if e != nil {
		t.Fatal(e)
	}
	r := futuresV2Request{Operation: futuresV2Place, Symbol: s.Symbol, Account: "cancel-owner", ClientID: "partial-maker"}
	id := standardV2OrderID(s, r)
	in := wallet.OwnedCancelRequest{ReleaseRef: s.Release, ReleaseEpoch: 11, IntentID: "independent-cancel-intent", ConsentDigest: standardV2Hash("cancel-consent")}
	identity, _ := json.Marshal([]any{"futures-v2-cancel-v1", in.ReleaseRef, in.ReleaseEpoch, s.Symbol, r.Account, id, int64(2), in.IntentID, in.ConsentDigest})
	in.Command = wallet.Command{Version: wallet.Version, Kind: "cancel", EffectID: "cancel-v2-" + standardV2PreflightDigest(identity),
		Symbol: s.Symbol, UserID: r.Account, OrderID: id, ExpectedVersion: 2}
	raw, _ := json.Marshal(in.Command)
	in.CommandDigest = standardV2PreflightDigest(raw)
	fresh := wallet.OwnedCancelResult{ReleaseRef: in.ReleaseRef, ReleaseEpoch: in.ReleaseEpoch, Account: r.Account, OrderID: id, IntentID: in.IntentID,
		ConsentDigest: in.ConsentDigest, CommandDigest: in.CommandDigest, WriterGeneration: s.Epoch, QtyRaw: 200000000, FilledBeforeRaw: 100000000,
		FilledAfterRaw: 100000000, OpenHoldBeforeRaw: 22000000, OpenHoldAfterRaw: 22000000, PositionHoldBeforeRaw: 22000000, PositionHoldAfterRaw: 22000000,
		WalletTotalBeforeRaw: 1000000000, WalletTotalAfterRaw: 1000000000}
	v := fresh
	v.OpenHoldAfterRaw = 0
	v.ReleasedRaw = fresh.OpenHoldBeforeRaw
	v.Receipt = wallet.Receipt{EffectID: in.Command.EffectID, Kind: "cancel", Symbol: s.Symbol, Status: "applied", Version: 3,
		CommandDigest: in.CommandDigest, WriterEpoch: s.Epoch}
	return s, l, in, &exactCancelTestBook{order: &models.Order{ID: id, AccountID: r.Account, Symbol: s.Symbol, Market: models.Futures,
			Quantity: fp.Fixed(fresh.QtyRaw), Filled: fp.Fixed(fresh.FilledBeforeRaw), Status: models.StatusPartiallyFilled}},
		&exactCancelTestAuthority{fresh: fresh, settled: v}
}
func TestPrivateHeldCancelRequiresCanonicalTerminalReceiptBeforeBookRemoval(t *testing.T) {
	for _, mode := range []string{"fresh and replay", "lost durable reply", "wrong position hold", "unconfirmed receipt", "stale fence", "wrong owner"} {
		t.Run(mode, func(t *testing.T) {
			s, l, in, b, a := exactCancelFixture(t)
			h := 0
			fence := func() error {
				if mode == "stale fence" && a.executed > 0 {
					return errV2LaneAuthority
				}
				return nil
			}
			hold := func() error { h++; return wallet.ErrUnknown }
			switch mode {
			case "lost durable reply":
				a.lose = true
			case "wrong position hold":
				a.wrong = true
			case "unconfirmed receipt":
				a.unconfirmed = true
			case "wrong owner":
				b.order.AccountID = "different-owner"
			}
			out, e := applyPrivateOwnedCancel(t.Context(), s, in, b, a, l, fence, hold)
			if mode == "fresh and replay" {
				if e != nil || b.cancels != 1 || out.Receipt.Replayed || out.ReleasedRaw != 22000000 || a.executed != 1 || h != 0 {
					t.Fatal("fresh proved cancel failed", e)
				}
				out, e = applyPrivateOwnedCancel(t.Context(), s, in, b, a, l, fence, hold)
				if e != nil || !out.Receipt.Replayed || b.cancels != 1 || a.executed != 1 {
					t.Fatal("terminal replay mutated the book or wallet again", e)
				}
				return
			}
			if mode == "wrong owner" {
				if e == nil || a.executed != 0 || h != 0 || b.cancels != 0 {
					t.Fatal("wrong owner cancel was applied", e)
				}
				return
			}
			if !errors.Is(e, wallet.ErrUnknown) || h != 1 || b.cancels != 0 || a.executed != 1 {
				t.Fatal("ambiguous or invalid receipt removed remainder", e)
			}
		})
	}
}
