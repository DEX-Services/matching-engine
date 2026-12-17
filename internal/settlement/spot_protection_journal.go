package settlement

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/models"
)

const spotJournalPrefix = "settle-spot-protection:"

// The string amounts and per-trade keys are exactly the Spot backend inputs.
// Recovery must never recompute a fee or change a previously transmitted ID.
type spotWalletLeg struct {
	Key, Buyer, Seller, Base, Quote, Qty, BuyerCost, SellerCredit, BuyerFee, SellerFee string
}
type spotIntentPayload struct {
	Legs       []spotWalletLeg           `json:"spot_legs"`
	TradeIDs   []string                  `json:"trade_ids"`
	Post       *PostState                `json:"post"`
	Protection []models.ProtectionIntent `json:"protection,omitempty"`
}

func spotProtectionTrade(t *models.Trade) bool {
	return (t.BuyOrder != nil && (t.BuyOrder.ProtectionPlan != nil || t.BuyOrder.AttachedParentID != "")) ||
		(t.SellOrder != nil && (t.SellOrder.ProtectionPlan != nil || t.SellOrder.AttachedParentID != ""))
}

func replaySpotLegs(backend *backendclient.Client, legs []spotWalletLeg) error {
	for _, l := range legs {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		err := backend.SettleSpot(ctx, l.Key, l.Buyer, l.Seller, l.Base, l.Quote, l.Qty, l.BuyerCost, l.SellerCredit, l.BuyerFee, l.SellerFee)
		cancel()
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *SpotSettlement) settleProtectionBatch(trades []*models.Trade) (int, error) {
	effectID := spotJournalPrefix + batchEffectID(trades)
	legs := make([]spotLegs, len(trades))
	var accounts []string
	p := spotIntentPayload{}
	for i, t := range trades {
		l, err := s.prepareLegs(t)
		if err != nil {
			return i, err
		}
		if t.Symbol != trades[0].Symbol {
			return i, fmt.Errorf("spot protection settlement: mixed symbols")
		}
		legs[i] = l
		accounts = append(accounts, l.buyerID, l.sellerID)
		p.TradeIDs = append(p.TradeIDs, t.ID)
		p.Legs = append(p.Legs, spotWalletLeg{
			Key: "spot-trade:" + t.ID, Buyer: l.buyerID, Seller: l.sellerID, Base: l.base, Quote: l.quote,
			Qty: backendclient.ToRawUnits(t.Quantity), BuyerCost: backendclient.ToRawUnits(l.notional.Add(l.buyerFee)),
			SellerCredit: backendclient.ToRawUnits(l.notional.Sub(l.sellerFee)),
			BuyerFee:     backendclient.ToRawUnits(l.buyerFee), SellerFee: backendclient.ToRawUnits(l.sellerFee),
		})
		if work, ok := models.NewProtectionIntent(t.BuyOrder, t.ID, models.OpenedProtection{Quantity: t.Quantity}); ok {
			p.Protection = append(p.Protection, work)
		}
	}
	p.Post = &PostState{Orders: capturePostOrders(trades, nil)}
	raw, err := json.Marshal(p)
	if err != nil {
		return 0, err
	}
	fp := sha256.Sum256(raw)
	txn := s.ledger.Begin()
	for i, l := range legs {
		if err := applyLegs(txn, l); err != nil {
			_ = txn.Rollback()
			return i, err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	added, state, err := s.journal.BeginWithProtection(ctx, effectID, accounts, hex.EncodeToString(fp[:]), string(raw), p.Protection)
	cancel()
	if err != nil || !added {
		_ = txn.Rollback()
		if err == nil {
			err = fmt.Errorf("spot protection effect already recorded in state %s", state)
		}
		return 0, err
	}
	if err := txn.Commit(); err != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if markErr := s.journal.MarkAborted(ctx, effectID, err.Error()); markErr != nil {
			return 0, fmt.Errorf("spot protection commit failed (%v), abort unproven: %w", err, markErr)
		}
		return 0, err
	}
	if err := replaySpotLegs(s.backend, p.Legs); err != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if markErr := s.journal.MarkBlocked(ctx, effectID, err.Error()); markErr != nil {
			return 0, fmt.Errorf("spot protection outcome uncertain (%v), hold not recorded: %w", err, markErr)
		}
		return 0, err
	}
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.journal.MarkApplied(ctx, effectID); err != nil {
		return 0, err
	}
	for _, l := range legs {
		setFees(l)
	}
	return 0, nil
}
