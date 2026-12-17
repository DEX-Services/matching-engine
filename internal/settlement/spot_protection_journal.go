package settlement

import (
	"context"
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

// Legacy journal entries must replay against their original endpoint.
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
