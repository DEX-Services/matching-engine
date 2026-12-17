package settlement

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/settlejournal"
)

const spotFOKRejectPrefix = "spot-fok-reject:"

type spotRejectJournal interface {
	Begin(ctx context.Context, effectID string, accounts []string, fingerprint, payload string) (bool, string, error)
}

type spotRejectWork struct {
	id       string
	accounts []string
	legs     []backendclient.FillLeg
}

// PrepareSpotFOKRejectUnlock persists the exact undo for an acknowledged
// wallet hold once matching proves a rejected FOK had no fills. The caller
// may release its local hold and launch finish only after this succeeds.
// Startup resumes a pending release before balances are backfilled. This
// path creates no fill or trade ID.
func (f *FuturesSettlement) PrepareSpotFOKRejectUnlock(ctx context.Context, order *models.Order, asset string, amount fixedpoint.Fixed) (func(), error) {
	if !f.backend.Enabled() || f.journal == nil {
		return nil, errors.New("the wallet and settlement journal are required for Spot FOK cleanup")
	}
	work, err := recordSpotFOKRejectUnlock(ctx, f.journal, order, asset, amount)
	if err != nil {
		return nil, err
	}
	return func() { f.finalizeFill(work.id, work.accounts, work.legs, nil) }, nil
}

func recordSpotFOKRejectUnlock(ctx context.Context, journal spotRejectJournal, order *models.Order, asset string, amount fixedpoint.Fixed) (spotRejectWork, error) {
	if order == nil || order.ID == "" || order.AccountID == "" || order.Market != models.Spot ||
		order.Type != models.FOK || order.Status != models.StatusCancelled || !order.Filled.IsZero() ||
		order.SpotHold == nil || order.SpotHold.Remaining != amount || asset == "" || !amount.IsPositive() {
		return spotRejectWork{}, errors.New("no proof of an unused order-specific Spot FOK reservation")
	}
	raw := backendclient.ToRawUnits(amount)
	if raw == "0" {
		return spotRejectWork{}, errors.New("Spot FOK cleanup amount is below wallet precision")
	}
	work := spotRejectWork{
		id:       spotFOKRejectPrefix + order.ID + ":reject-unlock",
		accounts: []string{order.AccountID},
		legs: []backendclient.FillLeg{{
			UserID: order.AccountID, Market: string(models.Spot), Asset: asset, Op: "unlock", Amount: raw,
		}},
	}
	payload, fingerprint, err := encodeIntent(work.legs, nil)
	if err != nil {
		return spotRejectWork{}, err
	}
	inserted, state, err := journal.Begin(ctx, work.id, work.accounts, fingerprint, payload)
	if err != nil {
		return spotRejectWork{}, err
	}
	if !inserted || state != settlejournal.StatePending {
		return spotRejectWork{}, fmt.Errorf("Spot FOK cleanup intent already recorded (%s)", state)
	}
	return work, nil
}

func validateSpotFOKRejectUnlock(e settlejournal.Entry, p intentPayload) error {
	sum := sha256.Sum256([]byte(e.Payload))
	if hex.EncodeToString(sum[:]) != e.Fingerprint || !strings.HasPrefix(e.EffectID, spotFOKRejectPrefix) ||
		!strings.HasSuffix(e.EffectID, ":reject-unlock") || len(e.EffectID) <= len(spotFOKRejectPrefix)+len(":reject-unlock") ||
		len(e.Accounts) != 1 || len(p.Legs) != 1 || len(p.Fees) != 0 ||
		len(p.TradeIDs) != 0 || len(p.Protection) != 0 || p.Post != nil {
		return errors.New("invalid journal proof for rejected Spot FOK unlock")
	}
	leg := p.Legs[0]
	if leg.Op != "unlock" || leg.Market != string(models.Spot) || leg.UserID == "" ||
		leg.UserID != e.Accounts[0] || leg.Asset == "" || strings.Trim(leg.Amount, "0") == "" {
		return errors.New("rejected Spot FOK entry is not an exact Spot wallet release")
	}
	for _, digit := range leg.Amount {
		if digit < '0' || digit > '9' {
			return errors.New("rejected Spot FOK amount must be positive raw units")
		}
	}
	return nil
}
