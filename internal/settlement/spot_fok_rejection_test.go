package settlement

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/settlejournal"
)

func TestRejectedSpotFOKReplayAllowsOnlyTheExactUnusedWalletHold(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*intentPayload)
		pass   bool
	}{
		{"valid", func(*intentPayload) {}, true},
		{"not a release", func(p *intentPayload) { p.Legs[0].Op = "credit" }, false},
		{"wrong account", func(p *intentPayload) { p.Legs[0].UserID = "another" }, false},
		{"other margin pool", func(p *intentPayload) { p.Legs[0].Market = "FUTURES" }, false},
		{"not raw positive units", func(p *intentPayload) { p.Legs[0].Amount = "-7" }, false},
		{"extra wallet effect", func(p *intentPayload) { p.Legs = append(p.Legs, p.Legs[0]) }, false},
		{"fill disguised as release", func(p *intentPayload) { p.TradeIDs = []string{"fill"} }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := intentPayload{Legs: []backendclient.FillLeg{{UserID: "owner", Market: "SPOT", Asset: "BI2XUSD", Op: "unlock", Amount: "7"}}}
			tc.mutate(&p)
			body, fp, err := encodeIntentWithTrades(p.Legs, p.Fees, p.TradeIDs, p.Post, p.Protection)
			if err != nil {
				t.Fatal(err)
			}
			row := settlejournal.Entry{EffectID: spotFOKRejectPrefix + "order:reject-unlock", Accounts: []string{"owner"}, Payload: body, Fingerprint: fp}
			if err := validateSpotFOKRejectUnlock(row, p); (err == nil) != tc.pass {
				t.Fatalf("valid=%v; got %v", tc.pass, err)
			}
			row.Fingerprint = "wrong"
			if validateSpotFOKRejectUnlock(row, p) == nil {
				t.Fatal("unchecked journal fingerprint")
			}
		})
	}
}

type spotReleaseJournalFixture map[string]settlejournal.Entry

func (j spotReleaseJournalFixture) Begin(_ context.Context, id string, accounts []string, fp, payload string) (bool, string, error) {
	if row, ok := j[id]; ok {
		if row.Fingerprint != fp {
			return false, "", settlejournal.ErrFingerprintMismatch
		}
		return false, row.State, nil
	}
	j[id] = settlejournal.Entry{EffectID: id, Accounts: accounts, Fingerprint: fp, Payload: payload, State: settlejournal.StatePending}
	return true, settlejournal.StatePending, nil
}

func TestRejectedSpotFOKRecordsOneExactReleaseIntent(t *testing.T) {
	j := spotReleaseJournalFixture{}
	n := fixedpoint.MustFromString("7.500001")
	order := &models.Order{ID: "synthetic-order", AccountID: "synthetic-owner", Market: models.Spot,
		Type: models.FOK, Status: models.StatusCancelled, SpotHold: &models.SpotOrderHold{Remaining: n}}
	ctx := context.Background()
	work, err := recordSpotFOKRejectUnlock(ctx, j, order, "BI2XUSD", n)
	if err != nil || len(j) != 1 || len(work.accounts) != 1 || len(work.legs) != 1 {
		t.Fatalf("expected one authorized release, got %+v and %v", work, err)
	}
	leg := work.legs[0]
	if leg.UserID != order.AccountID || leg.Amount != "7500001" || leg.Op != "unlock" || leg.Asset != "BI2XUSD" {
		t.Fatalf("wrong owned release: %+v", leg)
	}
	row := j[work.id]
	var p intentPayload
	if err := json.Unmarshal([]byte(row.Payload), &p); err != nil {
		t.Fatal(err)
	}
	if err := validateSpotFOKRejectUnlock(row, p); err != nil {
		t.Fatal(err)
	}

	// An identical or incompatible intent under the same order key
	// cannot authorize a second release or alter the first amount.
	if again, err := recordSpotFOKRejectUnlock(ctx, j, order, "BI2XUSD", n); err == nil || len(again.legs) != 0 {
		t.Fatal("duplicate submission authorized more work")
	}
	if _, err := recordSpotFOKRejectUnlock(ctx, j, order, "BI2X", n); !errors.Is(err, settlejournal.ErrFingerprintMismatch) {
		t.Fatalf("different payload under the same key: %v", err)
	}
	if len(j) != 1 || j[work.id].Payload != row.Payload {
		t.Fatal("the original intent was changed")
	}
}

func TestRejectedSpotFOKDoesNotRecordAnUnprovenReservation(t *testing.T) {
	for _, reserved := range []fixedpoint.Fixed{0, fixedpoint.MustFromString("3")} {
		j := spotReleaseJournalFixture{}
		order := &models.Order{ID: "synthetic-order", AccountID: "synthetic-owner", Market: models.Spot,
			Type: models.FOK, Status: models.StatusCancelled, SpotHold: &models.SpotOrderHold{Remaining: reserved}}
		if _, err := recordSpotFOKRejectUnlock(context.Background(), j, order, "BI2XUSD", fixedpoint.MustFromString("7")); err == nil || len(j) != 0 {
			t.Fatal("release intent was persisted without an exactly matching reservation")
		}
	}
}
