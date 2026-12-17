package ws

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/models"
)

func TestFundingFanoutIsPrivateEvenWithoutMarketSubscription(t *testing.T) {
	h := NewHub(nil, nil)
	now := time.Now()
	owner := newClient(nil, "user-a")
	owner.authUntil = now.Add(time.Hour)
	owner.subscribeSymbols([]string{"ETH|SPOT"})
	other := newClient(nil, "user-b")
	other.authUntil = owner.authUntil
	expired := newClient(nil, "user-a")
	expired.authUntil = now.Add(-time.Hour)
	withoutExpiry := newClient(nil, "user-a")
	anonymous := newClient(nil, "")
	for _, client := range []*client{owner, other, expired, withoutExpiry, anonymous} {
		h.register(client)
	}
	h.broadcast(&models.Event{Type: models.EventFunding, Symbol: "BTC", Market: "FUTURES", Funding: &models.Funding{
		AccountID: "user-a", Symbol: "BTC", Payment: 1234,
	}})
	select {
	case payload := <-owner.sendCh:
		var event models.Event
		if err := json.Unmarshal(payload, &event); err != nil || event.Funding == nil ||
			event.Funding.AccountID != "user-a" || event.Funding.Payment != 1234 {
			t.Fatalf("owner missed own funding: %s (%v)", payload, err)
		}
	default:
		t.Fatal("funding was filtered by a public stream subscription")
	}
	h.broadcast(&models.Event{Type: models.EventFunding, Funding: &models.Funding{}})
	h.broadcast(&models.Event{Type: models.EventFunding})
	h.broadcast(&models.Event{Type: models.EventTrade, Funding: &models.Funding{AccountID: "user-a"}})
	for _, client := range []*client{owner, other, expired, withoutExpiry, anonymous} {
		select {
		case payload := <-client.sendCh:
			t.Fatalf("received unauthorised or malformed funding: %s", payload)
		default:
		}
	}

	// The anonymous connection still receives compatible public events
	// with no owner identity.
	h.broadcast(&models.Event{Type: models.EventOrderOpen, Symbol: "BTC", Market: "FUTURES", Order: &models.Order{AccountID: "user-a"}})
	select {
	case payload := <-anonymous.sendCh:
		var event models.Event
		if err := json.Unmarshal(payload, &event); err != nil || event.Order == nil || event.Order.AccountID != "" {
			t.Fatalf("public event changed: %s (%v)", payload, err)
		}
	default:
		t.Fatal("anonymous market data unexpectedly blocked")
	}
}
