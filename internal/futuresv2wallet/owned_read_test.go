package futuresv2wallet

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestOwnedReadsRequirePositiveExactScopeAndImmutableOutcome(t *testing.T) {
	const ck = "approved-test-checkpoint"
	const account = "owner-one"
	const clientID = "gated-user-order"
	id := ownedOrderID(ordinarySymbol, ownedFixtureRelease, account, clientID)
	for _, kind := range []string{"current", "wrong current release", "exact order", "order absent", "fake order absence", "unmounted order", "terminal exact", "exact placement",
		"placement absent", "unsealed placement", "stale generation", "wrong account", "changed trades", "null trades"} {
		t.Run(kind, func(t *testing.T) {
			a, l, _ := testOwnedClient(t, func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				var q ownedRequest
				if json.Unmarshal(body, &q) != nil || q.Symbol != ordinarySymbol || q.CheckpointRef != ck || r.URL.Path != OwnedAuthorityPath ||
					r.Header.Get(GatewayTicketHeader) != "" || r.Header.Get(WriterEpochHeader) != "14" || r.Header.Get(WriterTokenHeader) == "" {
					t.Error("wrong read wire or missing read scope")
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if q.Operation == "assertCurrent" {
					x := OwnedCurrent{ck, ownedFixtureRelease, ownedFixtureReleaseEpoch, 14}
					if kind == "wrong current release" {
						x.ReleaseRef = "different-release"
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"current": x})
					return
				}
				if q.Account != account || q.ClientID != clientID || q.OrderID != id {
					t.Error("not exact owned identity")
					w.WriteHeader(400)
					return
				}
				if q.Operation == "readOwnedOrder" {
					x := OwnedOrderView{CheckpointRef: ck, OrderID: id, Account: account, ClientID: clientID, Side: "LONG", Status: "PENDING",
						PriceRaw: 100, QtyRaw: 20, HeldRaw: 18, CreatedNS: 1, Leverage: 5, Version: 1, WriterGeneration: 14, Present: true}
					switch kind {
					case "unmounted order":
						w.WriteHeader(404)
						return
					case "order absent":
						x = OwnedOrderView{CheckpointRef: ck, OrderID: id, Account: account, ClientID: clientID, WriterGeneration: 14}
					case "fake order absence":
						x.Present = false
					case "terminal exact":
						x.Status = "CANCELLED"
						x.HeldRaw = 0
						x.FilledRaw = 10
					case "wrong account":
						x.Account = "someone-else"
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"ownedOrder": x})
					return
				}
				if q.Operation != "readPlacement" {
					t.Error("invalid mutating operation during verification")
					w.WriteHeader(400)
					return
				}
				x := OwnedPlacementView{CheckpointRef: ck, OrderID: id, Account: account, ClientID: clientID, Status: "PARTIALLY_FILLED",
					QtyRaw: 20, FilledRaw: 10, TradeIDs: []string{"exact-one-fill"}, Version: 2, WriterGeneration: 14, Present: true}
				switch kind {
				case "placement absent":
					x = OwnedPlacementView{CheckpointRef: ck, OrderID: id, Account: account, ClientID: clientID, TradeIDs: []string{}, WriterGeneration: 14}
				case "unsealed placement":
					w.WriteHeader(409)
					return
				case "stale generation":
					x.WriterGeneration--
				case "changed trades":
					x.TradeIDs = append(x.TradeIDs, x.TradeIDs[0])
				case "null trades":
					x.TradeIDs = nil
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"placement": x})
			})
			switch kind {
			case "current", "wrong current release":
				e := a.AssertCurrent(t.Context(), l, ck)
				if (e == nil) != (kind == "current") {
					t.Fatal("wrong current outcome", e)
				}
			case "exact order", "order absent", "fake order absence", "unmounted order", "terminal exact", "wrong account":
				shouldSuc := kind == "exact order" || kind == "order absent" || kind == "terminal exact"
				x, e := a.ReadOwnedOrder(t.Context(), l, ck, id, account, clientID)
				if (e == nil) != shouldSuc || (shouldSuc && x.Present == (kind == "order absent")) {
					t.Fatal("wrong scoped order", x, e)
				}
			default:
				shouldSuc := kind == "exact placement" || kind == "placement absent"
				x, e := a.ReadPlacement(t.Context(), l, ck, id, account, clientID)
				if (e == nil) != shouldSuc || (shouldSuc && x.Present == (kind == "placement absent")) {
					t.Fatal("wrong scoped placement", x, e)
				}
				if strings.HasPrefix(kind, "unsealed") && !IsOwnedCancelDenied(e) {
					t.Fatal("unsealed result did not fail held", e)
				}
			}
		})
	}
}
