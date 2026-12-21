package futuresv2wallet

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const ownedFixtureRelease = "owned-test-release"
const ownedFixtureReleaseEpoch = 11

func fixtureOwnedTerms() (Command, OwnedOpeningCandidate) {
	o := func(a, c, side string, q int64) OwnedCandidateLeg {
		return OwnedCandidateLeg{ID: ownedOrderID(ordinarySymbol, ownedFixtureRelease, a, c),
			Account: a, ClientID: c, Side: side, PriceRaw: 10_000_000_000, QtyRaw: q, Leverage: 5}
	}
	buyer, seller := o("buyer", "buyer-client-42", "BUY", 200_000_000), o("seller", "seller-client-1", "SELL", 100_000_000)
	reserve := Command{Version: Version, Kind: "reserve", OrderID: buyer.ID, EffectID: "reserve-" + buyer.ID, UserID: buyer.Account,
		Symbol: ordinarySymbol, PolicyID: "approved-policy", QtyRaw: buyer.QtyRaw, Leverage: buyer.Leverage,
		RiskRaw: 40_000_000, FeeRaw: 4_000_000, LimitPriceRaw: buyer.PriceRaw, MaxPriceRaw: buyer.PriceRaw, Side: "LONG", TimeInForce: "GTC"}
	return reserve, OwnedOpeningCandidate{Scope: OwnedCandidateScope{Symbol: ordinarySymbol, Release: ownedFixtureRelease,
		Writer: fixtureWriter, Checkpoint: "approved-io-checkpoint", ReleaseEpoch: ownedFixtureReleaseEpoch}, TradeID: "real-fixture-trade",
		Currency: "BI2XUSD", Buyer: buyer, Seller: seller, MakerOrderID: buyer.ID, TakerOrderID: seller.ID,
		PriceRaw: buyer.PriceRaw, QtyRaw: seller.QtyRaw, ExecutedAt: time.Now().UTC().Format(time.RFC3339Nano)}
}

func testOwnedClient(t *testing.T, h http.HandlerFunc) (*OwnedAuthorityClient, Lease, OwnedGatewayTicket) {
	t.Helper()
	_, cfg := mtlsFixture(t, writerFixtureURI, h)
	client, e := NewClient(cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(client.Close)
	a, e := NewOwnedAuthorityClient(client, ownedFixtureRelease, ownedFixtureReleaseEpoch)
	if e != nil {
		t.Fatal(e)
	}
	g, e := NewOwnedGatewayTicket("test-gateway-issued-only-app-auth-00042")
	if e != nil {
		t.Fatal(e)
	}
	return a, fixtureLease(t, 14), g
}

func TestPrivateOwnedAuthorityAdmitRequiresExactNestedDurableReceipt(t *testing.T) {
	for _, name := range []string{"accepted", "durable prior generation replay", "lost reply exact replay", "ambiguous then conflict", "wrong digest",
		"absent provenance", "wrong writer", "future replay generation", "unexpected cash", "extra reply branch", "duplicate keys"} {
		t.Run(name, func(t *testing.T) {
			reserve, fixture := fixtureOwnedTerms()
			exact, _ := json.Marshal(reserve)
			var first string
			var calls atomic.Int32
			a, lease, g := testOwnedClient(t, func(w http.ResponseWriter, req *http.Request) {
				n := calls.Add(1)
				b, _ := io.ReadAll(req.Body)
				ticket := req.Header.Get(GatewayTicketHeader)
				if req.Method != "POST" || req.URL.Path != OwnedAuthorityPath || req.Header.Get(WriterEpochHeader) != "14" ||
					ticket != "test-gateway-issued-only-app-auth-00042" || req.Header.Get("Idempotency-Key") != "" {
					t.Error("request capability, path, or writer binding incorrect")
					w.WriteHeader(400)
					return
				}
				if n == 1 {
					first = string(b)
				} else if string(b) != first {
					t.Error("changed bytes on ambiguous retry")
				}
				expected := ownedRequest{Operation: "admit", Symbol: reserve.Symbol, ApprovalID: "gate-approval-42",
					OrderID: reserve.OrderID, Account: reserve.UserID, ClientID: fixture.Buyer.ClientID, Payload: exact}
				canonical, _ := json.Marshal(expected)
				if string(canonical) != string(b) {
					t.Error("owned reserve command bytes differ from independently approved request")
				}
				if n == 1 && (name == "lost reply exact replay" || name == "ambiguous then conflict") {
					w.WriteHeader(503)
					return
				}
				if name == "ambiguous then conflict" {
					w.WriteHeader(409)
					return
				}
				r := Receipt{EffectID: reserve.EffectID, Kind: "reserve", Symbol: reserve.Symbol, Version: 1, Status: "applied",
					CommandDigest: ownedDigest(exact), WriterEpoch: 14}
				switch name {
				case "wrong digest":
					r.CommandDigest = strings.Repeat("d", 64)
				case "absent provenance":
					r.CommandDigest, r.WriterEpoch = "", 0
				case "wrong writer":
					r.WriterEpoch = 13
				case "future replay generation":
					r.Replayed, r.WriterEpoch = true, 15
				case "durable prior generation replay":
					r.Replayed, r.WriterEpoch = true, 13
				case "lost reply exact replay":
					r.Replayed = true
				case "unexpected cash":
					r.RevenueRaw = 1
				}
				w.Header().Set("Content-Type", "application/json")
				x, _ := json.Marshal(r)
				switch name {
				case "extra reply branch":
					_, _ = w.Write([]byte(`{"outcome":"","receipt":` + string(x) + "}"))
				case "duplicate keys":
					_, _ = w.Write([]byte(`{"receipt":` + string(x) + `,"receipt":` + string(x) + "}"))
				default:
					_, _ = w.Write([]byte(`{"receipt":` + string(x) + "}"))
				}
			})
			r, e := a.Admit(context.Background(), lease, g, "gate-approval-42", fixture.Buyer.ClientID, reserve)
			switch name {
			case "accepted", "durable prior generation replay", "lost reply exact replay":
				if e != nil || r.CommandDigest != ownedDigest(exact) || r.Replayed != (name != "accepted") ||
					(name == "durable prior generation replay" && r.WriterEpoch != 13) ||
					(name == "lost reply exact replay" && calls.Load() != 2) {
					t.Fatal("valid receipt from pinned wallet did not verify", r, e)
				}
			default:
				if !errors.Is(e, ErrUnknown) || r.Version != 0 || calls.Load() != 2 {
					t.Fatal("unproved owned admission was treated as committed/uncommitted", r, e)
				}
			}
		})
	}
}

func TestPrivateOwnedAuthoritySealsAndPreparesWithSeparateReleaseEpoch(t *testing.T) {
	reserve, fixture := fixtureOwnedTerms()
	raw, _ := json.Marshal(fixture)
	hash := ownedDigest(raw)
	var hits atomic.Int32
	a, lease, ticket := testOwnedClient(t, func(w http.ResponseWriter, req *http.Request) {
		hits.Add(1)
		var in ownedRequest
		if req.URL.Path != OwnedAuthorityPath || req.Header.Get(GatewayTicketHeader) != "" ||
			req.Header.Get(WriterEpochHeader) != "14" || json.NewDecoder(req.Body).Decode(&in) != nil {
			t.Error("exact private ownership scope not used")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch in.Operation {
		case "seal":
			if in.OrderID != reserve.OrderID || in.Account != reserve.UserID || in.ClientID != fixture.Buyer.ClientID || in.Version != 2 {
				t.Error("exact owned order and version weren't sealed")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"orderId": in.OrderID, "version": in.Version, "outcome": "RESTING"})
		case "prepare":
			if string(in.Payload) != string(raw) || !strings.Contains(string(raw), `"Epoch":11`) {
				t.Error("approved release epoch did not remain separate from header writer 14")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"preparation": map[string]any{"effectId": fixture.effectID(),
				"evidenceId": "own-fill-" + hash, "candidateDigest": hash, "replayed": false}})
		}
	})
	ctx := context.Background()
	if seal, e := a.Seal(ctx, lease, reserve.UserID, fixture.Buyer.ClientID, 2); e != nil || seal.Version != 2 || seal.Outcome != "RESTING" {
		t.Fatal("exact owned seal failed", seal, e)
	}
	if proof, e := a.PrepareOpening(ctx, lease, fixture); e != nil || proof.CandidateDigest != hash || proof.EffectID != fixture.effectID() {
		t.Fatal("exact canonical candidate failed", proof, e)
	}
	wrong := fixture
	wrong.Scope.ReleaseEpoch = 14
	if _, e := a.PrepareOpening(ctx, lease, wrong); !errors.Is(e, ErrInvalid) {
		t.Fatal("writer generation substituted for release approval", e)
	}
	wrong = fixture
	wrong.QtyRaw -= 1
	if _, e := a.PrepareOpening(ctx, lease, wrong); !errors.Is(e, ErrInvalid) {
		t.Fatal("arbitrary quantity accepted", e)
	}
	wrong = fixture
	wrong.Buyer.Account = "another-account"
	if _, e := a.PrepareOpening(ctx, lease, wrong); !errors.Is(e, ErrInvalid) {
		t.Fatal("mismatched endogenous order identity accepted", e)
	}
	reserve.UserID = "not-approved"
	if _, e := a.Admit(ctx, lease, ticket, "gate-approval-42", fixture.Buyer.ClientID, reserve); !errors.Is(e, ErrInvalid) ||
		hits.Load() != 2 {
		t.Fatal("substituted owned account reached network", e)
	}
}

func TestPrivateOwnedOpeningConfirmationRejectsChangedCommitLineage(t *testing.T) {
	const ck = "approved-live-checkpoint"
	effect := "book-" + strings.Repeat("a", 64)
	digest := strings.Repeat("b", 64)
	for _, kind := range []string{"exact", "older writer", "wrong digest", "wrong effect", "wrong checkpoint", "absent"} {
		t.Run(kind, func(t *testing.T) {
			client, l, _ := testOwnedClient(t, func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				want := "{\"operation\":\"confirmOpening\",\"symbol\":\"BTC-BI2XUSD\",\"checkpointRef\":\"" + ck + "\",\"effectId\":\"" + effect + "\"}"
				if string(b) != want || r.URL.Path != OwnedAuthorityPath || r.Header.Get(GatewayTicketHeader) != "" || r.Header.Get(WriterEpochHeader) == "" {
					t.Error("unexpected custody confirmation scope")
					w.WriteHeader(403)
					return
				}
				q := OwnedOpeningConfirmation{CheckpointRef: ck, EffectID: effect, CandidateDigest: digest,
					EvidenceID: "own-fill-" + digest, TradeID: "fixture-original-trade", WriterGeneration: 14}
				switch kind {
				case "older writer":
					q.WriterGeneration--
				case "wrong digest":
					q.CandidateDigest = strings.Repeat("c", 64)
				case "wrong effect":
					q.EffectID = "book-" + strings.Repeat("c", 64)
				case "wrong checkpoint":
					q.CheckpointRef = "unrelated-checkpoint"
				case "absent":
					w.WriteHeader(409)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"openingConfirmation": q})
			})
			q, e := client.ConfirmOpening(t.Context(), l, ck, effect)
			if kind == "exact" {
				if e != nil || q.TradeID != "fixture-original-trade" || q.WriterGeneration != 14 {
					t.Fatal("exact committed fill unconfirmed", e)
				}
			} else if e == nil {
				t.Fatal("unproved fill confirmation accepted", q)
			}
		})
	}
}
