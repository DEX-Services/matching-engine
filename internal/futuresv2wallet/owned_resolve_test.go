package futuresv2wallet

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOwnedResolverExactTLSCommandBinding(t *testing.T) {
	opaque := strings.Repeat("r", 43)
	in := OwnedOrderResolveRequest{Symbol: ordinarySymbol, Account: "fixture-owner", ClientID: "fixture-limit", Side: "LONG", LimitPriceRaw: 10_000_000_000, QtyRaw: 100_000_000, Leverage: 10}
	id := ownedOrderID(in.Symbol, "fixture-release", in.Account, in.ClientID)
	var mode atomic.Int64
	_, cfg := mtlsFixture(t, writerFixtureURI, func(w http.ResponseWriter, r *http.Request) {
		var req OwnedOrderResolveRequest
		if r.Method != "POST" || r.URL.Path != OwnedOrderResolvePath || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 ||
			r.Header.Get(WriterOwnerHeader) != fixtureWriter || r.Header.Get(WriterEpochHeader) != "6" ||
			r.Header.Get(GatewayTicketHeader) != opaque || r.Header.Get("Idempotency-Key") != "" ||
			r.Header.Get(WriterTokenHeader) != strings.Repeat("aB_-", 10) || json.NewDecoder(r.Body).Decode(&req) != nil || req != in {
			w.WriteHeader(403)
			return
		}
		cmd := Command{Version: Version, Kind: "reserve", EffectID: "reserve-" + id, Symbol: in.Symbol, UserID: in.Account, OrderID: id, PolicyID: "fixture-risk",
			QtyRaw: in.QtyRaw, LimitPriceRaw: in.LimitPriceRaw, MaxPriceRaw: in.LimitPriceRaw, RiskRaw: 10_000_000, Leverage: in.Leverage, Side: in.Side, TimeInForce: "GTC"}
		if mode.Load() == 1 {
			cmd.QtyRaw++
		}
		raw, _ := json.Marshal(cmd)
		res := ownedOrderResolveReply{in.Symbol, in.Account, in.ClientID, "fixture-release", 11, "fixture-approval", id, raw, ownedDigest(raw), time.Now().UTC().Add(30 * time.Second)}
		if mode.Load() == 2 {
			res.ReleaseEpoch++
		}
		if mode.Load() == 3 {
			res.CommandDigest = strings.Repeat("f", 64)
		}
		if mode.Load() == 4 {
			res.ExpiresAt = time.Now().Add(-time.Second)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(res)
	})
	client, e := NewClient(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	a, e := NewOwnedAuthorityClient(client, "fixture-release", 11)
	if e != nil {
		t.Fatal(e)
	}
	ticket, e := NewOwnedGatewayTicket(opaque)
	if e != nil {
		t.Fatal(e)
	}
	lease := fixtureLease(t, 6)
	if result, e := a.ResolveOpening(t.Context(), lease, ticket, in); e != nil || result.ApprovalID != "fixture-approval" || result.Command.OrderID != id {
		t.Fatal("exact resolver failed", e)
	}
	for i := int64(1); i <= 4; i++ {
		mode.Store(i)
		if _, e := a.ResolveOpening(t.Context(), lease, ticket, in); !errors.Is(e, ErrAuthority) {
			t.Fatalf("bad resolver response %d accepted: %v", i, e)
		}
	}
}
