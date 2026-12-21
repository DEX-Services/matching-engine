package futuresv2wallet

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestOwnedCancelPrivateTLSExactAuditAndAuthoritativeDenial(t *testing.T) {
	in := OwnedCancelRequest{ReleaseRef: "fixture-release", ReleaseEpoch: 11, IntentID: "fixture-independent-cancel", ConsentDigest: ownedDigest([]byte("fixture-consent"))}
	id := ownedOrderID(ordinarySymbol, in.ReleaseRef, "fixture-owner", "fixture-partial")
	scope, _ := json.Marshal([]any{"futures-v2-cancel-v1", in.ReleaseRef, in.ReleaseEpoch, ordinarySymbol, "fixture-owner", id, int64(2), in.IntentID, in.ConsentDigest})
	in.Command = Command{Version: Version, Kind: "cancel", EffectID: "cancel-v2-" + ownedDigest(scope), Symbol: ordinarySymbol, UserID: "fixture-owner", OrderID: id, ExpectedVersion: 2}
	canonical, _ := json.Marshal(in.Command)
	in.CommandDigest = ownedDigest(canonical)
	fresh := OwnedCancelResult{ReleaseRef: in.ReleaseRef, ReleaseEpoch: in.ReleaseEpoch, Account: in.Command.UserID, OrderID: id,
		IntentID: in.IntentID, ConsentDigest: in.ConsentDigest, CommandDigest: in.CommandDigest, WriterGeneration: 6,
		QtyRaw: 2e8, FilledBeforeRaw: 1e8, FilledAfterRaw: 1e8, OpenHoldBeforeRaw: 22e6, OpenHoldAfterRaw: 22e6,
		PositionHoldBeforeRaw: 22e6, PositionHoldAfterRaw: 22e6, WalletTotalBeforeRaw: 8e7, WalletTotalAfterRaw: 8e7}
	var writes, mode atomic.Int64
	_, cfg := mtlsFixture(t, writerFixtureURI, func(w http.ResponseWriter, r *http.Request) {
		var body OwnedCancelRequest
		if r.Method != "POST" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 ||
			r.Header.Get(WriterOwnerHeader) != fixtureWriter || r.Header.Get(WriterEpochHeader) != "6" ||
			r.Header.Get(WriterTokenHeader) != strings.Repeat("aB_-", 10) || r.Header.Get(GatewayTicketHeader) != "" ||
			json.NewDecoder(r.Body).Decode(&body) != nil || body != in {
			w.WriteHeader(403)
			return
		}
		if mode.Load() == 1 {
			w.WriteHeader(409)
			return
		}
		out := fresh
		if r.URL.Path == OwnedCancelExecutePath || writes.Load() > 0 {
			if r.URL.Path == OwnedCancelExecutePath {
				writes.Add(1)
			}
			out.OpenHoldAfterRaw = 0
			out.ReleasedRaw = 22e6
			out.Receipt = Receipt{EffectID: in.Command.EffectID, Kind: "cancel", Symbol: in.Command.Symbol, Status: "applied", Version: 3,
				CommandDigest: in.CommandDigest, WriterEpoch: 6, Replayed: r.URL.Path == OwnedCancelResolvePath}
		}
		if mode.Load() == 2 {
			out.PositionHoldAfterRaw--
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
	})
	client, e := NewClient(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	a, e := NewOwnedAuthorityClient(client, in.ReleaseRef, in.ReleaseEpoch)
	if e != nil {
		t.Fatal(e)
	}
	l := fixtureLease(t, 6)
	if f, end, e := a.ResolveOwnedCancel(t.Context(), l, in); e != nil || end || f.ReleasedRaw != 0 || writes.Load() != 0 {
		t.Fatal("fresh read was not exact and nonmutating", e)
	}
	mode.Store(1)
	if _, _, e := a.ResolveOwnedCancel(t.Context(), l, in); !IsOwnedCancelDenied(e) || writes.Load() != 0 {
		t.Fatal("revoked cancel authority accepted")
	}
	mode.Store(0)
	if f, e := a.ExecuteOwnedCancel(t.Context(), l, in); e != nil || f.Receipt.Replayed || writes.Load() != 1 {
		t.Fatal("exact first commit was not sealed", e)
	}
	if f, end, e := a.ResolveOwnedCancel(t.Context(), l, in); e != nil || !end || !f.Receipt.Replayed || writes.Load() != 1 {
		t.Fatal("terminal read did not return immutable outcome", e)
	}
	mode.Store(2)
	if _, _, e := a.ResolveOwnedCancel(t.Context(), l, in); !errors.Is(e, ErrUnknown) || writes.Load() != 1 {
		t.Fatal("altered position custody evidence accepted")
	}
	bad := in
	bad.Command.ExpectedVersion++
	if _, e := a.ExecuteOwnedCancel(t.Context(), l, bad); !errors.Is(e, ErrAuthority) || writes.Load() != 1 {
		t.Fatal("changed version reached wallet execution")
	}
}
