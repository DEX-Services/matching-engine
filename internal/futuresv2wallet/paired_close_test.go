package futuresv2wallet

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPairedClosePrivateWalletPinsSeparatePathAndCommitIdentity(t *testing.T) {
	approve := []byte(`{"Version":1}`)
	candidate := []byte(`{"TradeID":"fixture-actual-close-trade"}`)
	sig := make([]byte, 64)
	effect := "close-" + ownedDigest([]byte("exact-fixture-pair"))
	execute := Command{Version: Version, Kind: "execute", Symbol: ordinarySymbol, EffectID: effect, EvidenceID: "fixture-close-proof"}
	var state, bad, writes atomic.Int64
	_, cfg := mtlsFixture(t, writerFixtureURI, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.Header.Get(WriterOwnerHeader) != fixtureWriter ||
			r.Header.Get(WriterEpochHeader) != "6" || r.Header.Get(WriterTokenHeader) != strings.Repeat("aB_-", 10) || r.Header.Get(GatewayTicketHeader) != "" {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case PairedClosePreparePath:
			var in PairedCloseProof
			if json.NewDecoder(r.Body).Decode(&in) != nil || in.CandidateDigest != ownedDigest(candidate) || string(in.Approval) != string(approve) || len(in.ApprovalSignature) != 64 {
				w.WriteHeader(409)
				return
			}
			state.Store(1)
			json.NewEncoder(w).Encode(PairedCloseEvidence{effect, execute.EvidenceID, in.CandidateDigest, "fixture-actual-close-trade"})
		case PairedCloseExecutePath:
			var in Command
			if json.NewDecoder(r.Body).Decode(&in) != nil || in != execute || state.Load() != 1 {
				w.WriteHeader(409)
				return
			}
			writes.Add(1)
			state.Store(2)
			b, _ := json.Marshal(execute)
			json.NewEncoder(w).Encode(map[string]any{"commandDigest": ownedDigest(b), "writerEpoch": 6,
				"receipt": map[string]any{"effectId": effect, "kind": "execute", "symbol": ordinarySymbol, "status": "applied", "evidenceId": execute.EvidenceID,
					"version": 1, "replayed": false, "revenueRaw": 0, "unfundedRaw": 0, "recoveredProfitRaw": 0, "treasuryRaw": 0}})
		case PairedCloseConfirmPath:
			var in PairedCloseLookup
			if json.NewDecoder(r.Body).Decode(&in) != nil || in.Symbol != ordinarySymbol || in.EffectID != effect || string(in.Approval) != string(approve) {
				w.WriteHeader(409)
				return
			}
			switch state.Load() {
			case 0:
				json.NewEncoder(w).Encode(PairedCloseCommit{State: "absent", EffectID: effect, WriterGeneration: 6})
			case 1:
				w.WriteHeader(409) // already prepared is not positively absent
			case 2:
				out := PairedCloseCommit{State: "committed", EffectID: effect, EvidenceID: execute.EvidenceID, CandidateDigest: ownedDigest(candidate),
					TradeID: "fixture-actual-close-trade", PriceRaw: 11e9, QtyRaw: 1e8, ExecutedAt: "2026-12-21T08:00:00.123456789Z", WriterGeneration: 6}
				if bad.Load() > 0 {
					out.WriterGeneration++
				}
				json.NewEncoder(w).Encode(out)
			}
		default:
			w.WriteHeader(403) // in particular, no generic /settlement
		}
	})
	client, e := NewClient(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	l := fixtureLease(t, 6)
	q := PairedCloseLookup{ordinarySymbol, effect, approve, sig}
	if r, e := client.LookupPairedClose(t.Context(), l, q); e != nil || r.State != "absent" {
		t.Fatal("independent absent check failed", e)
	}
	if r, e := client.PreparePairedClose(t.Context(), l, PairedCloseProof{candidate, ownedDigest(candidate), approve, sig}); e != nil || r.TradeID != "fixture-actual-close-trade" {
		t.Fatal("canonical close preparation failed", e)
	}
	if _, e := client.LookupPairedClose(t.Context(), l, q); !IsOwnedCancelDenied(e) {
		t.Fatal("pending incorrectly looked absent")
	}
	r, e := client.ExecutePairedClose(t.Context(), l, execute)
	if e != nil || r.EffectID != effect || writes.Load() != 1 {
		t.Fatal("canonical close custody reply invalid", e)
	}
	for i := 0; i < 2; i++ {
		if r, e := client.LookupPairedClose(t.Context(), l, q); e != nil || r.State != "committed" || r.ExecutedAt != "2026-12-21T08:00:00.123456789Z" || writes.Load() != 1 {
			t.Fatal("committed read did not preserve exact original trade without rematching", e)
		}
	}
	bad.Store(1)
	if _, e := client.LookupPairedClose(t.Context(), l, q); !errors.Is(e, ErrUnknown) {
		t.Fatal("incorrect writer generation accepted")
	}
}
