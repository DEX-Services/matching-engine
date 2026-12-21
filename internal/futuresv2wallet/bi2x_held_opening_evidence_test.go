package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestBI2XOpeningEvidenceDedicatedMutualTLSIsReadOnly(t *testing.T) {
	const peer = "spiffe://fixture.local/held-opening-evidence-reader"
	const rel = "fixture-held-release"
	token := strings.Repeat("fR_-", 10)
	r := BI2XHeldOpeningEvidenceRequest{Symbol: BI2XHeldSymbol, ReleaseRef: rel, ReleaseEpoch: 11, WriterGeneration: 15,
		CheckpointRef: "fixture-checkpoint", CheckpointSequence: 2, SnapshotDigest: strings.Repeat("8", 64), Account: "fixture-owner",
		ClientID: "fixture-client-id", IntentID: "fixture-exact-intent", Side: "LONG", PriceRaw: 800000000, QtyRaw: 100000000,
		Leverage: 50, MarkDigest: strings.Repeat("9", 64)}
	r.OrderID = ownedOrderID(r.Symbol, r.ReleaseRef, r.Account, r.ClientID)
	r.CandidateDigest = r.Digest()
	for _, tc := range []struct {
		name                 string
		confirm, wantSuccess bool
	}{
		{"ready", false, true},
		{"committed", true, true},
		{"premature-confirm", true, false},
		{"missing-route", false, false},
		{"pending", false, false},
		{"changed-order", true, false},
		{"nonzero-fill", true, false},
		{"missing-explicit-field", true, false},
		{"wrong-SPKI", false, false},
		{"wrong-market", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			visits := atomic.Int32{}
			server, cfg := mtlsFixture(t, peer, func(w http.ResponseWriter, req *http.Request) {
				visits.Add(1)
				body, _ := io.ReadAll(req.Body)
				want, _ := json.Marshal(r)
				path := BI2XHeldOpeningInspectPath
				if tc.confirm {
					path = BI2XHeldOpeningConfirmPath
				}
				if req.Method != "POST" || req.URL.Path != path || !bytes.Equal(body, want) ||
					req.TLS == nil || len(req.TLS.VerifiedChains) == 0 || req.TLS.PeerCertificates[0].URIs[0].String() != peer ||
					req.Header.Get(WriterOwnerHeader) != fixtureWriter || req.Header.Get(WriterEpochHeader) != "15" ||
					req.Header.Get(WriterTokenHeader) != token || req.Header.Get(GatewayTicketHeader) != "" {
					t.Error("scope or mTLS wire crossed opening evidence boundary")
					w.WriteHeader(400)
					return
				}
				if tc.name == "missing-route" {
					w.WriteHeader(404)
					return
				}
				reply := BI2XHeldOpeningEvidence{State: "ready", Request: r}
				if tc.confirm && tc.name != "premature-confirm" {
					reply.State, reply.OrderVersion, reply.PlacementDigest = "committed", 1, strings.Repeat("7", 64)
				}
				switch tc.name {
				case "pending":
					reply.State = "pending"
				case "changed-order":
					reply.Request.QtyRaw++
				case "nonzero-fill":
					reply.FilledRaw = 1
				}
				w.Header().Set("Content-Type", "application/json")
				raw, _ := json.Marshal(reply)
				if tc.name == "missing-explicit-field" {
					raw = bytes.Replace(raw, []byte(",\"filledRaw\":0"), nil, 1)
				}
				_, _ = w.Write(raw)
			})
			cfg.Symbol = BI2XHeldSymbol
			spki := ownedDigest(server.Certificate().RawSubjectPublicKeyInfo)
			probe := r
			if tc.name == "wrong-SPKI" {
				spki = strings.Repeat("a", 64)
			}
			if tc.name == "wrong-market" {
				probe.Symbol = ordinarySymbol
				probe.CandidateDigest = probe.Digest()
			}
			c, e := NewBI2XHeldOpeningEvidenceClient(cfg, spki, rel, 11, 15, token, ownedDigest([]byte(token)))
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			if !c.Matches(rel, fixtureWriter, 11, 15, "spiffe://fixture.local/recovery-reader") ||
				c.Matches(rel, fixtureWriter, 11, 15, peer) {
				t.Fatal("dedicated opening read role not distinct from recovery")
			}
			var got BI2XHeldOpeningEvidence
			if tc.confirm {
				got, e = c.Confirm(t.Context(), probe)
			} else {
				got, e = c.Inspect(t.Context(), probe)
			}
			if (e == nil) != tc.wantSuccess || (!tc.wantSuccess && got != (BI2XHeldOpeningEvidence{})) {
				t.Fatal("unexpected opening-evidence verdict", got.State, e)
			}
			if (tc.name == "wrong-SPKI" || tc.name == "wrong-market") && visits.Load() != 0 {
				t.Fatal("unauthorized client made an application request")
			}
		})
	}
}
