package futuresv2wallet

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const journalFixtureDestination = "signed-recipient-42"

func journalFixture(t *testing.T) (RecoverySnapshot, PublicationJournalArchive, PublicationStream) {
	t.Helper()
	p, m, s, key, now := recoveryTestRecord(t)
	effect := "book-" + strings.Repeat("a", 64)
	s.Effects[0].ID, s.Outbox[0].EffectID = effect, effect
	raw, _ := json.Marshal(s)
	env := makeRecoveryEnvelope(t, &p, m, key, raw)
	snap, e := verifyRecoverySnapshot(env, fixtureLease(t, 6), p, now)
	if e != nil {
		t.Fatal(e)
	}
	stream := snap.publication.stream
	wire, _ := json.Marshal(publicationJournalWireEvent{Version: 1, Kind: "owned-opening-receipt",
		ReleaseRef: stream.ReleaseRef, ReleaseEpoch: stream.ReleaseEpoch, Symbol: stream.Symbol, Destination: journalFixtureDestination,
		EffectID: effect, EvidenceID: "own-fill-" + s.Outbox[0].CandidateDigest, TradeID: s.Outbox[0].TradeID,
		CandidateDigest: s.Outbox[0].CandidateDigest, WalletCommandDigest: s.Effects[0].Digest, ExecutedAt: now.Format(time.RFC3339Nano),
		WalletWriter: "previous-wallet-writer", WalletWriterEpoch: 2})
	return snap, PublicationJournalArchive{DispatchNo: 1, EffectID: effect, EventHash: ownedDigest(wire), Exact: wire}, stream
}

func journalTestClient(t *testing.T, stream PublicationStream, handler http.HandlerFunc) (*PublicationJournalClient, PublicationJournalLease) {
	t.Helper()
	_, cfg := mtlsFixture(t, writerFixtureURI, handler)
	c, e := NewPublicationJournalClient(PublicationJournalConfig{Origin: cfg.Origin, ServerName: cfg.ServerName, AuthorityURI: cfg.WalletURI,
		PublisherURI: cfg.WriterURI, ServerCAPEM: cfg.ServerCAPEM, PublisherCertPEM: cfg.WriterCertPEM, PublisherKeyPEM: cfg.WriterKeyPEM,
		Stream: stream, Destination: journalFixtureDestination})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(c.Close)
	l, e := NewPublicationJournalLease(stream, journalFixtureDestination, cfg.WriterURI, 12, "fixture-publisher-grant-token-00012")
	if e != nil {
		t.Fatal(e)
	}
	return c, l
}

func TestPublicationJournalVerifiesExactSignedCommittedReferenceAndDestination(t *testing.T) {
	for _, name := range []string{"exact", "wrong destination reply", "wrong destination in event", "changed digest", "wrong source command",
		"unsourced trade", "unsupported close", "duplicate JSON", "cursor rewind", "cursor skipped position", "forged signed snapshot", "wrong local grant"} {
		t.Run(name, func(t *testing.T) {
			snap, a, stream := journalFixture(t)
			var calls atomic.Int32
			c, l := journalTestClient(t, stream, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				request, _ := io.ReadAll(r.Body)
				if r.URL.Path != PublicationJournalPath || string(request) != `{"operation":"read","symbol":"BTC-BI2XUSD"}` ||
					r.Header.Get(PublisherEpochHeader) != "12" || r.Header.Get(PublisherTokenHeader) == "" ||
					r.Header.Get(WriterOwnerHeader) != "" || r.Header.Get(WriterTokenHeader) != "" || r.Header.Get(GatewayTicketHeader) != "" {
					t.Error("mixed settlement/gateway and publisher identities")
					w.WriteHeader(403)
					return
				}
				var event publicationJournalWireEvent
				if json.Unmarshal(a.Exact, &event) != nil {
					t.Error("fixture format")
					return
				}
				got := map[string]any{"cursor": 0, "destination": journalFixtureDestination, "dispatchNo": 1,
					"effectId": a.EffectID, "eventHex": hex.EncodeToString(a.Exact), "eventDigest": a.EventHash}
				switch name {
				case "wrong destination reply":
					got["destination"] = "other"
				case "wrong destination in event":
					event.Destination = "other"
				case "wrong source command":
					event.WalletCommandDigest = strings.Repeat("b", 64)
				case "unsourced trade":
					event.TradeID = "other-trade"
				case "unsupported close":
					event.Kind = "owned-close-receipt"
				case "cursor skipped position":
					got["dispatchNo"] = 2
				}
				if name == "wrong destination in event" || name == "wrong source command" || name == "unsourced trade" || name == "unsupported close" {
					exact, _ := json.Marshal(event)
					got["eventHex"], got["eventDigest"] = hex.EncodeToString(exact), ownedDigest(exact)
				}
				if name == "changed digest" {
					got["eventDigest"] = strings.Repeat("b", 64)
				}
				w.Header().Set("Content-Type", "application/json")
				b, _ := json.Marshal(got)
				if name == "duplicate JSON" {
					b = append([]byte(`{"cursor":0,`), b[1:]...)
				}
				_, _ = w.Write(b)
			})
			minCursor := int64(0)
			switch name {
			case "cursor rewind":
				minCursor = 1
			case "forged signed snapshot":
				snap.publication = nil
			case "wrong local grant":
				l.destination = "other"
			}
			r, e := c.ReadHead(context.Background(), l, snap, minCursor)
			if name == "exact" {
				if e != nil || r.Event == nil || r.Event.Archive().EventHash != a.EventHash ||
					r.Event.Reference().CommandSHA256 != snap.Effects[0].Digest || r.Cursor != 0 {
					t.Fatal("verified head not returned", e)
				}
				clone := r.Event.Archive()
				clone.Exact[0] = '['
				if _, e := c.RestoreEvent(snap, clone); !errors.Is(e, ErrAuthority) || r.Event.Archive().EventHash != a.EventHash {
					t.Fatal("archived bytes became mutable after verifying event")
				}
			} else if e == nil || r.Event != nil {
				t.Fatal("unverified journal returned an actionable event", e)
			}
			if (name == "forged signed snapshot" || name == "wrong local grant") && calls.Load() != 0 {
				t.Fatal("local authority rejection still sent a request")
			}
		})
	}
}

func TestPublicationJournalAckBindsExternalEvidenceAndOriginalGeneration(t *testing.T) {
	for _, name := range []string{"exact", "successor replay", "no independently installed evidence", "lost acknowledgement", "wrong audited receipt",
		"unknown provenance", "future generation", "absent replay flag"} {
		t.Run(name, func(t *testing.T) {
			s, a, stream := journalFixture(t)
			var hits atomic.Int32
			evidence := DestinationAttestation{"fixture-external-attestation", strings.Repeat("c", 64)}
			c, l := journalTestClient(t, stream, func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				want := publicationJournalRequest{Operation: "ack", Symbol: stream.Symbol, DispatchNo: a.DispatchNo, EffectID: a.EffectID,
					EventDigest: a.EventHash, DestinationReceiptRef: evidence.DestinationReceiptRef, AttestationDigest: evidence.AttestationDigest}
				b, _ := io.ReadAll(r.Body)
				exact, _ := json.Marshal(want)
				if string(b) != string(exact) {
					t.Error("wrong exact external proof reference")
				}
				switch name {
				case "no independently installed evidence":
					w.WriteHeader(409)
					return
				case "lost acknowledgement":
					w.WriteHeader(503)
					return
				}
				response := map[string]any{"dispatchNo": a.DispatchNo, "effectId": a.EffectID, "eventDigest": a.EventHash,
					"status": "attestation-recorded", "destinationReceiptRef": evidence.DestinationReceiptRef, "grantEpoch": 12, "replayed": false}
				switch name {
				case "successor replay":
					response["replayed"], response["grantEpoch"] = true, 10
				case "future generation":
					response["replayed"], response["grantEpoch"] = true, 13
				case "wrong audited receipt":
					response["destinationReceiptRef"] = "wrong"
				case "unknown provenance":
					response["grantEpoch"] = 0
				case "absent replay flag":
					delete(response, "replayed")
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(response)
			})
			event, e := c.RestoreEvent(s, a)
			if e != nil {
				t.Fatal(e)
			}
			r, e := c.Acknowledge(context.Background(), l, event, evidence)
			if hits.Load() != 1 {
				t.Fatal("automatic acknowledgement retry occurred")
			}
			switch name {
			case "exact", "successor replay":
				if e != nil || r.Replayed != (name == "successor replay") || r.EventHash != a.EventHash || r.OriginalGrantEpoch < 1 {
					t.Fatal("original attestation acknowledgement mismatch", e)
				}
			case "no independently installed evidence":
				if !errors.Is(e, ErrAuthority) || r.DispatchNo != 0 {
					t.Fatal("no trusted verifier, acknowledgement must be denied", e)
				}
			default:
				if !errors.Is(e, ErrPublicationUnknown) || r.DispatchNo != 0 {
					t.Fatal("accepted an ambiguous acknowledgement", e)
				}
			}
		})
	}
}
