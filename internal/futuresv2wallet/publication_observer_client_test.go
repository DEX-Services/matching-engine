package futuresv2wallet

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPinnedDestinationClientRequiresDurableIndependentProof(t *testing.T) {
	s, a, stream := journalFixture(t)
	j := &PublicationJournalClient{stream: stream, destination: journalFixtureDestination}
	event, err := j.RestoreEvent(s, a)
	if err != nil {
		t.Fatal(err)
	}
	target := SecureKafkaTarget{Bootstrap: "broker.example.net:9093", Brokers: []string{"broker.example.net:9093"}, ClusterID: strings.Repeat("x", 22),
		Topic: "bitdx-v2-execution-btc", Destination: journalFixtureDestination, MinInSync: 1, Stream: stream}
	newOffset := KafkaPublicationLocator{target.ClusterID, target.Topic, 0, 5}
	priorOffset := KafkaPublicationLocator{target.ClusterID, target.Topic, 0, 3}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, wrong, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"exact durable replay", "forged", "changed effect", "wrong topic", "redirect", "enqueue only", "duplicate keys"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			_, tlsConfig := mtlsFixture(t, writerFixtureURI, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				var q KafkaDestinationReceiptQuery
				if r.Method != http.MethodPost || r.URL.Path != KafkaDestinationReceiptPath || json.NewDecoder(r.Body).Decode(&q) != nil ||
					q != (KafkaDestinationReceiptQuery{stream, journalFixtureDestination, a.EffectID, a.EventHash, a.DispatchNo, newOffset}) ||
					r.Header.Get(WriterTokenHeader) != "" || r.Header.Get(PublisherTokenHeader) != "" {
					t.Error("receipt lookup is not scoped")
					http.Error(w, "no", 403)
					return
				}
				x := KafkaDestinationEvidence{Version: 1, Stream: stream, Destination: journalFixtureDestination, EffectID: a.EffectID,
					EventDigest: a.EventHash, DispatchNo: a.DispatchNo, Location: priorOffset, Verifier: "independent-fixture-verifier"}
				sign := key
				switch mode {
				case "forged":
					sign = wrong
				case "changed effect":
					x.EffectID += "other"
				case "wrong topic":
					x.Location.Topic = "other-topic"
				case "redirect":
					http.Redirect(w, r, "/internal/should-not-follow", http.StatusTemporaryRedirect)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if mode == "enqueue only" {
					_, _ = w.Write([]byte(`{"offset":5}`))
					return
				}
				if mode == "duplicate keys" {
					_, _ = w.Write([]byte(`{"Evidence":{},"evidence":{},"Signature":[]}`))
					return
				}
				_ = json.NewEncoder(w).Encode(SignedKafkaDestinationEvidence{x, ed25519.Sign(sign, kafkaEvidenceBytes(x))})
			})
			remote, e := NewKafkaDestinationClient(KafkaDestinationClientConfig{Origin: tlsConfig.Origin, ServerName: tlsConfig.ServerName,
				ObserverURI: tlsConfig.WalletURI, PublisherURI: tlsConfig.WriterURI, ServerCAPEM: tlsConfig.ServerCAPEM,
				PublisherCertPEM: tlsConfig.WriterCertPEM, PublisherKeyPEM: tlsConfig.WriterKeyPEM, Target: target,
				Verifier: "independent-fixture-verifier", VerifierKey: pub})
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(remote.Close)
			got, e := remote.Observe(t.Context(), event, newOffset)
			if mode == "exact durable replay" {
				if e != nil || got.Evidence.Location != priorOffset {
					t.Fatal("failed immutable prior import", e)
				}
			} else if !errors.Is(e, ErrAuthority) && !errors.Is(e, ErrPublicationUnknown) {
				t.Fatal("unproved destination accepted", e)
			}
			if calls.Load() != 1 {
				t.Fatal("unexpected repeat/redirect", calls.Load())
			}
		})
	}
}

func signedClosingFixture(t *testing.T) (RecoverySnapshot, PublicationJournalClient, publicationJournalWireEvent) {
	t.Helper()
	p, m, view, key, now := recoveryTestRecord(t)
	effect := "close-" + strings.Repeat("b", 64)
	view.Effects[0].ID, view.Effects[0].Kind, view.Outbox[0].EffectID = effect, "closing", effect
	raw, _ := json.Marshal(view)
	env := makeRecoveryEnvelope(t, &p, m, key, raw)
	snap, e := verifyRecoverySnapshot(env, fixtureLease(t, 6), p, now)
	if e != nil {
		t.Fatal(e)
	}
	stream := snap.publication.stream
	j := &PublicationJournalClient{stream: stream, destination: journalFixtureDestination}
	event := publicationJournalWireEvent{Version: 1, Kind: "owned-closing-receipt", ReleaseRef: stream.ReleaseRef,
		ReleaseEpoch: stream.ReleaseEpoch, Symbol: stream.Symbol, Destination: journalFixtureDestination,
		EffectID: effect, EvidenceID: "approved-close-" + view.Outbox[0].CandidateDigest, TradeID: view.Outbox[0].TradeID,
		CandidateDigest: view.Outbox[0].CandidateDigest, WalletCommandDigest: view.Effects[0].Digest,
		ExecutedAt: now.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"), WalletWriter: "previous-fixture-writer", WalletWriterEpoch: 2}
	return snap, *j, event
}

func TestJournalRestoresCommittedPairedCloseOnlyFromSignedCanonicalOutbox(t *testing.T) {
	snap, j, event := signedClosingFixture(t)
	check := func(w publicationJournalWireEvent, valid bool) {
		t.Helper()
		b, _ := json.Marshal(w)
		r, e := j.RestoreEvent(snap, PublicationJournalArchive{1, w.EffectID, ownedDigest(b), b})
		if valid && (e != nil || r.Reference().Kind != "closing" || !kafkaJournalEventEligible(j.stream, j.destination, r)) {
			t.Fatal("signed close receipt rejected", e)
		}
		if !valid && !errors.Is(e, ErrAuthority) {
			t.Fatal("unapproved journal close admitted", e)
		}
	}
	check(event, true)
	x := event
	x.EvidenceID = "own-fill-" + event.CandidateDigest
	check(x, false)
	x = event
	x.WalletCommandDigest = strings.Repeat("c", 64)
	check(x, false)
	x = event
	x.TradeID = "independent-other-trade"
	check(x, false)
	x = event
	x.Kind = "owned-opening-receipt"
	check(x, false)
}
