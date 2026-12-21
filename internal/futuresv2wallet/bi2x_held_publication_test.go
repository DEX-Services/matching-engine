package futuresv2wallet

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestHeldBI2XPublicationBindsIndependentCheckpointAndExactReceipts(t *testing.T) {
	pin, m, view, key, now := recoveryTestRecord(t)
	m.Symbol, view.Symbol = BI2XHeldSymbol, BI2XHeldSymbol
	view.Orders = []RecoveryOrder{}
	open := "book-" + strings.Repeat("a", 64)
	closeID := "close-" + strings.Repeat("b", 64)
	view.Effects[0].ID, view.Outbox[0].EffectID = open, open
	view.Effects = append(view.Effects, RecoveryEffect{ID: closeID, Kind: "closing", Digest: strings.Repeat("c", 64)})
	view.Outbox = append(view.Outbox, RecoveryEvent{EffectID: closeID, TradeID: "owned-closed-trade", CandidateDigest: strings.Repeat("d", 64)})
	raw, _ := json.Marshal(view)
	env := makeRecoveryEnvelope(t, &pin, m, key, raw)
	checkpoint := BI2XHeldSignedCheckpoint{env.Sequence, env.Snapshot, env.Manifest, env.Signature}
	operator, operatorPrivate, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	verifier, verifierPrivate, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	target := SecureKafkaTarget{Bootstrap: "broker.fixture.test:9093", Brokers: []string{"broker.fixture.test:9093"}, MinInSync: 1,
		ClusterID: strings.Repeat("x", 22), Topic: bi2xHeldTopicPrefix + "signed", Destination: "bi2x-independent-recipient",
		Stream: PublicationStream{BI2XHeldSymbol, m.ReleaseRef, m.ReleaseEpoch}}
	a := BI2XHeldPublicationApproval{Version: 1, Stream: target.Stream, Destination: target.Destination, RoutingDigest: BI2XHeldPublicationRoutingDigest(target),
		JournalURI: "spiffe://fixture.local/bi2x-journal", ObserverURI: "spiffe://fixture.local/bi2x-observer", PublisherURI: "spiffe://fixture.local/bi2x-publisher",
		JournalSPKI: strings.Repeat("1", 64), ObserverSPKI: strings.Repeat("2", 64), PublisherClientSPKI: strings.Repeat("3", 64),
		Producer: "bi2x-producer", Verifier: "bi2x-verifier", ProducerKafkaURI: "spiffe://fixture.local/bi2x-kafka-producer",
		ObserverKafkaURI: "spiffe://fixture.local/bi2x-kafka-observer", VerifierDigest: ownedDigest(verifier), CheckpointSignerDigest: ownedDigest(pin.Signer),
		CheckpointRef: pin.CheckpointRef, CheckpointSequence: pin.Sequence, SnapshotDigest: pin.SnapshotSHA256, WalletWriter: m.Writer,
		WalletGeneration: m.Generation, PublisherEpoch: 10, PublisherLeaseDigest: strings.Repeat("4", 64), NotBefore: now.Add(-time.Second).Unix(), Expires: now.Add(time.Minute).Unix()}
	signed := BI2XHeldSignedPublicationApproval{a, ed25519.Sign(operatorPrivate, BI2XHeldPublicationReleaseBytes(a))}
	if !bi2xPublicationApproval(signed, operator, target, now) {
		t.Fatal("exact dedicated policy rejected")
	}
	if target.valid() || validPublicationStream(target.Stream) {
		t.Fatal("dedicated BI2X leaked into standard constructors")
	}
	if c, e := NewPublicationJournalClient(PublicationJournalConfig{Stream: target.Stream, Destination: target.Destination}); e == nil || c != nil {
		t.Fatal("stock journal accepted dedicated BI2X stream")
	}
	if _, e = NewPublicationJournalLease(target.Stream, target.Destination, a.PublisherURI, 10, "fixture-publisher-grant-token-00012"); !errors.Is(e, ErrAuthority) {
		t.Fatal("stock publisher lease could be constructed for BI2X")
	}
	bad := signed
	bad.Approval.ObserverURI = bad.Approval.PublisherURI
	bad.Signature = ed25519.Sign(operatorPrivate, BI2XHeldPublicationReleaseBytes(bad.Approval))
	if bi2xPublicationApproval(bad, operator, target, now) {
		t.Fatal("correctly signed but non-independent observer accepted")
	}
	switched := target
	switched.Topic = "bitdx-v2-execution-stock"
	if bi2xPublicationApproval(signed, operator, switched, now) {
		t.Fatal("foreign topic accepted")
	}
	wrongPin := pin
	wrongPin.Sequence++
	if _, e = verifyBI2XHeldPublicationCheckpoint(a, wrongPin, checkpoint); !errors.Is(e, ErrAuthority) {
		t.Fatal("newer but unpinned checkpoint")
	}
	r, e := verifyBI2XHeldPublicationCheckpoint(a, pin, checkpoint)
	if e != nil || len(r.Outbox) != 2 {
		t.Fatal("exact BI2X signed checkpoint or opening/closing proof failed", e)
	}
	if _, e = narrowBI2XSnapshot(r, false, false); !errors.Is(e, ErrAuthority) {
		t.Fatal("opening-only mirror acquired close provenance")
	}
	j := PublicationJournalClient{stream: target.Stream, destination: target.Destination}
	for i, ev := range r.Outbox {
		kind, prefix := "owned-opening-receipt", "own-fill-"
		if i == 1 {
			kind, prefix = "owned-closing-receipt", "approved-close-"
		}
		wire := publicationJournalWireEvent{Version: 1, Kind: kind, ReleaseRef: m.ReleaseRef, ReleaseEpoch: m.ReleaseEpoch, Symbol: BI2XHeldSymbol,
			Destination: target.Destination, EffectID: ev.EffectID, EvidenceID: prefix + ev.CandidateDigest, TradeID: ev.TradeID,
			CandidateDigest: ev.CandidateDigest, WalletCommandDigest: r.Effects[i].Digest, ExecutedAt: now.UTC().Format(time.RFC3339Nano),
			WalletWriter: m.Writer, WalletWriterEpoch: m.Generation}
		bits, _ := json.Marshal(wire)
		evArchive := PublicationJournalArchive{int64(i + 1), ev.EffectID, ownedDigest(bits), bits}
		event, e := j.RestoreEvent(r, evArchive)
		if e != nil {
			t.Fatal(e)
		}
		rec := KafkaDestinationEvidence{Version: 1, Stream: a.Stream, Destination: a.Destination, EffectID: ev.EffectID, EventDigest: evArchive.EventHash,
			DispatchNo: evArchive.DispatchNo, Location: KafkaPublicationLocator{target.ClusterID, target.Topic, 0, int64(i)}, Verifier: a.Verifier}
		sig := SignedKafkaDestinationEvidence{rec, ed25519.Sign(verifierPrivate, kafkaEvidenceBytes(rec))}
		if _, e = verifyBI2XHeldKafkaReceipt(target, event, sig, a.Verifier, verifier); e != nil {
			t.Fatal("exact held BI2X receiver rejected", e)
		}
		if _, e = VerifySecureKafkaDestinationAttestation(target, event, sig, a.Verifier, verifier); !errors.Is(e, ErrAuthority) {
			t.Fatal("stock Kafka verifier accepted BI2X")
		}
		if _, e = verifyBI2XHeldKafkaReceipt(target, event, sig, a.Verifier, operator); !errors.Is(e, ErrAuthority) {
			t.Fatal("operator could stand in for independent receiver")
		}
		c := (*BI2XHeldPublication)(nil)
		if _, _, e = c.Step(context.Background()); !errors.Is(e, ErrAuthority) {
			t.Fatal("unprovisioned path executed")
		}
	}
}
