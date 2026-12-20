package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/segmentio/kafka-go"
)

func testKafkaProofFixture(t *testing.T) (IsolatedKafkaTarget, PublicationJournalEvent) {
	t.Helper()
	s, archive, stream := journalFixture(t)
	c := &PublicationJournalClient{stream: stream, destination: journalFixtureDestination}
	e, err := c.RestoreEvent(s, archive)
	if err != nil {
		t.Fatal(err)
	}
	return IsolatedKafkaTarget{Address: "127.0.0.1:19667", ClusterID: strings.Repeat("a", 22),
		Topic: "bitdx-v2-isolated-abcdef0000000000", Destination: journalFixtureDestination, Stream: stream}, e
}

func TestIsolatedKafkaPublicationCannotTargetLiveNetworkOrLegacyTopic(t *testing.T) {
	target, event := testKafkaProofFixture(t)
	if !target.eligible(event) {
		t.Fatal("exact fixture unexpectedly unauthorized")
	}
	for _, bad := range []struct {
		name string
		edit func(*IsolatedKafkaTarget)
	}{
		{"peer address", func(t *IsolatedKafkaTarget) { t.Address = "192.0.2.1:19667" }},
		{"DNS hostname", func(t *IsolatedKafkaTarget) { t.Address = "localhost:19667" }},
		{"legacy topic", func(t *IsolatedKafkaTarget) { t.Topic = "matching-engine.events" }},
		{"unscoped topic", func(t *IsolatedKafkaTarget) { t.Topic = "anything" }},
		{"BI2X", func(t *IsolatedKafkaTarget) { t.Stream.Symbol = "BI2X-BI2XUSD" }},
		{"different recipient", func(t *IsolatedKafkaTarget) { t.Destination = "other-destination" }},
		{"different release", func(t *IsolatedKafkaTarget) { t.Stream.ReleaseEpoch++ }},
	} {
		t.Run(bad.name, func(t *testing.T) {
			next := target
			bad.edit(&next)
			if next.eligible(event) {
				t.Fatal("mismatched publish authority accepted")
			}
		})
	}
}

func TestKafkaRecipientProofBindsExactBytesHeaderReceiptAndApprovedSigner(t *testing.T) {
	target, event := testKafkaProofFixture(t)
	key, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	ev := KafkaDestinationEvidence{Version: 1, Stream: target.Stream, Destination: target.Destination, EffectID: event.archive.EffectID,
		EventDigest: event.archive.EventHash, DispatchNo: event.archive.DispatchNo, Verifier: "separate-verifier",
		Location: KafkaPublicationLocator{ClusterID: target.ClusterID, Topic: target.Topic, Partition: 0, Offset: 21}}
	sign := func(ev KafkaDestinationEvidence) SignedKafkaDestinationEvidence {
		return SignedKafkaDestinationEvidence{ev, ed25519.Sign(private, kafkaEvidenceBytes(ev))}
	}
	if a, e := VerifyKafkaDestinationAttestation(target, event, sign(ev), ev.Verifier, key); e != nil || !validRecoveryDigest(a.AttestationDigest) {
		t.Fatal("fixture receipt did not verify", e)
	}
	for _, field := range []string{"bad topic", "different effect", "bad event hash", "wrong recipient", "different verifier", "wrong dispatch", "wrong signature"} {
		t.Run(field, func(t *testing.T) {
			trial := ev
			switch field {
			case "bad topic":
				trial.Location.Topic += "a"
			case "different effect":
				trial.EffectID = "book-" + strings.Repeat("b", 64)
			case "bad event hash":
				trial.EventDigest = strings.Repeat("c", 64)
			case "wrong recipient":
				trial.Destination = "not-approved"
			case "different verifier":
				trial.Verifier = "another-verifier"
			case "wrong dispatch":
				trial.DispatchNo++
			}
			signed := sign(trial)
			if field == "wrong signature" {
				signed.Signature[0] ^= 1
			}
			if _, e := VerifyKafkaDestinationAttestation(target, event, signed, ev.Verifier, key); !errors.Is(e, ErrAuthority) {
				t.Fatal("nonmatching evidence could be imported", e)
			}
		})
	}
	for _, field := range []string{"exact", "changed key", "changed value", "changed header", "duplicate header"} {
		t.Run(field, func(t *testing.T) {
			k, payload, h := []byte(event.archive.EffectID), bytes.Clone(event.archive.Exact), kafkaPublicationHeaders(event)
			switch field {
			case "changed key":
				k[0] ^= 1
			case "changed value":
				payload[0] ^= 1
			case "changed header":
				h[0].Value = []byte("other")
			case "duplicate header":
				h = append(h, h[0])
			}
			r := kafka.Record{Key: kafka.NewBytes(k), Value: kafka.NewBytes(payload), Headers: h}
			if exactKafkaRecord(event, &r) != (field == "exact") {
				t.Fatal("wrong bytes/header/record accepted")
			}
		})
	}
}
