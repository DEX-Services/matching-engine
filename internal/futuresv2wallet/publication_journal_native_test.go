//go:build darwin || linux

package futuresv2wallet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPublicationJournalNativeProbe(t *testing.T) {
	dir := os.Getenv("BITDX_V2_PUBLICATION_AUTHORITY_INTEROP_DIR")
	if dir == "" {
		t.Skip("owned temporary publication journal fixture only")
	}
	st, e := os.Lstat(dir)
	if e != nil || !filepath.IsAbs(dir) || !strings.HasPrefix(filepath.Base(dir), "bitdx-v2-wallet-interop-") ||
		!st.IsDir() || !ownerMode(st, 0700) || string(readInteropFile(t, dir, "marker")) != "BITDX_STANDARD_PUBLICATION_AUTHORITY_INTEROP_V1\n" {
		t.Fatal("not an owned disposable publication fixture")
	}
	var p struct {
		Origin, AuthorityURI, PublisherURI, WalletWriter, WalletToken string
		Token, OldToken, Destination, Phase, ExpectedTrade            string
		PublisherGeneration, WalletGeneration                         int64
		Stream                                                        PublicationStream
		Pin                                                           RecoveryExpectation
		Attestation                                                   DestinationAttestation
	}
	var w recoveryEnvelope
	var kafkaPlan nativeJournalKafkaPlan
	_, kafkaPlanErr := os.Lstat(filepath.Join(dir, "native-kafka-plan.json"))
	useKafka := kafkaPlanErr == nil
	if useKafka {
		nativeJournalKafkaRead(t, dir, "native-kafka-plan.json", &kafkaPlan)
	}
	load := func(name string, target any) {
		t.Helper()
		d := json.NewDecoder(bytes.NewReader(readInteropFile(t, dir, name)))
		d.DisallowUnknownFields()
		if d.Decode(target) != nil || d.Decode(new(any)) != io.EOF {
			t.Fatal("invalid native fixture config", name)
		}
	}
	load("publication-authority-probe.json", &p)
	load("wallet-recovery-signed.json", &w)
	u, e := url.Parse(p.Origin)
	if e != nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" || u.Port() == "" ||
		!strings.HasPrefix(p.AuthorityURI, "spiffe://fixture.local/") || !strings.HasPrefix(p.PublisherURI, "spiffe://fixture.local/") ||
		p.Stream.Symbol != "BTC-BI2XUSD" || p.Stream.ReleaseEpoch != 11 {
		t.Fatal("not the exact isolated loopback publication contract or identity")
	}
	walletLease, e := NewLease(p.Stream.Symbol, p.WalletWriter, p.WalletGeneration, p.WalletToken)
	if e != nil {
		t.Fatal(e)
	}
	s, e := verifyRecoverySnapshot(w, walletLease, p.Pin, time.Now().UTC())
	if e != nil || s.publication == nil || len(s.publication.refs) != 1 ||
		!recoveryID.MatchString(p.ExpectedTrade) || s.publication.refs[0].TradeID != p.ExpectedTrade {
		t.Fatal("expected the exact independently signed committed native wallet reference", e)
	}
	makeClient := func(dest string) (*PublicationJournalClient, PublicationJournalLease) {
		t.Helper()
		c, e := NewPublicationJournalClient(PublicationJournalConfig{Origin: p.Origin, ServerName: "127.0.0.1", AuthorityURI: p.AuthorityURI,
			PublisherURI: p.PublisherURI, Stream: p.Stream, Destination: dest, ServerCAPEM: readInteropFile(t, dir, "wallet-ca.pem"),
			PublisherCertPEM: readInteropFile(t, dir, "publisher-cert.pem"), PublisherKeyPEM: readInteropFile(t, dir, "publisher-key.pem")})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(c.Close)
		l, e := NewPublicationJournalLease(p.Stream, dest, p.PublisherURI, p.PublisherGeneration, p.Token)
		if e != nil {
			t.Fatal(e)
		}
		return c, l
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, l := makeClient(p.Destination)
	if p.Phase == "before-attestation" {
		head, e := c.ReadHead(ctx, l, s, 0)
		if e != nil || head.Cursor != 0 || head.Event == nil || head.Event.Reference() != s.publication.refs[0] {
			t.Fatal("journal did not deliver exactly the signed matched wallet event reference", e)
		}
		if _, e = c.Acknowledge(ctx, l, *head.Event, p.Attestation); !errors.Is(e, ErrAuthority) {
			t.Fatal("journal accepted acknowledgement before independent destination evidence existed", e)
		}
		alt, altLease := makeClient("fixture-not-the-approved-recipient")
		if _, e = alt.ReadHead(ctx, altLease, s, 0); !errors.Is(e, ErrAuthority) {
			t.Fatal("another recipient saw the approved stream cursor or bytes", e)
		}
		exact, e := json.Marshal(head.Event.Archive())
		if e != nil {
			t.Fatal(e)
		}
		f, e := os.OpenFile(filepath.Join(dir, "durable-event.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			t.Fatal(e)
		}
		_, e = f.Write(exact)
		if errors.Join(e, f.Sync(), f.Close()) != nil {
			t.Fatal("exact archived synthetic event not durable")
		}
		if useKafka {
			producer, x := NewIsolatedKafkaPublicationProducer(kafkaPlan.Target, "isolated-canonical-journal-producer")
			if x != nil {
				t.Fatal(x)
			}
			defer producer.Close()
			locator, x := producer.Produce(ctx, *head.Event)
			if x != nil || locator.Offset != 0 {
				t.Fatalf("real Kafka did not acknowledge the canonical journal event: %+v %v", locator, x)
			}
			nativeJournalKafkaWrite(t, dir, "native-kafka-locator.json", locator)
			t.Log("one exact canonical wallet journal event published to the independently pinned, actual loopback Kafka topic")
		}
		t.Log("published-reference journal exposed one signed canonical effect to the pinned recipient; no attestation meant no acknowledgement")
		return
	}
	if p.Phase == "withdrawn" {
		if head, e := c.ReadHead(ctx, l, s, 1); !errors.Is(e, ErrPublicationUnknown) || head.Event != nil {
			t.Fatal("withdrawn native publication SQL role exposed a cursor/event", e)
		}
		return
	}
	var saved PublicationJournalArchive
	load("durable-event.json", &saved)
	event, e := c.RestoreEvent(s, saved)
	if e != nil {
		t.Fatal(e)
	}
	if p.Phase == "observe-real-kafka" || p.Phase == "verify-real-kafka-receipt" {
		if !useKafka {
			t.Fatal("actual Kafka plan required")
		}
		if p.Phase == "observe-real-kafka" {
			nativeJournalKafkaObserve(t, ctx, dir, kafkaPlan, event)
		} else {
			nativeJournalKafkaVerify(t, dir, kafkaPlan, event)
		}
		return
	}
	if p.Phase == "withhold-committed-ack" {
		if result, e := c.Acknowledge(ctx, l, event, p.Attestation); !errors.Is(e, ErrPublicationUnknown) || result.DispatchNo != 0 {
			t.Fatal("transport accepted an unobserved acknowledgement as a verified result", e)
		}
		t.Log("post-commit acknowledgement deliberately withheld; exact event/attestation preserved for restart")
		return
	}
	if p.Phase != "successor" {
		t.Fatal("unexpected native phase")
	}
	old, e := NewPublicationJournalLease(p.Stream, p.Destination, p.PublisherURI, p.PublisherGeneration-1, p.OldToken)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = c.Acknowledge(ctx, old, event, p.Attestation); !errors.Is(e, ErrAuthority) {
		t.Fatal("former publisher continued to acknowledge after restart/rotation", e)
	}
	ack, e := c.Acknowledge(ctx, l, event, p.Attestation)
	if e != nil || !ack.Replayed || ack.OriginalGrantEpoch != l.epoch-1 || ack.EventHash != saved.EventHash ||
		ack.DispatchNo != saved.DispatchNo || ack.DestinationReceiptRef != p.Attestation.DestinationReceiptRef {
		t.Fatal("successor did not recover exact original attestation result", ack, e)
	}
	head, e := c.ReadHead(ctx, l, s, 1)
	if e != nil || head.Cursor != 1 || head.Event != nil {
		t.Fatal("already acknowledged effect returned as pending after cold restart", e)
	}
	t.Log("fresh client recovered original grant-4 acknowledgement under grant 5 after PostgreSQL restart; cursor 1, no pending event")
}
