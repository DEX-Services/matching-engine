package futuresv2wallet

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHeldBI2XObserverWalletSeparatesExactArchiveAndImportedReceipt(t *testing.T) {
	now := time.Now().UTC()
	op, sign, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	receiver, receiverKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	t0 := SecureKafkaTarget{Bootstrap: "broker.fixture.test:9093", Brokers: []string{"broker.fixture.test:9093"}, MinInSync: 1, ClusterID: strings.Repeat("x", 22),
		Topic: bi2xHeldTopicPrefix + "observe", Destination: "bi2x-native-observer-fixture", Stream: PublicationStream{BI2XHeldSymbol, "fixture-held-release", 12}}
	a := BI2XHeldPublicationApproval{Version: 1, Stream: t0.Stream, Destination: t0.Destination, RoutingDigest: BI2XHeldPublicationRoutingDigest(t0), JournalURI: "spiffe://fixture.local/journal",
		ObserverURI: "spiffe://fixture.local/observer", PublisherURI: "spiffe://fixture.local/publisher", JournalSPKI: strings.Repeat("1", 64),
		ObserverSPKI: strings.Repeat("2", 64), PublisherClientSPKI: strings.Repeat("3", 64), Producer: "producer", Verifier: "observer",
		ProducerKafkaURI: "spiffe://fixture.local/kafka/producer", ObserverKafkaURI: "spiffe://fixture.local/kafka/observer",
		VerifierDigest: ownedDigest(receiver), CheckpointSignerDigest: strings.Repeat("4", 64), CheckpointRef: "fixture-wallet-checkpoint", CheckpointSequence: 8,
		SnapshotDigest: strings.Repeat("5", 64), WalletWriter: "fixture-wallet-writer", WalletGeneration: 3, PublisherEpoch: 5, PublisherLeaseDigest: strings.Repeat("6", 64),
		NotBefore: now.Add(-time.Second).Unix(), Expires: now.Add(time.Minute).Unix()}
	policy := BI2XHeldSignedPublicationApproval{a, ed25519.Sign(sign, BI2XHeldPublicationReleaseBytes(a))}
	exact := []byte(`{"fixture":"canonical-archive"}`)
	effect := "close-" + strings.Repeat("7", 64)
	q := KafkaDestinationReceiptQuery{t0.Stream, t0.Destination, effect, ownedDigest(exact), 2, KafkaPublicationLocator{t0.ClusterID, t0.Topic, 0, 11}}
	p := KafkaDestinationEvidence{1, q.Stream, q.Destination, q.EffectID, q.EventDigest, q.DispatchNo, q.Location, a.Verifier}
	sig := SignedKafkaDestinationEvidence{p, ed25519.Sign(receiverKey, kafkaEvidenceBytes(p))}
	var archiveTouches, importTouches atomic.Int32
	var corruptArchive, falseImport atomic.Bool
	naked := func(r *http.Request) bool {
		return r.Method == http.MethodPost && r.Header.Get(PublisherTokenHeader) == "" && r.Header.Get(WriterTokenHeader) == "" && r.Header.Get("Authorization") == "" && r.Header.Get("Cookie") == ""
	}
	as, ac := mtlsFixture(t, "spiffe://fixture.local/wallet/archive", func(w http.ResponseWriter, r *http.Request) {
		archiveTouches.Add(1)
		var input bi2xHeldObserverArchiveInput
		if r.URL.Path != BI2XHeldObserverArchivePath || !naked(r) || json.NewDecoder(r.Body).Decode(&input) != nil ||
			input != (bi2xHeldObserverArchiveInput{a.Stream.Symbol, a.Stream.ReleaseRef, a.Stream.ReleaseEpoch, a.CheckpointRef, a.CheckpointSequence,
				a.SnapshotDigest, a.Destination, t0.ClusterID, t0.Topic, q.DispatchNo, q.EffectID, q.EventDigest}) {
			t.Error("wrong archive request scope")
			http.Error(w, "no", 403)
			return
		}
		bits := exact
		if corruptArchive.Load() {
			bits = []byte(`{"fixture":"other"}`)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(bi2xHeldObserverArchiveReply{q.DispatchNo, q.EffectID, q.EventDigest, hex.EncodeToString(bits)})
	})
	is, ic := mtlsFixture(t, "spiffe://fixture.local/wallet/import", func(w http.ResponseWriter, r *http.Request) {
		importTouches.Add(1)
		var input SignedKafkaDestinationEvidence
		if r.URL.Path != BI2XHeldObserverImportPath || !naked(r) || json.NewDecoder(r.Body).Decode(&input) != nil || input.Evidence != p ||
			!ed25519.Verify(receiver, kafkaEvidenceBytes(input.Evidence), input.Signature) {
			t.Error("wrong independent receipt")
			http.Error(w, "no", 403)
			return
		}
		payload := kafkaEvidenceBytes(input.Evidence)
		ref := "kafka-receipt-" + ownedDigest(payload)
		if falseImport.Load() {
			ref = "bare-broker-ack"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(bi2xHeldObserverImportReply{ref, ownedDigest(append(payload, input.Signature...))})
	})
	pin := func(c Config) string {
		t.Helper()
		cert, e := tls.X509KeyPair(c.WriterCertPEM, c.WriterKeyPEM)
		if e != nil {
			t.Fatal(e)
		}
		return ownedDigest(cert.Leaf.RawSubjectPublicKeyInfo)
	}
	b := BI2XHeldObserverWalletBinding{ownedDigest(BI2XHeldPublicationReleaseBytes(a)), ac.WalletURI, ownedDigest(as.Certificate().RawSubjectPublicKeyInfo), ac.WriterURI, pin(ac),
		ic.WalletURI, ownedDigest(is.Certificate().RawSubjectPublicKeyInfo), ic.WriterURI, pin(ic)}
	config := BI2XHeldObserverWalletConfig{Archive: ac, Import: ic, Target: t0, VerifierKey: receiver}
	makeBinding := func(b BI2XHeldObserverWalletBinding) BI2XHeldSignedObserverWalletBinding {
		return BI2XHeldSignedObserverWalletBinding{b, ed25519.Sign(sign, BI2XHeldObserverWalletBindingBytes(b))}
	}
	c, e := NewBI2XHeldObserverWalletClient(config, policy, makeBinding(b), op)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if r, e := c.ReadExactHeldArchive(t.Context(), q); e != nil || string(r.Exact) != string(exact) {
		t.Fatal("wrong exact archive", e)
	}
	if e = c.RecordIndependentBI2XReceipt(t.Context(), sig); e != nil {
		t.Fatal("exact import", e)
	}
	qOther := q
	qOther.Stream.Symbol = ordinarySymbol
	if _, e = c.ReadExactHeldArchive(t.Context(), qOther); !errors.Is(e, ErrAuthority) {
		t.Fatal("stock archive lookup")
	}
	forged := sig
	forged.Signature = nil
	if e = c.RecordIndependentBI2XReceipt(t.Context(), forged); !errors.Is(e, ErrAuthority) {
		t.Fatal("unsigned import")
	}
	if archiveTouches.Load() != 1 || importTouches.Load() != 1 {
		t.Fatal("locally rejected requests reached wallet")
	}
	corruptArchive.Store(true)
	if _, e = c.ReadExactHeldArchive(t.Context(), q); !errors.Is(e, ErrAuthority) {
		t.Fatal("altered archive allowed")
	}
	falseImport.Store(true)
	if e = c.RecordIndependentBI2XReceipt(t.Context(), sig); !errors.Is(e, ErrPublicationUnknown) {
		t.Fatal("bare acknowledgement allowed")
	}
	b.ArchiveClientURI = a.PublisherURI
	b.ArchiveClientSPKI = a.PublisherClientSPKI
	if _, e = NewBI2XHeldObserverWalletClient(config, policy, makeBinding(b), op); !errors.Is(e, ErrAuthority) {
		t.Fatal("publisher substituted for independent archive identity")
	}
}
