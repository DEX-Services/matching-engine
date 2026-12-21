package futuresv2wallet

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/segmentio/kafka-go"
)

func secureTestTarget(t *testing.T) (SecureKafkaTarget, PublicationJournalEvent) {
	t.Helper()
	base, event := testKafkaProofFixture(t)
	return SecureKafkaTarget{Bootstrap: "broker-1.example.net:9093", ClusterID: base.ClusterID,
		Topic: "bitdx-v2-execution-btc", Destination: base.Destination,
		Brokers: []string{"broker-1.example.net:9093", "broker-2.example.net:9093"}, MinInSync: 2, Stream: base.Stream}, event
}

func TestSecureKafkaApprovalAndMetadata(t *testing.T) {
	target, _ := secureTestTarget(t)
	m := func() *kafka.MetadataResponse {
		a := kafka.Broker{ID: 1, Host: "broker-1.example.net", Port: 9093}
		b := kafka.Broker{ID: 2, Host: "broker-2.example.net", Port: 9093}
		return &kafka.MetadataResponse{ClusterID: target.ClusterID, Brokers: []kafka.Broker{a, b},
			Topics: []kafka.Topic{{Name: target.Topic, Partitions: []kafka.Partition{{ID: 0, Leader: a, Replicas: []kafka.Broker{a, b}, Isr: []kafka.Broker{a, b}}}}}}
	}
	if !target.valid() {
		t.Fatal("valid approval rejected")
	}
	s := secureKafkaSession{target: target, approved: map[string]bool{target.Brokers[0]: true, target.Brokers[1]: true}}
	if err := s.checkMetadata(m()); err != nil {
		t.Fatal(err)
	}
	for _, f := range []func(*SecureKafkaTarget){
		func(t *SecureKafkaTarget) { t.Bootstrap = "unapproved.example.net:9093" },
		func(t *SecureKafkaTarget) { t.Topic = "matching-engine.events" },
		func(t *SecureKafkaTarget) { t.Topic = "bitdx-v2-isolated-abcdef0000000000" },
		func(t *SecureKafkaTarget) { t.Brokers = []string{"127.0.0.1:9093"}; t.Bootstrap = t.Brokers[0] },
		func(t *SecureKafkaTarget) { t.Brokers = []string{"broker.localhost:9093"}; t.Bootstrap = t.Brokers[0] },
		func(t *SecureKafkaTarget) { t.MinInSync = 0 },
		func(t *SecureKafkaTarget) { t.Brokers = []string{t.Bootstrap, t.Bootstrap} },
	} {
		v := target
		f(&v)
		if v.valid() {
			t.Fatal("incomplete approval accepted")
		}
	}
	for _, f := range []func(*kafka.MetadataResponse){
		func(m *kafka.MetadataResponse) { m.ClusterID = strings.Repeat("b", 22) },
		func(m *kafka.MetadataResponse) { m.Brokers[1].Host = "unapproved.example.net" },
		func(m *kafka.MetadataResponse) { m.Brokers[1].ID = m.Brokers[0].ID },
		func(m *kafka.MetadataResponse) { m.Topics[0].Partitions[0].Leader.Host = "unapproved.example.net" },
		func(m *kafka.MetadataResponse) { m.Topics[0].Partitions[0].Isr = m.Topics[0].Partitions[0].Isr[:1] },
		func(m *kafka.MetadataResponse) { m.Topics[0].Partitions[0].Isr[1] = m.Brokers[0] },
		func(m *kafka.MetadataResponse) { m.Topics[0].Partitions[0].Replicas[1] = m.Brokers[0] },
		func(m *kafka.MetadataResponse) {
			m.Topics[0].Partitions = append(m.Topics[0].Partitions, kafka.Partition{ID: 1})
		},
		func(m *kafka.MetadataResponse) { m.Topics[0].Internal = true },
	} {
		v := m()
		f(v)
		if err := s.checkMetadata(v); !errors.Is(err, ErrAuthority) {
			t.Fatal("wrong broker metadata accepted")
		}
	}
	if c, err := s.dial(context.Background(), "tcp", "unapproved.example.net:9093"); c != nil || !errors.Is(err, ErrAuthority) {
		t.Fatal("unapproved advertised broker was not refused")
	}
	if p, err := NewSecureKafkaPublicationProducer(target, "unit-publisher", SecureKafkaCredentials{}); p != nil || !errors.Is(err, ErrAuthority) {
		t.Fatal("anonymous/default configuration did not fail closed")
	}
}

type secureMemoryReceipt struct {
	e KafkaDestinationEvidence
}

func (s *secureMemoryReceipt) PersistObserved(_ context.Context, e KafkaDestinationEvidence) (KafkaDestinationEvidence, error) {
	if s.e.Version == 0 {
		s.e = e
	}
	if !sameKafkaLogicalEvidence(s.e, e) {
		return KafkaDestinationEvidence{}, ErrAuthority
	}
	return s.e, nil
}

// Optional native test. The caller provisions a disposable loopback TLS
// broker. Override only TCP routing to avoid changing OS DNS; kafka-go still
// validates the actual advertised DNS name and authenticates with role certs.
func TestSecureKafkaNativeRoleSeparation(t *testing.T) {
	dir := os.Getenv("BITDX_V2_SECURE_KAFKA_TEST_DIR")
	if dir == "" {
		t.Skip("no owned disposable TLS Kafka fixture")
	}
	if !filepath.IsAbs(dir) || !strings.HasPrefix(filepath.Base(dir), "bitdx-v2-secure-native.") {
		t.Fatal("invalid test fixture")
	}
	get := func(f string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if string(get("secure-test-fixture")) != "BITDX_V2_NATIVE_TLS_FIXTURE_V1\n" {
		t.Fatal("not a fixture")
	}
	port := strings.TrimSpace(string(get("secure-port")))
	cluster := strings.TrimSpace(string(get("cluster")))
	target, event := secureTestTarget(t)
	target.ClusterID = cluster
	target.Bootstrap = "broker.test:" + port
	target.Brokers = []string{target.Bootstrap}
	target.MinInSync = 1
	cred := func(role string) SecureKafkaCredentials {
		return SecureKafkaCredentials{ServerCAPEM: get("ca.crt"), ClientCertPEM: get(role + ".crt"), ClientKeyPEM: get(role + ".key")}
	}
	route := func(ctx context.Context, n, addr string) (net.Conn, error) {
		if n != "tcp" || addr != target.Bootstrap {
			return nil, ErrAuthority
		}
		return (&net.Dialer{}).DialContext(ctx, n, net.JoinHostPort("127.0.0.1", port))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	producer, err := NewSecureKafkaPublicationProducer(target, "separate-publisher", cred("publisher"))
	if err != nil {
		t.Fatal(err)
	}
	defer producer.Close()
	producer.s.transport.Dial = route
	if producer.s.transport.TLS.MinVersion < tls.VersionTLS12 || producer.s.transport.TLS.InsecureSkipVerify {
		t.Fatal("TLS verifier weakened")
	}
	alternate := cred("publisher")
	alternate.SCRAMUser = "never-mix"
	alternate.SCRAMPassword = "test-only"
	if _, _, err = alternate.secureTransport(); !errors.Is(err, ErrAuthority) {
		t.Fatal("ambiguous auth allowed")
	}
	scramOnly := SecureKafkaCredentials{ServerCAPEM: get("ca.crt"), SCRAMUser: "synthetic-user", SCRAMPassword: "test-only"}
	if conf, method, err := scramOnly.secureTransport(); err != nil || conf.InsecureSkipVerify || method.Name() != "SCRAM-SHA-512" {
		t.Fatal("invalid SCRAM-over-TLS configuration", err)
	}
	wrong := target
	wrong.ClusterID = strings.Repeat("z", 22)
	wrongProducer, err := NewSecureKafkaPublicationProducer(wrong, "wrong-cluster-publisher", cred("publisher"))
	if err != nil {
		t.Fatal(err)
	}
	defer wrongProducer.Close()
	wrongProducer.s.transport.Dial = route
	if _, err = wrongProducer.Produce(ctx, event); !errors.Is(err, ErrAuthority) {
		t.Fatal("wrong cluster accepted", err)
	}
	wrongHost := target
	wrongHost.Bootstrap = "wrong-name.test:" + port
	wrongHost.Brokers = []string{wrongHost.Bootstrap}
	wrongHostname, err := NewSecureKafkaPublicationProducer(wrongHost, "wrong-hostname-publisher", cred("publisher"))
	if err != nil {
		t.Fatal(err)
	}
	defer wrongHostname.Close()
	wrongHostname.s.transport.Dial = func(c context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(c, n, net.JoinHostPort("127.0.0.1", port))
	}
	if _, err = wrongHostname.Produce(ctx, event); !errors.Is(err, ErrPublicationUnknown) {
		t.Fatal("wrong TLS hostname accepted", err)
	}
	a, err := producer.Produce(ctx, event)
	if err != nil || a.Offset != 0 {
		t.Fatalf("first TLS broker ack absent: %+v %v", a, err)
	}
	b, err := producer.Produce(ctx, event)
	if err != nil || b.Offset != 1 {
		t.Fatalf("second TLS broker ack absent: %+v %v", b, err)
	}
	writeWithReader, err := NewSecureKafkaPublicationProducer(target, "verification-role-negative", cred("verifier"))
	if err != nil {
		t.Fatal(err)
	}
	defer writeWithReader.Close()
	writeWithReader.s.transport.Dial = route
	if _, err = writeWithReader.Produce(ctx, event); !errors.Is(err, ErrPublicationUnknown) {
		t.Fatal("verifier granted write", err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const verifier = "separate-kafka-verifier"
	store := &secureMemoryReceipt{}
	readWithWriter, err := NewSecureKafkaDestinationObserver(target, verifier, cred("publisher"), key, store)
	if err != nil {
		t.Fatal(err)
	}
	defer readWithWriter.Close()
	readWithWriter.s.transport.Dial = route
	if _, err = readWithWriter.Observe(ctx, event, a); !errors.Is(err, ErrPublicationUnknown) {
		t.Fatal("publisher granted read", err)
	}
	reader, err := NewSecureKafkaDestinationObserver(target, verifier, cred("verifier"), key, store)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	reader.s.transport.Dial = route
	first, err := reader.Observe(ctx, event, a)
	if err != nil {
		t.Fatal(err)
	}
	second, err := reader.Observe(ctx, event, b)
	if err != nil || first.Evidence != second.Evidence || second.Evidence.Location.Offset != 0 {
		t.Fatal("second logical receipt created", err)
	}
	if _, err := VerifySecureKafkaDestinationAttestation(target, event, second, verifier, pub); err != nil {
		t.Fatal(err)
	}
	second.Evidence.Location.Offset++
	if _, err := VerifySecureKafkaDestinationAttestation(target, event, second, verifier, pub); !errors.Is(err, ErrAuthority) {
		t.Fatal("forged offset accepted", err)
	}
	// The receiver's mTLS endpoint exercises actual local Kafka consumption
	// and a separately persisted logical close observation across endpoint
	// replacement, rather than using producer offsets as proof.
	nativeSecureKafkaClosingRemote(t, ctx, target, cred("verifier"), route, producer)
}

// Test-only store. Production observations belong in the independently
// administered importing service's durable DB, never the matcher filesystem.
type secureFixtureFileReceipt struct {
	path string
	mu   sync.Mutex
}

func (s *secureFixtureFileReceipt) PersistObserved(_ context.Context, e KafkaDestinationEvidence) (KafkaDestinationEvidence, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var prior KafkaDestinationEvidence
	raw, x := os.ReadFile(s.path)
	if x == nil {
		if json.Unmarshal(raw, &prior) != nil || !sameKafkaLogicalEvidence(prior, e) {
			return prior, ErrAuthority
		}
		return prior, nil
	}
	if !os.IsNotExist(x) {
		return prior, x
	}
	f, x := os.OpenFile(s.path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if x != nil {
		return prior, x
	}
	x = errors.Join(json.NewEncoder(f).Encode(e), f.Sync(), f.Close())
	if x != nil {
		return prior, x
	}
	return e, nil
}

func nativeSecureKafkaClosingRemote(t *testing.T, ctx context.Context, tgt SecureKafkaTarget, cred SecureKafkaCredentials, dial func(context.Context, string, string) (net.Conn, error), producer *SecureKafkaPublicationProducer) {
	t.Helper()
	snapshot, j, x := signedClosingFixture(t)
	// The test uses the same dedicated destination/topic scope as the secure
	// broker, but the separate effect/conserved canonical outbox is a close.
	tgt.Destination = j.destination
	tgt.Stream = j.stream
	producer.s.target = tgt // only inside this test; no route/config change
	raw, _ := json.Marshal(x)
	event, err := j.RestoreEvent(snapshot, PublicationJournalArchive{DispatchNo: 2, EffectID: x.EffectID, EventHash: ownedDigest(raw), Exact: raw})
	if err != nil || event.Reference().Kind != "closing" {
		t.Fatal("signed close event cannot be restored", err)
	}
	first, err := producer.Produce(ctx, event)
	if err != nil || first.Offset != 2 {
		t.Fatal("first physical close not acknowledged", first, err)
	}
	replayed, err := producer.Produce(ctx, event)
	if err != nil || replayed.Offset != 3 {
		t.Fatal("physical retry not acknowledged", replayed, err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	receiptPath := filepath.Join(t.TempDir(), "exact-receiver.json")
	const verifier = "independent-native-close-receiver"
	run := func(at KafkaPublicationLocator) SignedKafkaDestinationEvidence {
		t.Helper()
		obs, e := NewSecureKafkaDestinationObserver(tgt, verifier, cred, key, &secureFixtureFileReceipt{path: receiptPath})
		if e != nil {
			t.Fatal(e)
		}
		defer obs.Close()
		obs.s.transport.Dial = dial
		s, tc := mtlsFixture(t, writerFixtureURI, func(w http.ResponseWriter, r *http.Request) {
			var q KafkaDestinationReceiptQuery
			archive := event.Archive()
			if r.URL.Path != KafkaDestinationReceiptPath || json.NewDecoder(r.Body).Decode(&q) != nil ||
				q != (KafkaDestinationReceiptQuery{tgt.Stream, tgt.Destination, archive.EffectID, archive.EventHash, archive.DispatchNo, at}) {
				http.Error(w, "outside exact signed native fixture", http.StatusForbidden)
				return
			}
			z, e := obs.Observe(r.Context(), event, q.Location)
			if e != nil {
				http.Error(w, "unverified", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(z)
		})
		defer s.Close()
		c, e := NewKafkaDestinationClient(KafkaDestinationClientConfig{Origin: tc.Origin, ServerName: tc.ServerName, ObserverURI: tc.WalletURI, PublisherURI: tc.WriterURI,
			ServerCAPEM: tc.ServerCAPEM, PublisherCertPEM: tc.WriterCertPEM, PublisherKeyPEM: tc.WriterKeyPEM, Target: tgt, Verifier: verifier, VerifierKey: pub})
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		z, e := c.Observe(ctx, event, at)
		if e != nil {
			t.Fatal("independent real close observation unavailable", e)
		}
		return z
	}
	a, b := run(first), run(replayed)
	if a.Evidence != b.Evidence || b.Evidence.Location.Offset != first.Offset {
		t.Fatal("second physical close became second logical import")
	}
	t.Log("actual TLS Kafka and private remote recipient: signed closing event produced two physical offsets, one persisted logical receipt across importer endpoint re-creation")
}
