package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/segmentio/kafka-go"
)

var isolatedKafkaTopic = regexp.MustCompile(`^bitdx-v2-isolated-[a-f0-9]{16,48}$`)
var kafkaClusterIdentity = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

// IsolatedKafkaTarget is explicitly local-only. Never map this plaintext
// correctness harness to a deployed Kafka broker or the legacy event bus.
// A fresh topic is separately provisioned for one specific release/recipient.
type IsolatedKafkaTarget struct {
	Address, ClusterID, Topic, Destination string
	Stream                                 PublicationStream
}

func (t IsolatedKafkaTarget) valid() bool {
	host, port, e := net.SplitHostPort(t.Address)
	p, n := strconv.Atoi(port)
	ip := net.ParseIP(host)
	return e == nil && n == nil && p > 1024 && p <= 65535 && strconv.Itoa(p) == port && ip != nil && ip.IsLoopback() &&
		host == ip.String() && kafkaClusterIdentity.MatchString(t.ClusterID) && isolatedKafkaTopic.MatchString(t.Topic) &&
		recoveryID.MatchString(t.Destination) && validPublicationStream(t.Stream)
}

func (t IsolatedKafkaTarget) eligible(e PublicationJournalEvent) bool {
	return t.valid() && kafkaJournalEventEligible(t.Stream, t.Destination, e)
}

func kafkaJournalEventEligible(stream PublicationStream, destination string, e PublicationJournalEvent) bool {
	var prefix string
	switch e.reference.Kind {
	case "opening":
		prefix = "book-"
	case "closing":
		prefix = "close-"
	default:
		return false
	}
	digest, ok := strings.CutPrefix(e.reference.EffectID, prefix)
	return ok && validRecoveryDigest(digest) && e.reference.Stream == stream && e.stream == stream && e.destination == destination && e.expiresAt.After(time.Now().UTC()) &&
		e.archive.DispatchNo > 0 && e.reference.EffectID == e.archive.EffectID &&
		len(e.archive.Exact) > 0 && len(e.archive.Exact) <= maxPublicationEvent && ownedDigest(e.archive.Exact) == e.archive.EventHash
}

type KafkaPublicationLocator struct {
	ClusterID, Topic string
	Partition        int
	Offset           int64
}

func (l KafkaPublicationLocator) forTarget(t IsolatedKafkaTarget) bool {
	return kafkaLocatorMatches(l, t.ClusterID, t.Topic)
}

func kafkaLocatorMatches(l KafkaPublicationLocator, cluster, topic string) bool {
	return l.ClusterID == cluster && l.Topic == topic && l.Partition == 0 && l.Offset >= 0
}

type isolatedKafkaSession struct {
	target    IsolatedKafkaTarget
	transport *kafka.Transport
	client    *kafka.Client
}

func newIsolatedKafkaSession(t IsolatedKafkaTarget, id string) (isolatedKafkaSession, error) {
	if !t.valid() || !recoveryID.MatchString(id) {
		return isolatedKafkaSession{}, ErrAuthority
	}
	tr := &kafka.Transport{ClientID: id, DialTimeout: 2 * time.Second, MetadataTopics: []string{t.Topic},
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if (network != "tcp" && network != "tcp4" && network != "tcp6") || address != t.Address {
				return nil, ErrAuthority
			}
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, address)
		}}
	return isolatedKafkaSession{target: t, transport: tr,
		client: &kafka.Client{Addr: kafka.TCP(t.Address), Timeout: 4 * time.Second, Transport: tr}}, nil
}

func (s isolatedKafkaSession) verifyBroker(ctx context.Context) error {
	if s.client == nil || ctx == nil {
		return ErrAuthority
	}
	m, e := s.client.Metadata(ctx, &kafka.MetadataRequest{Topics: []string{s.target.Topic}})
	if e != nil || m == nil {
		return ErrPublicationUnknown
	}
	if m.ClusterID != s.target.ClusterID || len(m.Brokers) != 1 || kafkaAddress(m.Brokers[0]) != s.target.Address ||
		len(m.Topics) != 1 || m.Topics[0].Internal || m.Topics[0].Name != s.target.Topic || m.Topics[0].Error != nil ||
		len(m.Topics[0].Partitions) != 1 {
		return ErrAuthority
	}
	p := m.Topics[0].Partitions[0]
	if p.ID != 0 || p.Error != nil || kafkaAddress(p.Leader) != s.target.Address || len(p.Isr) != 1 ||
		kafkaAddress(p.Isr[0]) != s.target.Address {
		return ErrAuthority
	}
	return nil
}
func kafkaAddress(b kafka.Broker) string { return net.JoinHostPort(b.Host, strconv.Itoa(b.Port)) }

type IsolatedKafkaPublicationProducer struct{ s isolatedKafkaSession }

func NewIsolatedKafkaPublicationProducer(t IsolatedKafkaTarget, id string) (*IsolatedKafkaPublicationProducer, error) {
	s, e := newIsolatedKafkaSession(t, id)
	if e != nil {
		return nil, e
	}
	return &IsolatedKafkaPublicationProducer{s}, nil
}
func (p *IsolatedKafkaPublicationProducer) Close() {
	if p != nil && p.s.transport != nil {
		p.s.transport.CloseIdleConnections()
	}
}

// Produce waits for the one broker's RequireAll response and returns only the
// physical location. It does not prove receipt by a consumer. No automatic
// application replay or journal ack can be triggered by its result.
func (p *IsolatedKafkaPublicationProducer) Produce(ctx context.Context, e PublicationJournalEvent) (KafkaPublicationLocator, error) {
	var zero KafkaPublicationLocator
	if p == nil || !p.s.target.eligible(e) {
		return zero, ErrAuthority
	}
	if err := p.s.verifyBroker(ctx); err != nil {
		return zero, err
	}
	return produceKafkaJournalEvent(ctx, p.s.client, p.s.target.ClusterID, p.s.target.Topic, e)
}

func produceKafkaJournalEvent(ctx context.Context, client *kafka.Client, cluster, topic string, e PublicationJournalEvent) (KafkaPublicationLocator, error) {
	var zero KafkaPublicationLocator
	raw := e.Archive()
	key := []byte(raw.EffectID)
	rs := kafka.NewRecordReader(kafka.Record{Key: kafka.NewBytes(key), Value: kafka.NewBytes(raw.Exact), Headers: kafkaPublicationHeaders(e)})
	r, err := client.Produce(ctx, &kafka.ProduceRequest{Topic: topic, Partition: 0, Records: rs,
		RequiredAcks: kafka.RequireAll, MessageVersion: 2})
	if err != nil || r == nil || r.Error != nil || r.BaseOffset < 0 || len(r.RecordErrors) != 0 {
		return zero, ErrPublicationUnknown
	}
	return KafkaPublicationLocator{cluster, topic, 0, r.BaseOffset}, nil
}

func kafkaPublicationHeaders(e PublicationJournalEvent) []kafka.Header {
	return []kafka.Header{{Key: "bitdx-event-sha256", Value: []byte(e.archive.EventHash)},
		{Key: "bitdx-recipient", Value: []byte(e.destination)},
		{Key: "bitdx-dispatch", Value: []byte(strconv.FormatInt(e.archive.DispatchNo, 10))}}
}

type KafkaDestinationEvidence struct {
	Version                            int
	Stream                             PublicationStream
	Destination, EffectID, EventDigest string
	DispatchNo                         int64
	Location                           KafkaPublicationLocator
	Verifier                           string
}

type SignedKafkaDestinationEvidence struct {
	Evidence  KafkaDestinationEvidence
	Signature []byte
}

// KafkaObservedStore must be scoped to the independent verifier and implement
// atomic exact logical deduplication by release/symbol/recipient/effect.
// Duplicate Kafka offsets may replay the first durable observation only if all
// effect, target and payload terms match. Changed bytes must be rejected.
type KafkaObservedStore interface {
	PersistObserved(context.Context, KafkaDestinationEvidence) (KafkaDestinationEvidence, error)
}

type IsolatedKafkaDestinationObserver struct {
	s     isolatedKafkaSession
	id    string
	key   ed25519.PrivateKey
	store KafkaObservedStore
}

func (IsolatedKafkaDestinationObserver) String() string {
	return "isolated independently scoped Kafka destination observer"
}

func NewIsolatedKafkaDestinationObserver(t IsolatedKafkaTarget, verifier string, key ed25519.PrivateKey, store KafkaObservedStore) (*IsolatedKafkaDestinationObserver, error) {
	if store == nil || len(key) != ed25519.PrivateKeySize ||
		!bytes.Equal(key, ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])) {
		return nil, ErrAuthority
	}
	s, e := newIsolatedKafkaSession(t, verifier)
	if e != nil {
		return nil, e
	}
	return &IsolatedKafkaDestinationObserver{s: s, id: verifier, key: bytes.Clone(key), store: store}, nil
}
func (o *IsolatedKafkaDestinationObserver) Close() {
	if o != nil && o.s.transport != nil {
		o.s.transport.CloseIdleConnections()
	}
}

// Observe makes an independent read-committed Fetch and byte-for-byte takes
// receipt only of that exact record below the broker high-watermark. A claimed
// producer position, by itself, cannot become a destination attestation.
func (o *IsolatedKafkaDestinationObserver) Observe(ctx context.Context, e PublicationJournalEvent, at KafkaPublicationLocator) (SignedKafkaDestinationEvidence, error) {
	var zero SignedKafkaDestinationEvidence
	if o == nil || !o.s.target.eligible(e) || !at.forTarget(o.s.target) {
		return zero, ErrAuthority
	}
	if err := o.s.verifyBroker(ctx); err != nil {
		return zero, err
	}
	return observeKafkaJournalEvent(ctx, o.s.client, o.s.target.Stream, o.s.target.Destination, o.s.target.ClusterID, o.s.target.Topic, o.id, o.key, o.store, e, at)
}

func observeKafkaJournalEvent(ctx context.Context, client *kafka.Client, stream PublicationStream, destination, cluster, topic, verifier string, key ed25519.PrivateKey, store KafkaObservedStore, e PublicationJournalEvent, at KafkaPublicationLocator) (SignedKafkaDestinationEvidence, error) {
	var zero SignedKafkaDestinationEvidence
	f, err := client.Fetch(ctx, &kafka.FetchRequest{Topic: at.Topic, Partition: at.Partition, Offset: at.Offset,
		IsolationLevel: kafka.ReadCommitted, MinBytes: 1, MaxBytes: 64 << 10, MaxWait: 500 * time.Millisecond})
	if err != nil || f == nil {
		return zero, ErrPublicationUnknown
	}
	if f.Records != nil {
		if closer, ok := f.Records.(io.Closer); ok {
			defer closer.Close()
		}
	}
	if f.Error != nil || f.Records == nil || f.Topic != at.Topic || f.Partition != at.Partition ||
		f.LogStartOffset > at.Offset || f.HighWatermark <= at.Offset || f.LastStableOffset <= at.Offset {
		return zero, ErrPublicationUnknown
	}
	verified := false
	for i := 0; i < 64; i++ {
		r, readErr := f.Records.ReadRecord()
		if readErr != nil || r == nil || r.Offset > at.Offset {
			break
		}
		if r.Offset == at.Offset {
			verified = exactKafkaRecord(e, r)
			break
		}
	}
	if !verified || !e.expiresAt.After(time.Now().UTC()) {
		return zero, ErrAuthority
	}
	now := KafkaDestinationEvidence{Version: 1, Stream: stream, Destination: destination, DispatchNo: e.archive.DispatchNo,
		EffectID: e.archive.EffectID, EventDigest: e.archive.EventHash, Location: at, Verifier: verifier}
	saved, err := store.PersistObserved(ctx, now)
	if err != nil {
		return zero, err
	}
	if !sameKafkaLogicalEvidence(saved, now) || !kafkaLocatorMatches(saved.Location, cluster, topic) {
		return zero, ErrAuthority
	}
	return SignedKafkaDestinationEvidence{Evidence: saved, Signature: ed25519.Sign(key, kafkaEvidenceBytes(saved))}, nil
}

func exactKafkaRecord(e PublicationJournalEvent, r *kafka.Record) bool {
	if r.Key == nil || r.Value == nil {
		return false
	}
	k, kErr := io.ReadAll(io.LimitReader(r.Key, 129))
	v, vErr := io.ReadAll(io.LimitReader(r.Value, maxPublicationEvent+1))
	if kErr != nil || vErr != nil || string(k) != e.archive.EffectID || !bytes.Equal(v, e.archive.Exact) ||
		ownedDigest(v) != e.archive.EventHash {
		return false
	}
	want := kafkaPublicationHeaders(e)
	if len(r.Headers) != len(want) {
		return false
	}
	for i := range want {
		if want[i].Key != r.Headers[i].Key || !bytes.Equal(want[i].Value, r.Headers[i].Value) {
			return false
		}
	}
	return true
}

func sameKafkaLogicalEvidence(a, b KafkaDestinationEvidence) bool {
	// At-least-once physical messages can have distinct offsets; neither the
	// logical receipt nor its original persisted position is overwritten.
	return a.Version == b.Version && a.Stream == b.Stream && a.Destination == b.Destination && a.EffectID == b.EffectID &&
		a.EventDigest == b.EventDigest && a.DispatchNo == b.DispatchNo && a.Location.ClusterID == b.Location.ClusterID &&
		a.Location.Topic == b.Location.Topic && a.Location.Partition == b.Location.Partition && a.Verifier == b.Verifier
}

func kafkaEvidenceBytes(e KafkaDestinationEvidence) []byte {
	raw, _ := json.Marshal(e)
	return append([]byte("BITDX_FUTURES_V2_KAFKA_DESTINATION_RECEIPT_V1\n"), raw...)
}

// VerifyKafkaDestinationAttestation is a pure verifier for a separately
// approved consumer identity/public key. It does not import evidence to the
// canonical wallet; only the independently authorized importer can do that.
func VerifyKafkaDestinationAttestation(t IsolatedKafkaTarget, event PublicationJournalEvent, signed SignedKafkaDestinationEvidence, verifier string, key ed25519.PublicKey) (DestinationAttestation, error) {
	if !t.eligible(event) {
		return DestinationAttestation{}, ErrAuthority
	}
	return verifyKafkaJournalAttestation(t.Stream, t.Destination, t.ClusterID, t.Topic, event, signed, verifier, key)
}

func verifyKafkaJournalAttestation(stream PublicationStream, destination, cluster, topic string, event PublicationJournalEvent, signed SignedKafkaDestinationEvidence, verifier string, key ed25519.PublicKey) (DestinationAttestation, error) {
	var zero DestinationAttestation
	e := signed.Evidence
	if !recoveryID.MatchString(verifier) || len(key) != ed25519.PublicKeySize ||
		e.Version != 1 || e.Stream != stream || e.Destination != destination || !kafkaLocatorMatches(e.Location, cluster, topic) ||
		e.EffectID != event.archive.EffectID || e.EventDigest != event.archive.EventHash ||
		e.DispatchNo != event.archive.DispatchNo || e.Verifier != verifier {
		return zero, ErrAuthority
	}
	b := kafkaEvidenceBytes(e)
	if !ed25519.Verify(key, b, signed.Signature) {
		return zero, ErrAuthority
	}
	return DestinationAttestation{DestinationReceiptRef: "kafka-receipt-" + ownedDigest(b), AttestationDigest: ownedDigest(append(b, signed.Signature...))}, nil
}
