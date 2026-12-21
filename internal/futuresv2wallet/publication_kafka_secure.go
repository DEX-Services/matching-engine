package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/segmentio/kafka-go"
	"github.com/segmentio/kafka-go/sasl"
	"github.com/segmentio/kafka-go/sasl/scram"
)

var secureKafkaTopic = regexp.MustCompile(`^bitdx-v2-execution-[a-z0-9][a-z0-9-]{0,80}$`)
var brokerDNSLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// SecureKafkaTarget must be supplied by a trusted deployment configuration.
// The bootstrap broker must be one of the exact approved advertised endpoints.
// This adapter is not registered by normal startup and never provisions topics.
// Each stream's dedicated non-legacy topic has exactly one partition, allowing
// receipts to retain the existing immutable partition/offset semantics.
type SecureKafkaTarget struct {
	Bootstrap, ClusterID, Topic, Destination string
	Brokers                                  []string
	MinInSync                                int
	Stream                                   PublicationStream
}

func (t SecureKafkaTarget) valid() bool {
	return validPublicationStream(t.Stream) && t.validBrokerTarget()
}

// Shared transport shape only. Each public constructor must explicitly
// authorize its own stream before constructing any broker client.
func (t SecureKafkaTarget) validBrokerTarget() bool {
	if !kafkaClusterIdentity.MatchString(t.ClusterID) || !secureKafkaTopic.MatchString(t.Topic) ||
		!recoveryID.MatchString(t.Destination) ||
		len(t.Brokers) < 1 || len(t.Brokers) > 32 || t.MinInSync < 1 || t.MinInSync > len(t.Brokers) {
		return false
	}
	seen := make(map[string]bool, len(t.Brokers))
	for _, b := range t.Brokers {
		if !validSecureKafkaEndpoint(b) || seen[b] {
			return false
		}
		seen[b] = true
	}
	return seen[t.Bootstrap]
}

func validSecureKafkaEndpoint(endpoint string) bool {
	h, p, err := net.SplitHostPort(endpoint)
	v, conv := strconv.Atoi(p)
	if err != nil || conv != nil || v < 1 || v > 65535 || strconv.Itoa(v) != p || net.ParseIP(h) != nil ||
		len(h) > 253 || !strings.Contains(h, ".") || strings.HasSuffix(h, ".localhost") {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if !brokerDNSLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// SecureKafkaCredentials must be distinct for publisher and independent
// observer and are never accepted from ambient legacy Kafka settings.
// Use either mutual TLS with a dedicated certificate or SCRAM-SHA-512 over
// verified TLS. No anonymous, plaintext, or fallback authentication exists.
type SecureKafkaCredentials struct {
	ServerCAPEM, ClientCertPEM, ClientKeyPEM []byte
	SCRAMUser, SCRAMPassword                 string
}

func (SecureKafkaCredentials) String() string               { return "private Futures V2 Kafka credentials" }
func (c SecureKafkaCredentials) GoString() string           { return c.String() }
func (SecureKafkaCredentials) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

func (c SecureKafkaCredentials) secureTransport() (*tls.Config, sasl.Mechanism, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(c.ServerCAPEM) {
		return nil, nil, ErrAuthority
	}
	conf := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	mtls := len(c.ClientCertPEM) > 0 || len(c.ClientKeyPEM) > 0
	scramAuth := c.SCRAMUser != "" || c.SCRAMPassword != ""
	if mtls == scramAuth {
		return nil, nil, ErrAuthority
	}
	if mtls {
		pair, err := tls.X509KeyPair(c.ClientCertPEM, c.ClientKeyPEM)
		if err != nil || pair.Leaf == nil ||
			time.Now().Before(pair.Leaf.NotBefore) || !time.Now().Before(pair.Leaf.NotAfter) {
			return nil, nil, ErrAuthority
		}
		conf.Certificates = []tls.Certificate{pair}
		return conf, nil, nil
	}
	if c.SCRAMUser == "" || c.SCRAMPassword == "" {
		return nil, nil, ErrAuthority
	}
	mechanism, err := scram.Mechanism(scram.SHA512, c.SCRAMUser, c.SCRAMPassword)
	if err != nil {
		return nil, nil, ErrAuthority
	}
	return conf, mechanism, nil
}

type secureKafkaSession struct {
	target    SecureKafkaTarget
	approved  map[string]bool
	transport *kafka.Transport
	client    *kafka.Client
}

func newSecureKafkaSession(t SecureKafkaTarget, id string, credential SecureKafkaCredentials) (secureKafkaSession, error) {
	if !t.valid() {
		return secureKafkaSession{}, ErrAuthority
	}
	return newSecureKafkaSessionFromApprovedScope(t, id, credential)
}

func newSecureKafkaSessionFromApprovedScope(t SecureKafkaTarget, id string, credential SecureKafkaCredentials) (secureKafkaSession, error) {
	if !t.validBrokerTarget() || !recoveryID.MatchString(id) {
		return secureKafkaSession{}, ErrAuthority
	}
	conf, mechanism, err := credential.secureTransport()
	if err != nil {
		return secureKafkaSession{}, err
	}
	t.Brokers = append([]string(nil), t.Brokers...)
	allow := make(map[string]bool, len(t.Brokers))
	for _, b := range t.Brokers {
		allow[b] = true
	}
	session := secureKafkaSession{target: t, approved: allow}
	tr := &kafka.Transport{ClientID: id, DialTimeout: 3 * time.Second, MetadataTopics: []string{t.Topic},
		TLS: conf, SASL: mechanism, Dial: session.dial}
	session.transport = tr
	session.client = &kafka.Client{Addr: kafka.TCP(t.Bootstrap), Timeout: 5 * time.Second, Transport: tr}
	return session, nil
}

func (s secureKafkaSession) close() {
	if s.transport != nil {
		s.transport.CloseIdleConnections()
	}
}

func (s secureKafkaSession) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if (network != "tcp" && network != "tcp4" && network != "tcp6") || !s.approved[address] {
		return nil, ErrAuthority
	}
	// The established client wraps this connection in TLS with the verified
	// per-broker DNS identity, before any Kafka request or SASL credentials.
	return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, address)
}

func (s secureKafkaSession) verifyBroker(ctx context.Context) error {
	if s.client == nil || ctx == nil {
		return ErrAuthority
	}
	m, err := s.client.Metadata(ctx, &kafka.MetadataRequest{Topics: []string{s.target.Topic}})
	if err != nil || m == nil {
		return ErrPublicationUnknown
	}
	return s.checkMetadata(m)
}

func (s secureKafkaSession) checkMetadata(m *kafka.MetadataResponse) error {
	if m == nil || m.ClusterID != s.target.ClusterID || len(m.Brokers) != len(s.approved) ||
		len(m.Topics) != 1 || m.Topics[0].Internal || m.Topics[0].Name != s.target.Topic ||
		m.Topics[0].Error != nil || len(m.Topics[0].Partitions) != 1 {
		return ErrAuthority
	}
	nodes := make(map[int]string, len(m.Brokers))
	addresses := make(map[string]bool, len(m.Brokers))
	for _, b := range m.Brokers {
		endpoint := kafkaAddress(b)
		if !s.approved[endpoint] || addresses[endpoint] || b.ID < 0 || nodes[b.ID] != "" {
			return ErrAuthority
		}
		nodes[b.ID], addresses[endpoint] = endpoint, true
	}
	p := m.Topics[0].Partitions[0]
	if p.ID != 0 || p.Error != nil || len(p.Isr) < s.target.MinInSync ||
		len(p.Replicas) < s.target.MinInSync || nodes[p.Leader.ID] != kafkaAddress(p.Leader) {
		return ErrAuthority
	}
	replicas := make(map[int]bool, len(p.Replicas))
	for _, b := range p.Replicas {
		if replicas[b.ID] || nodes[b.ID] != kafkaAddress(b) {
			return ErrAuthority
		}
		replicas[b.ID] = true
	}
	isr := make(map[int]bool, len(p.Isr))
	for _, b := range p.Isr {
		if isr[b.ID] || !replicas[b.ID] || nodes[b.ID] != kafkaAddress(b) {
			return ErrAuthority
		}
		isr[b.ID] = true
	}
	if !isr[p.Leader.ID] {
		return ErrAuthority
	}
	return nil
}

type SecureKafkaPublicationProducer struct{ s secureKafkaSession }

func (SecureKafkaPublicationProducer) String() string     { return "secure Kafka publication producer" }
func (p SecureKafkaPublicationProducer) GoString() string { return p.String() }

func NewSecureKafkaPublicationProducer(t SecureKafkaTarget, id string, credential SecureKafkaCredentials) (*SecureKafkaPublicationProducer, error) {
	s, err := newSecureKafkaSession(t, id, credential)
	if err != nil {
		return nil, err
	}
	return &SecureKafkaPublicationProducer{s}, nil
}

func (p *SecureKafkaPublicationProducer) Close() {
	if p != nil {
		p.s.close()
	}
}

// CheckBroker performs only authenticated cluster/topic metadata reads. It
// cannot attest to a principal's complete ACL or perform produce/fetch.
func (p *SecureKafkaPublicationProducer) CheckBroker(ctx context.Context) error {
	if p == nil {
		return ErrAuthority
	}
	return p.s.verifyBroker(ctx)
}

// Produce returns only the physical broker location; it cannot attest to
// consumer delivery or advance the wallet journal.
func (p *SecureKafkaPublicationProducer) Produce(ctx context.Context, e PublicationJournalEvent) (KafkaPublicationLocator, error) {
	if p == nil || !kafkaJournalEventEligible(p.s.target.Stream, p.s.target.Destination, e) {
		return KafkaPublicationLocator{}, ErrAuthority
	}
	if err := p.CheckBroker(ctx); err != nil {
		return KafkaPublicationLocator{}, err
	}
	if !kafkaJournalEventEligible(p.s.target.Stream, p.s.target.Destination, e) {
		return KafkaPublicationLocator{}, ErrAuthority
	}
	return produceKafkaJournalEvent(ctx, p.s.client, p.s.target.ClusterID, p.s.target.Topic, e)
}

type SecureKafkaDestinationObserver struct {
	s     secureKafkaSession
	id    string
	key   ed25519.PrivateKey
	store KafkaObservedStore
}

func (SecureKafkaDestinationObserver) String() string {
	return "independent secure Kafka destination observer"
}
func (o SecureKafkaDestinationObserver) GoString() string { return o.String() }

func NewSecureKafkaDestinationObserver(t SecureKafkaTarget, verifier string, credential SecureKafkaCredentials, key ed25519.PrivateKey, store KafkaObservedStore) (*SecureKafkaDestinationObserver, error) {
	if store == nil || len(key) != ed25519.PrivateKeySize ||
		!bytes.Equal(key, ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])) {
		return nil, ErrAuthority
	}
	s, err := newSecureKafkaSession(t, verifier, credential)
	if err != nil {
		return nil, err
	}
	return &SecureKafkaDestinationObserver{s: s, id: verifier, key: bytes.Clone(key), store: store}, nil
}

func (o *SecureKafkaDestinationObserver) Close() {
	if o != nil {
		o.s.close()
	}
}

// CheckBroker performs only authenticated cluster/topic metadata reads.
func (o *SecureKafkaDestinationObserver) CheckBroker(ctx context.Context) error {
	if o == nil {
		return ErrAuthority
	}
	return o.s.verifyBroker(ctx)
}

func (o *SecureKafkaDestinationObserver) Observe(ctx context.Context, e PublicationJournalEvent, at KafkaPublicationLocator) (SignedKafkaDestinationEvidence, error) {
	if o == nil || !kafkaJournalEventEligible(o.s.target.Stream, o.s.target.Destination, e) ||
		!kafkaLocatorMatches(at, o.s.target.ClusterID, o.s.target.Topic) {
		return SignedKafkaDestinationEvidence{}, ErrAuthority
	}
	if err := o.CheckBroker(ctx); err != nil {
		return SignedKafkaDestinationEvidence{}, err
	}
	return observeKafkaJournalEvent(ctx, o.s.client, o.s.target.Stream, o.s.target.Destination, o.s.target.ClusterID, o.s.target.Topic, o.id, o.key, o.store, e, at)
}

// VerifySecureKafkaDestinationAttestation checks an independent signed
// observation; the authorized wallet importer still has to record it.
func VerifySecureKafkaDestinationAttestation(t SecureKafkaTarget, event PublicationJournalEvent, signed SignedKafkaDestinationEvidence, verifier string, key ed25519.PublicKey) (DestinationAttestation, error) {
	if !t.valid() || !kafkaJournalEventEligible(t.Stream, t.Destination, event) {
		return DestinationAttestation{}, ErrAuthority
	}
	return verifyKafkaJournalAttestation(t.Stream, t.Destination, t.ClusterID, t.Topic, event, signed, verifier, key)
}
