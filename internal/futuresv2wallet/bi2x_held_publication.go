package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	BI2XHeldPublicationJournalPath = "/internal/v2/futures/bi2x/held/publication-authority"
	BI2XHeldDestinationReceiptPath = "/internal/v2/futures/bi2x/held/destination/receipt"
	bi2xHeldTopicPrefix            = "bitdx-v2-execution-bi2x-"
)

func bi2xHeldTarget(t SecureKafkaTarget) bool {
	return t.Stream.Symbol == BI2XHeldSymbol && t.Stream.ReleaseEpoch > 0 &&
		recoveryID.MatchString(t.Stream.ReleaseRef) && strings.HasPrefix(t.Topic, bi2xHeldTopicPrefix) &&
		len(t.Topic) > len(bi2xHeldTopicPrefix) && t.validBrokerTarget()
}

// Independently signed exact release policy. This does not install any
// wallet/Kafka/receiver permissions; those are still checked by each service.
// No operator signing key, receiver signing key or writer secret is accepted
// by the relay: the wallet's checkpoint reader is already scoped separately.
type BI2XHeldPublicationApproval struct {
	Version                                                                                   int
	Stream                                                                                    PublicationStream
	Destination, RoutingDigest                                                                string
	JournalURI, JournalSPKI, ObserverURI, ObserverSPKI, PublisherURI, PublisherClientSPKI     string
	Producer, ProducerKafkaURI, ObserverKafkaURI, Verifier, VerifierDigest                    string
	CheckpointSignerDigest, CheckpointRef, SnapshotDigest, WalletWriter, PublisherLeaseDigest string
	WalletGeneration, PublisherEpoch, CheckpointSequence, CursorFloor                         int64
	NotBefore, Expires                                                                        int64
}
type BI2XHeldSignedPublicationApproval struct {
	Approval  BI2XHeldPublicationApproval
	Signature []byte
}

// BI2XHeldPublicationReleaseBytes is a protocol serializer, not an issuer.
func BI2XHeldPublicationReleaseBytes(a BI2XHeldPublicationApproval) []byte {
	b, _ := json.Marshal(a)
	return append([]byte("BITDX_FUTURES_V2_BI2X_HELD_PUBLICATION_RELEASE_V1\n"), b...)
}

func BI2XHeldPublicationRoutingDigest(t SecureKafkaTarget) string {
	t.Brokers = append([]string(nil), t.Brokers...)
	slices.Sort(t.Brokers)
	b, _ := json.Marshal(t)
	return ownedDigest(b)
}

func bi2xPublicationApproval(v BI2XHeldSignedPublicationApproval, k ed25519.PublicKey, t SecureKafkaTarget, now time.Time) bool {
	a := v.Approval
	if !bi2xHeldTarget(t) || now.IsZero() || len(k) != ed25519.PublicKeySize || bytes.Equal(k, make([]byte, ed25519.PublicKeySize)) ||
		len(v.Signature) != ed25519.SignatureSize || a.Version != 1 || a.Stream != t.Stream || a.Destination != t.Destination ||
		a.RoutingDigest != BI2XHeldPublicationRoutingDigest(t) || a.NotBefore <= 0 || a.NotBefore > now.Unix() ||
		a.Expires <= now.Unix() || a.Expires-a.NotBefore > 900 ||
		a.CursorFloor < 0 || a.CheckpointSequence < 1 || !recoveryID.MatchString(a.CheckpointRef) || a.WalletGeneration < 1 || a.PublisherEpoch < 1 || !writerID.MatchString(a.WalletWriter) ||
		!recoveryID.MatchString(a.Producer) || !recoveryID.MatchString(a.Verifier) || a.Producer == a.Verifier {
		return false
	}
	seen := map[string]bool{}
	for _, uri := range []string{a.JournalURI, a.ObserverURI, a.PublisherURI, a.ProducerKafkaURI, a.ObserverKafkaURI} {
		if !validIdentityURI(uri) || seen[uri] {
			return false
		}
		seen[uri] = true
	}
	for _, d := range []string{a.JournalSPKI, a.ObserverSPKI, a.PublisherClientSPKI, a.VerifierDigest, a.CheckpointSignerDigest, a.SnapshotDigest, a.PublisherLeaseDigest} {
		if !validRecoveryDigest(d) {
			return false
		}
	}
	if a.JournalSPKI == a.ObserverSPKI || a.PublisherClientSPKI == a.JournalSPKI || a.PublisherClientSPKI == a.ObserverSPKI || a.VerifierDigest == a.CheckpointSignerDigest ||
		a.VerifierDigest == ownedDigest(k) || a.CheckpointSignerDigest == ownedDigest(k) {
		return false
	}
	return ed25519.Verify(k, BI2XHeldPublicationReleaseBytes(a), v.Signature)
}

func exactHeldClientPin(certPEM, keyPEM []byte, uri, digest string) bool {
	p, e := tls.X509KeyPair(certPEM, keyPEM)
	return e == nil && p.Leaf != nil && exactIdentity(p.Leaf, uri) && ownedDigest(p.Leaf.RawSubjectPublicKeyInfo) == digest
}

func bi2xBrokerPeer(c SecureKafkaCredentials, uri string) bool {
	if c.SCRAMUser != "" || c.SCRAMPassword != "" || !validIdentityURI(uri) {
		return false
	}
	p, e := tls.X509KeyPair(c.ClientCertPEM, c.ClientKeyPEM)
	return e == nil && p.Leaf != nil && exactIdentity(p.Leaf, uri)
}

// The verified snapshot can be provisioned out of band without giving the
// publisher or observer a matcher/write identity or writer lease token.
type BI2XHeldSignedCheckpoint struct {
	Sequence                      int64
	Snapshot, Manifest, Signature []byte
}

func verifyBI2XHeldPublicationCheckpoint(a BI2XHeldPublicationApproval, pin RecoveryExpectation, w BI2XHeldSignedCheckpoint) (RecoverySnapshot, error) {
	var z RecoverySnapshot
	if pin.ReleaseRef != a.Stream.ReleaseRef || pin.ReleaseEpoch != a.Stream.ReleaseEpoch ||
		pin.CheckpointRef != a.CheckpointRef || pin.SnapshotSHA256 != a.SnapshotDigest || pin.Sequence != a.CheckpointSequence ||
		w.Sequence != pin.Sequence || ownedDigest(pin.Signer) != a.CheckpointSignerDigest {
		return z, ErrAuthority
	}
	identity := Lease{symbol: BI2XHeldSymbol, owner: a.WalletWriter, epoch: a.WalletGeneration}
	s, e := verifyRecoverySnapshot(recoveryEnvelope{Sequence: w.Sequence, Snapshot: w.Snapshot, Manifest: w.Manifest, Signature: w.Signature}, identity, pin, time.Now().UTC())
	if e != nil {
		return z, e
	}
	return narrowBI2XSnapshot(s, true, true)
}

type BI2XHeldPublicationConfig struct {
	Target              SecureKafkaTarget
	Journal             PublicationJournalConfig
	Destination         KafkaDestinationClientConfig
	ProducerCredentials SecureKafkaCredentials
	PublisherToken      string
	RecoveryPin         RecoveryExpectation
	Checkpoint          BI2XHeldSignedCheckpoint
}

func (BI2XHeldPublicationConfig) String() string {
	return "private dedicated BI2X publication transport configuration"
}
func (c BI2XHeldPublicationConfig) GoString() string           { return c.String() }
func (BI2XHeldPublicationConfig) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

// BI2XHeldPublication has no matcher/order, generic stock or legacy fallback.
// It is deliberately not constructed by normal startup.
type BI2XHeldPublication struct {
	mu       sync.Mutex
	closed   bool
	floor    int64
	a        BI2XHeldPublicationApproval
	snapshot RecoverySnapshot
	journal  *PublicationJournalClient
	observe  *KafkaDestinationClient
	producer secureKafkaSession
	lease    PublicationJournalLease
}

func NewBI2XHeldPublication(c BI2XHeldPublicationConfig, v BI2XHeldSignedPublicationApproval, operatorKey ed25519.PublicKey) (*BI2XHeldPublication, error) {
	t := c.Target
	a := v.Approval
	j, d := c.Journal, c.Destination
	if !bi2xPublicationApproval(v, operatorKey, t, time.Now().UTC()) ||
		j.Stream != a.Stream || j.Destination != a.Destination || j.AuthorityURI != a.JournalURI || j.PublisherURI != a.PublisherURI ||
		d.ObserverURI != a.ObserverURI || d.PublisherURI != a.PublisherURI || d.Origin == j.Origin || d.Verifier != a.Verifier ||
		!exactHeldClientPin(j.PublisherCertPEM, j.PublisherKeyPEM, a.PublisherURI, a.PublisherClientSPKI) ||
		!exactHeldClientPin(d.PublisherCertPEM, d.PublisherKeyPEM, a.PublisherURI, a.PublisherClientSPKI) || !bi2xHeldTarget(d.Target) ||
		BI2XHeldPublicationRoutingDigest(d.Target) != a.RoutingDigest || len(d.VerifierKey) != ed25519.PublicKeySize ||
		ownedDigest(d.VerifierKey) != a.VerifierDigest ||
		!leaseToken.MatchString(c.PublisherToken) || ownedDigest([]byte(c.PublisherToken)) != a.PublisherLeaseDigest ||
		!bi2xBrokerPeer(c.ProducerCredentials, a.ProducerKafkaURI) {
		return nil, ErrAuthority
	}
	s, e := verifyBI2XHeldPublicationCheckpoint(a, c.RecoveryPin, c.Checkpoint)
	if e != nil {
		return nil, e
	}
	ju, jt, e := privateAuthorityTransportWithPin(Config{Origin: j.Origin, ServerName: j.ServerName, WalletURI: j.AuthorityURI, WriterURI: j.PublisherURI,
		ServerCAPEM: j.ServerCAPEM, WriterCertPEM: j.PublisherCertPEM, WriterKeyPEM: j.PublisherKeyPEM}, BI2XHeldPublicationJournalPath, a.JournalSPKI)
	if e != nil {
		return nil, e
	}
	ou, ot, e := privateAuthorityTransportWithPin(Config{Origin: d.Origin, ServerName: d.ServerName, WalletURI: d.ObserverURI, WriterURI: d.PublisherURI,
		ServerCAPEM: d.ServerCAPEM, WriterCertPEM: d.PublisherCertPEM, WriterKeyPEM: d.PublisherKeyPEM}, BI2XHeldDestinationReceiptPath, a.ObserverSPKI)
	if e != nil {
		jt.CloseIdleConnections()
		return nil, e
	}
	producer, e := newSecureKafkaSessionFromApprovedScope(t, a.Producer, c.ProducerCredentials)
	if e != nil {
		jt.CloseIdleConnections()
		ot.CloseIdleConnections()
		return nil, e
	}
	t.Brokers = append([]string(nil), t.Brokers...)
	return &BI2XHeldPublication{a: a, floor: a.CursorFloor, snapshot: s,
		journal:  &PublicationJournalClient{url: ju, identity: j.PublisherURI, destination: j.Destination, stream: j.Stream, http: jt},
		observe:  &KafkaDestinationClient{url: ou, http: ot, target: t, verifier: a.Verifier, key: append(ed25519.PublicKey(nil), d.VerifierKey...)},
		producer: producer, lease: PublicationJournalLease{stream: a.Stream, destination: a.Destination, identity: a.PublisherURI, token: c.PublisherToken, epoch: a.PublisherEpoch}}, nil
}

func (p *BI2XHeldPublication) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed {
		p.closed = true
		p.journal.Close()
		p.observe.Close()
		p.producer.close()
	}
}

func verifyBI2XHeldKafkaReceipt(t SecureKafkaTarget, e PublicationJournalEvent, s SignedKafkaDestinationEvidence, verifier string, key ed25519.PublicKey) (DestinationAttestation, error) {
	if !bi2xHeldTarget(t) || !kafkaJournalEventEligible(t.Stream, t.Destination, e) {
		return DestinationAttestation{}, ErrAuthority
	}
	return verifyKafkaJournalAttestation(t.Stream, t.Destination, t.ClusterID, t.Topic, e, s, verifier, key)
}

// Step processes one exact persisted outbox head from a pinned signed wallet
// snapshot. A broker ack cannot move the durable cursor. The independent
// importing service must have already recorded the verified receipt with the
// canonical wallet, which validates it again during the dedicated ack.
func (p *BI2XHeldPublication) Step(ctx context.Context) (int64, bool, error) {
	if p == nil || ctx == nil {
		return 0, false, ErrAuthority
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || ctx.Err() != nil || time.Now().Unix() >= p.a.Expires {
		return p.floor, false, ErrAuthority
	}
	ctx, stop := context.WithDeadline(ctx, time.Unix(p.a.Expires, 0))
	defer stop()
	s := p.snapshot
	h, e := p.journal.ReadHead(ctx, p.lease, s, p.floor)
	if e != nil {
		return p.floor, false, e
	}
	if h.Cursor > int64(len(s.Outbox)) || (h.Event == nil && h.Cursor != int64(len(s.Outbox))) ||
		(h.Event != nil && h.Cursor >= int64(len(s.Outbox))) {
		return p.floor, false, ErrAuthority
	}
	p.floor = h.Cursor
	if h.Event == nil {
		return p.floor, true, nil
	}
	event := *h.Event
	if !kafkaJournalEventEligible(p.a.Stream, p.a.Destination, event) {
		return p.floor, false, ErrAuthority
	}
	// Exact held writer generation only. General cross-generation event
	// provenance requires a separately signed historical writer protocol.
	var w publicationJournalWireEvent
	if !strictRecoveryJSON(event.archive.Exact, &w) || w.WalletWriter != p.a.WalletWriter || w.WalletWriterEpoch != p.a.WalletGeneration {
		return p.floor, false, ErrAuthority
	}
	if e = p.producer.verifyBroker(ctx); e != nil {
		return p.floor, false, e
	}
	at, e := produceKafkaJournalEvent(ctx, p.producer.client, p.producer.target.ClusterID, p.producer.target.Topic, event)
	if e != nil {
		return p.floor, false, e
	}
	receipt, e := p.observe.observeWith(ctx, event, at, verifyBI2XHeldKafkaReceipt)
	if e != nil {
		return p.floor, false, e
	}
	att, e := verifyBI2XHeldKafkaReceipt(p.producer.target, event, receipt, p.a.Verifier, p.observe.key)
	if e != nil {
		return p.floor, false, e
	}
	ack, e := p.journal.Acknowledge(ctx, p.lease, event, att)
	if e != nil || ack.DispatchNo != p.floor+1 {
		return p.floor, false, ErrPublicationUnknown
	}
	p.floor = ack.DispatchNo
	return p.floor, p.floor == int64(len(s.Outbox)), nil
}

// AssertHeldCaughtUp is a read-only startup check, never a publisher Step.
// The exact journal head must already have independently acknowledged every
// entry of the separately approved, current held BI2X wallet snapshot.
func (p *BI2XHeldPublication) AssertHeldCaughtUp(ctx context.Context, s BI2XHeldRecoverySnapshot, expectedCursor int64) error {
	if p == nil || ctx == nil {
		return ErrAuthority
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	a := p.a
	if p.closed || ctx.Err() != nil || time.Now().Unix() >= a.Expires ||
		s.Symbol != BI2XHeldSymbol || s.Release != a.Stream.ReleaseRef || s.ReleaseEpoch != a.Stream.ReleaseEpoch ||
		s.Writer != a.WalletWriter || s.WriterGeneration != a.WalletGeneration || s.Checkpoint != a.CheckpointRef ||
		s.Digest != a.SnapshotDigest || s.Sequence != a.CheckpointSequence || expectedCursor != int64(len(s.Outbox)) ||
		expectedCursor < p.floor {
		return ErrAuthority
	}
	limited, stop := context.WithDeadline(ctx, time.Unix(a.Expires, 0))
	defer stop()
	h, e := p.journal.ReadHead(limited, p.lease, p.snapshot, expectedCursor)
	if e != nil || h.Cursor != expectedCursor || h.Event != nil || p.producer.verifyBroker(limited) != nil {
		return ErrAuthority
	}
	return nil
}
