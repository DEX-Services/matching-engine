package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"time"
)

// KafkaDestinationReceiptPath belongs to the independently authorized importing
// service, not to the publishing matcher or the wallet's journal API.
const KafkaDestinationReceiptPath = "/internal/v2/futures/destination/receipt"

type KafkaDestinationClientConfig struct {
	Origin, ServerName, ObserverURI, PublisherURI  string
	ServerCAPEM, PublisherCertPEM, PublisherKeyPEM []byte
	Target                                         SecureKafkaTarget
	Verifier                                       string
	VerifierKey                                    ed25519.PublicKey
}

func (KafkaDestinationClientConfig) String() string {
	return "private Futures V2 receipt transport configuration"
}
func (c KafkaDestinationClientConfig) GoString() string           { return c.String() }
func (KafkaDestinationClientConfig) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type KafkaDestinationReceiptQuery struct {
	Stream                             PublicationStream
	Destination, EffectID, EventDigest string
	DispatchNo                         int64
	Location                           KafkaPublicationLocator
}

type KafkaDestinationClient struct {
	url      string
	http     *http.Client
	target   SecureKafkaTarget
	verifier string
	key      ed25519.PublicKey
}

func NewKafkaDestinationClient(c KafkaDestinationClientConfig) (*KafkaDestinationClient, error) {
	if !c.Target.valid() || !recoveryID.MatchString(c.Verifier) || len(c.VerifierKey) != ed25519.PublicKeySize ||
		bytes.Equal(c.VerifierKey, make([]byte, ed25519.PublicKeySize)) {
		return nil, ErrAuthority
	}
	u, transport, e := privateAuthorityTransport(Config{Origin: c.Origin, ServerName: c.ServerName, WalletURI: c.ObserverURI,
		WriterURI: c.PublisherURI, ServerCAPEM: c.ServerCAPEM, WriterCertPEM: c.PublisherCertPEM, WriterKeyPEM: c.PublisherKeyPEM}, KafkaDestinationReceiptPath)
	if e != nil {
		return nil, e
	}
	t := c.Target
	t.Brokers = append([]string(nil), t.Brokers...)
	return &KafkaDestinationClient{u, transport, t, c.Verifier, append(ed25519.PublicKey(nil), c.VerifierKey...)}, nil
}

func (c *KafkaDestinationClient) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}

func (c *KafkaDestinationClient) Observe(ctx context.Context, e PublicationJournalEvent, at KafkaPublicationLocator) (SignedKafkaDestinationEvidence, error) {
	return c.observeWith(ctx, e, at, VerifySecureKafkaDestinationAttestation)
}

func (c *KafkaDestinationClient) observeWith(ctx context.Context, e PublicationJournalEvent, at KafkaPublicationLocator,
	verify func(SecureKafkaTarget, PublicationJournalEvent, SignedKafkaDestinationEvidence, string, ed25519.PublicKey) (DestinationAttestation, error)) (SignedKafkaDestinationEvidence, error) {
	var zero SignedKafkaDestinationEvidence
	if c == nil || c.http == nil || ctx == nil || verify == nil || !kafkaLocatorMatches(at, c.target.ClusterID, c.target.Topic) ||
		!kafkaJournalEventEligible(c.target.Stream, c.target.Destination, e) {
		return zero, ErrAuthority
	}
	raw := e.Archive()
	payload, err := json.Marshal(KafkaDestinationReceiptQuery{c.target.Stream, c.target.Destination, raw.EffectID, raw.EventHash, raw.DispatchNo, at})
	if err != nil {
		return zero, ErrAuthority
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(payload))
	if err != nil {
		return zero, ErrAuthority
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return zero, ErrPublicationUnknown
	}
	defer res.Body.Close()
	m, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || err != nil || m != "application/json" || len(res.Header.Values("Content-Encoding")) != 0 {
		return zero, ErrPublicationUnknown
	}
	reply, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	var signed SignedKafkaDestinationEvidence
	if err != nil || len(reply) == 0 || len(reply) > maxResponse || !strictRecoveryJSON(reply, &signed) {
		return zero, ErrPublicationUnknown
	}
	// First-observation evidence may point to the earlier durable location
	// following a physical retry. It must still be exact signed logical evidence.
	if _, err := verify(c.target, e, signed, c.verifier, c.key); err != nil {
		return zero, ErrAuthority
	}
	return signed, nil
}
