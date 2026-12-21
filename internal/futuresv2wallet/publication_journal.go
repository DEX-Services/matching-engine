package futuresv2wallet

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/dex/matching-engine/internal/futuresv2scope"
)

const (
	PublicationJournalPath = "/internal/v2/futures/publication-authority"
	PublisherEpochHeader   = "X-BitDx-Publisher-Epoch"
	PublisherTokenHeader   = "X-BitDx-Publisher-Token"
	maxPublicationResponse = 36 << 10
	maxPublicationEvent    = 16 << 10
)

var destinationReference = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}$`)

// PublicationJournalConfig has a dedicated publisher client certificate. It
// cannot authorize orders, and an instance is not installed by standard startup.
type PublicationJournalConfig struct {
	Origin, ServerName, AuthorityURI, PublisherURI string
	ServerCAPEM, PublisherCertPEM, PublisherKeyPEM []byte
	Stream                                         PublicationStream
	Destination                                    string
}

func (PublicationJournalConfig) String() string {
	return "private Futures V2 publication transport configuration"
}
func (c PublicationJournalConfig) GoString() string           { return c.String() }
func (PublicationJournalConfig) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type PublicationJournalLease struct {
	stream                       PublicationStream
	destination, identity, token string
	epoch                        int64
}

func (PublicationJournalLease) String() string {
	return "private exact-recipient Futures V2 publication lease"
}
func (l PublicationJournalLease) GoString() string { return l.String() }

func NewPublicationJournalLease(stream PublicationStream, destination, publisherURI string, epoch int64, token string) (PublicationJournalLease, error) {
	if !validPublicationStream(stream) || !recoveryID.MatchString(destination) || !validIdentityURI(publisherURI) ||
		epoch < 1 || !leaseToken.MatchString(token) {
		return PublicationJournalLease{}, ErrAuthority
	}
	return PublicationJournalLease{stream, destination, publisherURI, token, epoch}, nil
}

func validPublicationStream(s PublicationStream) bool {
	return futuresv2scope.EligibleContract(s.Symbol) && recoveryID.MatchString(s.ReleaseRef) && s.ReleaseEpoch > 0
}

type PublicationJournalClient struct {
	url, identity, destination string
	stream                     PublicationStream
	http                       *http.Client
}

func NewPublicationJournalClient(c PublicationJournalConfig) (*PublicationJournalClient, error) {
	if !validPublicationStream(c.Stream) || !recoveryID.MatchString(c.Destination) {
		return nil, ErrAuthority
	}
	target, transport, err := privateAuthorityTransport(Config{Origin: c.Origin, ServerName: c.ServerName, WalletURI: c.AuthorityURI, WriterURI: c.PublisherURI,
		ServerCAPEM: c.ServerCAPEM, WriterCertPEM: c.PublisherCertPEM, WriterKeyPEM: c.PublisherKeyPEM}, PublicationJournalPath)
	if err != nil {
		return nil, err
	}
	return &PublicationJournalClient{target, c.PublisherURI, c.Destination, c.Stream, transport}, nil
}

func (c *PublicationJournalClient) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}

func (c *PublicationJournalClient) matches(l PublicationJournalLease) bool {
	return c != nil && c.http != nil && c.stream == l.stream && c.identity == l.identity && c.destination == l.destination &&
		l.epoch > 0 && leaseToken.MatchString(l.token)
}

type publicationJournalRequest struct {
	Operation             string `json:"operation"`
	Symbol                string `json:"symbol"`
	DispatchNo            int64  `json:"dispatchNo,omitempty"`
	EffectID              string `json:"effectId,omitempty"`
	EventDigest           string `json:"eventDigest,omitempty"`
	DestinationReceiptRef string `json:"destinationReceiptRef,omitempty"`
	AttestationDigest     string `json:"attestationDigest,omitempty"`
}

type publicationJournalReply struct {
	Cursor                *int64 `json:"cursor,omitempty"`
	Destination           string `json:"destination,omitempty"`
	DispatchNo            int64  `json:"dispatchNo,omitempty"`
	EffectID              string `json:"effectId,omitempty"`
	EventHex              string `json:"eventHex,omitempty"`
	EventDigest           string `json:"eventDigest,omitempty"`
	Status                string `json:"status,omitempty"`
	DestinationReceiptRef string `json:"destinationReceiptRef,omitempty"`
	GrantEpoch            int64  `json:"grantEpoch,omitempty"`
	Replayed              *bool  `json:"replayed,omitempty"`
}

type publicationJournalWireEvent struct {
	Version             int    `json:"version"`
	Kind                string `json:"kind"`
	ReleaseRef          string `json:"releaseRef"`
	ReleaseEpoch        int64  `json:"releaseEpoch"`
	Symbol              string `json:"symbol"`
	Destination         string `json:"destination"`
	EffectID            string `json:"effectId"`
	EvidenceID          string `json:"evidenceId"`
	TradeID             string `json:"tradeId"`
	CandidateDigest     string `json:"candidateDigest"`
	WalletCommandDigest string `json:"walletCommandDigest"`
	ExecutedAt          string `json:"executedAt"`
	WalletWriter        string `json:"walletWriter"`
	WalletWriterEpoch   int64  `json:"walletWriterEpoch"`
}

// PublicationJournalArchive is an untrusted exact-byte record the operator's
// durable relay storage can save before acting. Restoring it never implies
// delivery. It must match current signed canonical wallet outbox evidence.
type PublicationJournalArchive struct {
	DispatchNo          int64
	EffectID, EventHash string
	Exact               []byte
}

type PublicationJournalEvent struct {
	archive     PublicationJournalArchive
	stream      PublicationStream
	destination string
	reference   PublicationReference
	expiresAt   time.Time
}

func (e PublicationJournalEvent) Reference() PublicationReference { return e.reference }
func (e PublicationJournalEvent) Archive() PublicationJournalArchive {
	a := e.archive
	a.Exact = bytes.Clone(a.Exact)
	return a
}

type PublicationJournalHead struct {
	Cursor int64 // intake/reconciliation order only; never matching chronology
	Event  *PublicationJournalEvent
}

// DestinationAttestation references evidence already recorded by a separately
// authorized verifier. No proof is ingested and nothing is sent to a broker
// through this client. The wallet must independently match the exact evidence.
type DestinationAttestation struct {
	DestinationReceiptRef, AttestationDigest string
}

type PublicationJournalAck struct {
	DispatchNo, OriginalGrantEpoch             int64
	EffectID, EventHash, DestinationReceiptRef string
	Replayed                                   bool
}

func (c *PublicationJournalClient) RestoreEvent(s RecoverySnapshot, a PublicationJournalArchive) (PublicationJournalEvent, error) {
	var zero PublicationJournalEvent
	if c == nil || s.publication == nil || c.stream != s.publication.stream || !s.publication.expiresAt.After(time.Now().UTC()) ||
		a.DispatchNo < 1 || len(a.Exact) == 0 || len(a.Exact) > maxPublicationEvent || !validRecoveryDigest(a.EventHash) ||
		ownedDigest(a.Exact) != a.EventHash || !recoveryID.MatchString(a.EffectID) {
		return zero, ErrAuthority
	}
	var w publicationJournalWireEvent
	if !strictRecoveryJSON(a.Exact, &w) || !exactOwnedKeys(a.Exact, "version", "kind", "releaseRef", "releaseEpoch", "symbol", "destination",
		"effectId", "evidenceId", "tradeId", "candidateDigest", "walletCommandDigest", "executedAt", "walletWriter", "walletWriterEpoch") ||
		w.Version != 1 || w.ReleaseRef != c.stream.ReleaseRef ||
		w.ReleaseEpoch != c.stream.ReleaseEpoch || w.Symbol != c.stream.Symbol || w.Destination != c.destination || w.EffectID != a.EffectID ||
		!validRecoveryDigest(w.CandidateDigest) ||
		!validRecoveryDigest(w.WalletCommandDigest) || !recoveryID.MatchString(w.TradeID) ||
		!recoveryID.MatchString(w.WalletWriter) || w.WalletWriterEpoch < 1 {
		return zero, ErrAuthority
	}
	if when, e := time.Parse(time.RFC3339Nano, w.ExecutedAt); e != nil || when.IsZero() || !strings.HasSuffix(w.ExecutedAt, "Z") {
		return zero, ErrAuthority
	}
	kind, effectPrefix, evidencePrefix := "", "", ""
	switch w.Kind {
	case "owned-opening-receipt":
		kind, effectPrefix, evidencePrefix = "opening", "book-", "own-fill-"
	case "owned-closing-receipt":
		kind, effectPrefix, evidencePrefix = "closing", "close-", "approved-close-"
	default:
		return zero, ErrAuthority
	}
	if suffix, ok := strings.CutPrefix(w.EffectID, effectPrefix); !ok || !validRecoveryDigest(suffix) ||
		w.EvidenceID != evidencePrefix+w.CandidateDigest {
		return zero, ErrAuthority
	}
	r := PublicationReference{Stream: c.stream, EffectID: w.EffectID, TradeID: w.TradeID, CandidateSHA256: w.CandidateDigest,
		CommandSHA256: w.WalletCommandDigest, Kind: kind}
	for _, candidate := range s.publication.refs {
		if r == candidate {
			a.Exact = bytes.Clone(a.Exact)
			return PublicationJournalEvent{archive: a, stream: c.stream, destination: c.destination, reference: r, expiresAt: s.publication.expiresAt}, nil
		}
	}
	return zero, ErrAuthority
}

func (c *PublicationJournalClient) ReadHead(ctx context.Context, l PublicationJournalLease, snapshot RecoverySnapshot, minCursor int64) (PublicationJournalHead, error) {
	var zero PublicationJournalHead
	if !c.matches(l) || snapshot.publication == nil || snapshot.publication.stream != c.stream ||
		!snapshot.publication.expiresAt.After(time.Now().UTC()) || minCursor < 0 {
		return zero, ErrAuthority
	}
	r, wire, e := c.request(ctx, l, publicationJournalRequest{Operation: "read", Symbol: c.stream.Symbol})
	if e != nil {
		return zero, e
	}
	if r.Cursor == nil || *r.Cursor < minCursor || r.Destination != c.destination {
		return zero, ErrAuthority
	}
	if r.DispatchNo == 0 {
		if !exactOwnedKeys(wire, "cursor", "destination") {
			return zero, ErrAuthority
		}
		return PublicationJournalHead{Cursor: *r.Cursor}, nil
	}
	if *r.Cursor == math.MaxInt64 || r.DispatchNo != *r.Cursor+1 || !exactOwnedKeys(wire, "cursor", "destination", "dispatchNo", "effectId", "eventHex", "eventDigest") ||
		len(r.EventHex) == 0 || len(r.EventHex) > 2*maxPublicationEvent {
		return zero, ErrAuthority
	}
	raw, e := hex.DecodeString(r.EventHex)
	if e != nil || hex.EncodeToString(raw) != r.EventHex {
		return zero, ErrAuthority
	}
	event, e := c.RestoreEvent(snapshot, PublicationJournalArchive{r.DispatchNo, r.EffectID, r.EventDigest, raw})
	if e != nil {
		return zero, e
	}
	return PublicationJournalHead{Cursor: *r.Cursor, Event: &event}, nil
}

func (c *PublicationJournalClient) Acknowledge(ctx context.Context, l PublicationJournalLease, event PublicationJournalEvent, att DestinationAttestation) (PublicationJournalAck, error) {
	var zero PublicationJournalAck
	if !c.matches(l) || event.stream != c.stream || event.destination != c.destination || !event.expiresAt.After(time.Now().UTC()) ||
		!destinationReference.MatchString(att.DestinationReceiptRef) || !validRecoveryDigest(att.AttestationDigest) {
		return zero, ErrAuthority
	}
	eventID := event.archive
	r, raw, e := c.request(ctx, l, publicationJournalRequest{Operation: "ack", Symbol: c.stream.Symbol, DispatchNo: eventID.DispatchNo,
		EffectID: eventID.EffectID, EventDigest: eventID.EventHash, DestinationReceiptRef: att.DestinationReceiptRef, AttestationDigest: att.AttestationDigest})
	if e != nil {
		return zero, e
	}
	if !exactOwnedKeys(raw, "dispatchNo", "effectId", "eventDigest", "status", "destinationReceiptRef", "grantEpoch", "replayed") ||
		r.DispatchNo != eventID.DispatchNo || r.EffectID != eventID.EffectID || r.EventDigest != eventID.EventHash ||
		r.Status != "attestation-recorded" || r.DestinationReceiptRef != att.DestinationReceiptRef || r.Replayed == nil ||
		r.GrantEpoch <= 0 || r.GrantEpoch > l.epoch || (!*r.Replayed && r.GrantEpoch != l.epoch) {
		return zero, ErrPublicationUnknown
	}
	return PublicationJournalAck{DispatchNo: r.DispatchNo, OriginalGrantEpoch: r.GrantEpoch, EffectID: r.EffectID,
		EventHash: r.EventDigest, DestinationReceiptRef: r.DestinationReceiptRef, Replayed: *r.Replayed}, nil
}

// Deliberately no automatic retry: the operator must keep the exact archived
// event and separately recorded attestation, then reconcile at the current
// grant. A later rejection is not evidence that an earlier ack didn't commit.
func (c *PublicationJournalClient) request(ctx context.Context, l PublicationJournalLease, q publicationJournalRequest) (publicationJournalReply, []byte, error) {
	var zero publicationJournalReply
	if ctx == nil || !c.matches(l) {
		return zero, nil, ErrAuthority
	}
	arg, _ := json.Marshal(q)
	ctx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(arg))
	if err != nil {
		return zero, nil, ErrAuthority
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(PublisherEpochHeader, strconv.FormatInt(l.epoch, 10))
	req.Header.Set(PublisherTokenHeader, l.token)
	res, err := c.http.Do(req)
	if err != nil {
		return zero, nil, ErrPublicationUnknown
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusConflict, http.StatusUnprocessableEntity:
		return zero, nil, ErrAuthority
	case http.StatusOK:
	default:
		return zero, nil, ErrPublicationUnknown
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxPublicationResponse+1))
	media, _, mimeErr := mime.ParseMediaType(res.Header.Get("Content-Type"))
	var reply publicationJournalReply
	if err != nil || len(raw) > maxPublicationResponse || mimeErr != nil || media != "application/json" ||
		len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || !strictRecoveryJSON(raw, &reply) {
		return zero, nil, ErrPublicationUnknown
	}
	return reply, raw, nil
}
