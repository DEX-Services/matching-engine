package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
)

const (
	BI2XHeldObserverArchivePath = "/internal/v2/futures/bi2x/held/publication-archive"
	BI2XHeldObserverImportPath  = "/internal/v2/futures/bi2x/held/publication-import"
)

// This detached binding is provisioned to the observer workload only. A journal
// publisher's grant/token can never stand in for either client credential.
type BI2XHeldObserverWalletBinding struct {
	ApprovedReleaseDigest                                                    string
	ArchiveServerURI, ArchiveServerSPKI, ArchiveClientURI, ArchiveClientSPKI string
	ImportServerURI, ImportServerSPKI, ImportClientURI, ImportClientSPKI     string
}
type BI2XHeldSignedObserverWalletBinding struct {
	Binding   BI2XHeldObserverWalletBinding
	Signature []byte
}

func BI2XHeldObserverWalletBindingBytes(a BI2XHeldObserverWalletBinding) []byte {
	raw, _ := json.Marshal(a)
	return append([]byte("BITDX_FUTURES_V2_BI2X_HELD_OBSERVER_WALLET_V1\n"), raw...)
}

type BI2XHeldObserverWalletConfig struct {
	Archive, Import Config
	Target          SecureKafkaTarget
	VerifierKey     ed25519.PublicKey
}

func (BI2XHeldObserverWalletConfig) String() string {
	return "private BI2X receiver-only wallet configuration"
}
func (c BI2XHeldObserverWalletConfig) GoString() string           { return c.String() }
func (BI2XHeldObserverWalletConfig) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type BI2XHeldObserverWalletClient struct {
	a                     BI2XHeldPublicationApproval
	cluster, topic        string
	archiveURL, importURL string
	archive, importer     *http.Client
	verifierKey           ed25519.PublicKey
}

func NewBI2XHeldObserverWalletClient(c BI2XHeldObserverWalletConfig, release BI2XHeldSignedPublicationApproval, signed BI2XHeldSignedObserverWalletBinding, operatorKey ed25519.PublicKey) (*BI2XHeldObserverWalletClient, error) {
	a, b := release.Approval, signed.Binding
	if !bi2xPublicationApproval(release, operatorKey, c.Target, time.Now().UTC()) ||
		b.ApprovedReleaseDigest != ownedDigest(BI2XHeldPublicationReleaseBytes(a)) ||
		!ed25519.Verify(operatorKey, BI2XHeldObserverWalletBindingBytes(b), signed.Signature) ||
		len(c.VerifierKey) != ed25519.PublicKeySize || ownedDigest(c.VerifierKey) != a.VerifierDigest ||
		b.ArchiveClientURI == b.ImportClientURI || b.ArchiveClientSPKI == b.ImportClientSPKI ||
		!observerWalletDistinct(a, b.ArchiveClientURI, b.ArchiveClientSPKI) || !observerWalletDistinct(a, b.ImportClientURI, b.ImportClientSPKI) ||
		!validRecoveryDigest(b.ArchiveServerSPKI) || !validRecoveryDigest(b.ImportServerSPKI) ||
		c.Archive.WalletURI != b.ArchiveServerURI || c.Archive.WriterURI != b.ArchiveClientURI ||
		c.Import.WalletURI != b.ImportServerURI || c.Import.WriterURI != b.ImportClientURI ||
		!exactHeldClientPin(c.Archive.WriterCertPEM, c.Archive.WriterKeyPEM, b.ArchiveClientURI, b.ArchiveClientSPKI) ||
		!exactHeldClientPin(c.Import.WriterCertPEM, c.Import.WriterKeyPEM, b.ImportClientURI, b.ImportClientSPKI) {
		return nil, ErrAuthority
	}
	au, ac, e := privateAuthorityTransportWithPin(c.Archive, BI2XHeldObserverArchivePath, b.ArchiveServerSPKI)
	if e != nil {
		return nil, e
	}
	iu, ic, e := privateAuthorityTransportWithPin(c.Import, BI2XHeldObserverImportPath, b.ImportServerSPKI)
	if e != nil {
		ac.CloseIdleConnections()
		return nil, e
	}
	return &BI2XHeldObserverWalletClient{a: a, cluster: c.Target.ClusterID, topic: c.Target.Topic, archiveURL: au, importURL: iu, archive: ac, importer: ic, verifierKey: append(ed25519.PublicKey(nil), c.VerifierKey...)}, nil
}

func observerWalletDistinct(a BI2XHeldPublicationApproval, uri, pin string) bool {
	return validIdentityURI(uri) && validRecoveryDigest(pin) && uri != a.PublisherURI &&
		uri != a.JournalURI && uri != a.ObserverURI && uri != a.ProducerKafkaURI && uri != a.ObserverKafkaURI &&
		pin != a.PublisherClientSPKI && pin != a.JournalSPKI && pin != a.ObserverSPKI
}
func (c *BI2XHeldObserverWalletClient) Close() {
	if c != nil {
		c.archive.CloseIdleConnections()
		c.importer.CloseIdleConnections()
	}
}

type bi2xHeldObserverArchiveInput struct {
	Symbol             string `json:"symbol"`
	ReleaseRef         string `json:"releaseRef"`
	ReleaseEpoch       int64  `json:"releaseEpoch"`
	CheckpointRef      string `json:"checkpointRef"`
	CheckpointSequence int64  `json:"checkpointSequence"`
	SnapshotDigest     string `json:"snapshotDigest"`
	Destination        string `json:"destination"`
	ClusterID          string `json:"clusterId"`
	Topic              string `json:"topic"`
	DispatchNo         int64  `json:"dispatchNo"`
	EffectID           string `json:"effectId"`
	EventDigest        string `json:"eventDigest"`
}
type bi2xHeldObserverArchiveReply struct {
	DispatchNo  int64  `json:"dispatchNo"`
	EffectID    string `json:"effectId"`
	EventDigest string `json:"eventDigest"`
	EventHex    string `json:"eventHex"`
}
type bi2xHeldObserverImportReply struct {
	ReceiptRef string `json:"destinationReceiptRef"`
	Digest     string `json:"attestationDigest"`
}

var _ BI2XHeldReceiverJournal = (*BI2XHeldObserverWalletClient)(nil)
var _ BI2XHeldReceiverImporter = (*BI2XHeldObserverWalletClient)(nil)

func (c *BI2XHeldObserverWalletClient) matches(q KafkaDestinationReceiptQuery) bool {
	if c == nil || time.Now().Unix() >= c.a.Expires || q.Stream != c.a.Stream || q.Destination != c.a.Destination ||
		q.DispatchNo <= 0 || !validRecoveryDigest(q.EventDigest) || !kafkaLocatorMatches(q.Location, c.cluster, c.topic) {
		return false
	}
	suffix, ok := strings.CutPrefix(q.EffectID, "book-")
	if !ok {
		suffix, ok = strings.CutPrefix(q.EffectID, "close-")
	}
	return ok && validRecoveryDigest(suffix)
}
func (c *BI2XHeldObserverWalletClient) ReadExactHeldArchive(ctx context.Context, q KafkaDestinationReceiptQuery) (PublicationJournalArchive, error) {
	var z PublicationJournalArchive
	if ctx == nil || !c.matches(q) {
		return z, ErrAuthority
	}
	a := c.a
	q0 := bi2xHeldObserverArchiveInput{a.Stream.Symbol, a.Stream.ReleaseRef, a.Stream.ReleaseEpoch, a.CheckpointRef, a.CheckpointSequence,
		a.SnapshotDigest, a.Destination, c.cluster, c.topic, q.DispatchNo, q.EffectID, q.EventDigest}
	raw, e := heldObserverWalletRPC(ctx, c.archive, c.archiveURL, q0, a.Expires)
	if e != nil {
		return z, e
	}
	var p bi2xHeldObserverArchiveReply
	if !strictRecoveryJSON(raw, &p) || !exactOwnedKeys(raw, "dispatchNo", "effectId", "eventDigest", "eventHex") ||
		p.DispatchNo != q.DispatchNo || p.EffectID != q.EffectID || p.EventDigest != q.EventDigest ||
		len(p.EventHex) == 0 || len(p.EventHex) > 2*maxPublicationEvent {
		return z, ErrAuthority
	}
	event, e := hex.DecodeString(p.EventHex)
	if e != nil || hex.EncodeToString(event) != p.EventHex || ownedDigest(event) != q.EventDigest {
		return z, ErrAuthority
	}
	return PublicationJournalArchive{p.DispatchNo, p.EffectID, p.EventDigest, event}, nil
}
func (c *BI2XHeldObserverWalletClient) RecordIndependentBI2XReceipt(ctx context.Context, signed SignedKafkaDestinationEvidence) error {
	p := signed.Evidence
	if ctx == nil || !c.matches(KafkaDestinationReceiptQuery{p.Stream, p.Destination, p.EffectID, p.EventDigest, p.DispatchNo, p.Location}) ||
		p.Version != 1 || p.Verifier != c.a.Verifier {
		return ErrAuthority
	}
	payload := kafkaEvidenceBytes(p)
	if !ed25519.Verify(c.verifierKey, payload, signed.Signature) {
		return ErrAuthority
	}
	raw, e := heldObserverWalletRPC(ctx, c.importer, c.importURL, signed, c.a.Expires)
	if e != nil {
		return e
	}
	var r bi2xHeldObserverImportReply
	if !strictRecoveryJSON(raw, &r) || !exactOwnedKeys(raw, "destinationReceiptRef", "attestationDigest") ||
		r.ReceiptRef != "kafka-receipt-"+ownedDigest(payload) || r.Digest != ownedDigest(append(payload, signed.Signature...)) {
		return ErrPublicationUnknown
	}
	return nil
}
func heldObserverWalletRPC(ctx context.Context, h *http.Client, url string, q any, until int64) ([]byte, error) {
	body, e := json.Marshal(q)
	if h == nil || e != nil {
		return nil, ErrAuthority
	}
	ctx, end := context.WithDeadline(ctx, time.Unix(until, 0))
	defer end()
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if e != nil {
		return nil, ErrAuthority
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	res, e := h.Do(req)
	if e != nil {
		return nil, ErrPublicationUnknown
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 200:
	case 400, 401, 403, 409, 422:
		return nil, ErrAuthority
	default:
		return nil, ErrPublicationUnknown
	}
	med, _, merr := mime.ParseMediaType(res.Header.Get("Content-Type"))
	b, e := io.ReadAll(io.LimitReader(res.Body, maxPublicationResponse+1))
	if merr != nil || med != "application/json" || len(res.Header.Values("Content-Type")) != 1 ||
		len(res.Header.Values("Content-Encoding")) != 0 || e != nil || len(b) > maxPublicationResponse {
		return nil, ErrPublicationUnknown
	}
	return b, nil
}
