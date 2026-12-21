package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"sync"
	"time"
)

// Runs inside the independently authorized receiver workload, never the
// matcher. ReadExactHeldArchive must retrieve the canonical event bytes from
// the wallet using its independent read role, not trust bytes from publisher.
type BI2XHeldReceiverJournal interface {
	ReadExactHeldArchive(context.Context, KafkaDestinationReceiptQuery) (PublicationJournalArchive, error)
}

// The durable import is a separate capability from the wallet's publisher
// grant. Reconcile exact replay; never acknowledge before this import commits.
type BI2XHeldReceiverImporter interface {
	RecordIndependentBI2XReceipt(context.Context, SignedKafkaDestinationEvidence) error
}

type BI2XHeldReceiptObserver struct {
	mu       sync.RWMutex
	closed   bool
	a        BI2XHeldPublicationApproval
	s        secureKafkaSession
	snapshot RecoverySnapshot
	key      ed25519.PrivateKey
	store    KafkaObservedStore
	journal  BI2XHeldReceiverJournal
	importer BI2XHeldReceiverImporter
}

func NewBI2XHeldReceiptObserver(target SecureKafkaTarget, release BI2XHeldSignedPublicationApproval, operatorKey ed25519.PublicKey,
	observerCredential SecureKafkaCredentials, signingKey ed25519.PrivateKey, pin RecoveryExpectation, checkpoint BI2XHeldSignedCheckpoint, store KafkaObservedStore,
	journal BI2XHeldReceiverJournal, importer BI2XHeldReceiverImporter) (*BI2XHeldReceiptObserver, error) {
	a := release.Approval
	if !bi2xPublicationApproval(release, operatorKey, target, time.Now().UTC()) ||
		len(signingKey) != ed25519.PrivateKeySize || !bytes.Equal(signingKey, ed25519.NewKeyFromSeed(signingKey[:ed25519.SeedSize])) ||
		ownedDigest(signingKey.Public().(ed25519.PublicKey)) != a.VerifierDigest ||
		!bi2xBrokerPeer(observerCredential, a.ObserverKafkaURI) || store == nil || journal == nil || importer == nil {
		return nil, ErrAuthority
	}
	snap, e := verifyBI2XHeldPublicationCheckpoint(a, pin, checkpoint)
	if e != nil {
		return nil, e
	}
	s, e := newSecureKafkaSessionFromApprovedScope(target, a.Verifier, observerCredential)
	if e != nil {
		return nil, e
	}
	return &BI2XHeldReceiptObserver{a: a, s: s, snapshot: snap, key: append(ed25519.PrivateKey(nil), signingKey...), store: store, journal: journal, importer: importer}, nil
}

func (o *BI2XHeldReceiptObserver) Close() {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.closed {
		o.closed = true
		o.s.close()
		clear(o.key)
	}
}

func (o *BI2XHeldReceiptObserver) observe(ctx context.Context, q KafkaDestinationReceiptQuery) (SignedKafkaDestinationEvidence, error) {
	var z SignedKafkaDestinationEvidence
	o.mu.RLock()
	defer o.mu.RUnlock()
	if o.closed || ctx.Err() != nil || time.Now().Unix() >= o.a.Expires || q.Stream != o.a.Stream ||
		q.Destination != o.a.Destination || q.DispatchNo < 1 || !recoveryID.MatchString(q.EffectID) || !validRecoveryDigest(q.EventDigest) ||
		!kafkaLocatorMatches(q.Location, o.s.target.ClusterID, o.s.target.Topic) {
		return z, ErrAuthority
	}
	ctx, stop := context.WithDeadline(ctx, time.Unix(o.a.Expires, 0))
	defer stop()
	arch, e := o.journal.ReadExactHeldArchive(ctx, q)
	if e != nil {
		return z, e
	}
	if arch.DispatchNo != q.DispatchNo || arch.EffectID != q.EffectID || arch.EventHash != q.EventDigest {
		return z, ErrAuthority
	}
	v := PublicationJournalClient{stream: o.a.Stream, destination: o.a.Destination}
	event, e := v.RestoreEvent(o.snapshot, arch)
	if e != nil || !kafkaJournalEventEligible(o.a.Stream, o.a.Destination, event) {
		return z, ErrAuthority
	}
	var w publicationJournalWireEvent
	if !strictRecoveryJSON(event.archive.Exact, &w) || w.WalletWriter != o.a.WalletWriter || w.WalletWriterEpoch != o.a.WalletGeneration {
		return z, ErrAuthority
	}
	if e = o.s.verifyBroker(ctx); e != nil {
		return z, e
	}
	observed, e := observeKafkaJournalEvent(ctx, o.s.client, o.a.Stream, o.a.Destination, o.s.target.ClusterID, o.s.target.Topic,
		o.a.Verifier, o.key, o.store, event, q.Location)
	if e != nil {
		return z, e
	}
	if e = o.importer.RecordIndependentBI2XReceipt(ctx, observed); e != nil {
		return z, ErrPublicationUnknown
	}
	return observed, nil
}

// Handler deliberately does not listen and is not mounted in main. It accepts
// only the pinned mTLS publisher. The caller supplies a Kafka location, never
// bytes or a private key capable of authorizing a wallet acknowledgement.
func (o *BI2XHeldReceiptObserver) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path != BI2XHeldDestinationReceiptPath || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", 405)
			return
		}
		if o == nil || r.TLS == nil || r.TLS.Version < tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 ||
			len(r.TLS.PeerCertificates) == 0 || !bytes.Equal(r.TLS.VerifiedChains[0][0].Raw, r.TLS.PeerCertificates[0].Raw) ||
			!exactIdentity(r.TLS.PeerCertificates[0], o.a.PublisherURI) ||
			ownedDigest(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo) != o.a.PublisherClientSPKI {
			http.Error(w, "publisher identity unavailable", 403)
			return
		}
		mt, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e != nil || mt != "application/json" || len(r.Header.Values("Content-Type")) != 1 ||
			len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Origin")) != 0 ||
			len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 {
			http.Error(w, "invalid exact receipt query", 400)
			return
		}
		body, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		var q KafkaDestinationReceiptQuery
		if e != nil || !strictRecoveryJSON(body, &q) {
			http.Error(w, "invalid exact receipt query", 400)
			return
		}
		out, e := o.observe(r.Context(), q)
		if e != nil {
			http.Error(w, "independent receipt unconfirmed", 503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}
}
