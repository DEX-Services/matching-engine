package main

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
)

const standardV2BI2XHeldRuntimeFile = "bi2x-held-runtime.json"

const (
	bi2xRuntimeOff       = "NOT_CONFIGURED"
	bi2xRuntimeWithheld  = "HELD_RUNTIME_PROOF_WITHHELD"
	bi2xRuntimeReadProof = "HELD_RECOVERY_AND_JOURNAL_BROKER_READ_PROVED"
)

// Exact root-hash-bound DTO. Preparation validates the atomic write client
// shape but discards it without a request. No secrets or client are returned
// by runtime status. The normal process retains only read-proof functions.
type standardV2OperatorBI2XHeldRuntime struct {
	Version          int
	HostRef, Release string
	HeldOnly         bool
	Atomic           standardV2OperatorBI2XAtomicRuntime
	Publication      standardV2OperatorBI2XPublicationRuntime
}
type standardV2OperatorBI2XAtomicRuntime struct {
	Wallet                                             standardV2OperatorTLS
	ServerSPKI, Writer, LeaseToken, LeaseSHA256        string
	WriterGeneration                                   int64
	PlacementSigner                                    ed25519.PublicKey
	PlacementSignerSHA, MarkSignerSHA, IntentSignerSHA string
}
type standardV2OperatorBI2XPublicationRuntime struct {
	Journal, Observer        standardV2OperatorTLS
	Kafka                    wallet.SecureKafkaTarget
	KafkaAuth                standardV2OperatorKafkaAuth
	PublisherToken           string
	OperatorKey, VerifierKey ed25519.PublicKey
	Approval                 wallet.BI2XHeldSignedPublicationApproval
	Checkpoint               wallet.BI2XHeldSignedCheckpoint
}

func (standardV2OperatorBI2XHeldRuntime) String() string {
	return "protected held BI2X runtime transport provisioning"
}
func (w standardV2OperatorBI2XHeldRuntime) GoString() string { return w.String() }

type standardV2BI2XHeldRuntimeProof struct {
	release, checkpoint, writer, snapshot             string
	releaseEpoch, writerGeneration, sequence, expires int64
	readHead                                          func(context.Context, wallet.BI2XHeldRecoverySnapshot, int64) error
	closeReadTransport                                func()
}

func (p *standardV2BI2XHeldRuntimeProof) close() {
	if p != nil {
		p.closeReadTransport()
	}
}

func loadStandardV2BI2XHeldRuntime(root string, owner uint32, digest string) (standardV2OperatorBI2XHeldRuntime, error) {
	var w standardV2OperatorBI2XHeldRuntime
	if !validStandardV2Digest(digest) {
		return w, errV2OperatorProvision
	}
	raw, err := readProtectedV2OperatorFile(root, standardV2BI2XHeldRuntimeFile, owner, 3<<20, true)
	if err != nil || subtle.ConstantTimeCompare([]byte(digest), []byte(standardV2PreflightDigest(raw))) != 1 ||
		standardV2PreflightDecode(raw, &w) != nil {
		return standardV2OperatorBI2XHeldRuntime{}, errV2OperatorProvision
	}
	return w, nil
}

func newStandardV2BI2XHeldRuntimeProof(w standardV2OperatorBI2XHeldRuntime, h standardV2OperatorHold,
	base standardV2OperatorBI2XHeld, stock standardV2OperatorCandidate, now time.Time) (*standardV2BI2XHeldRuntimeProof, error) {
	a, p := w.Atomic, w.Publication
	s := p.Approval.Approval
	x := base.Recovery
	if now.IsZero() || w.Version != 1 || !w.HeldOnly || w.HostRef != h.HostRef || w.Release != h.Release ||
		base.HostRef != h.HostRef || base.Release != h.Release || !base.HeldOnly ||
		base.Symbol != standardV2BI2XContract || !base.Wallet.valid() ||
		stock.Candidate.HostRef != h.HostRef || stock.Candidate.Release != h.Release || len(stock.Lanes) != 9 ||
		!a.Wallet.valid() || !p.Journal.valid() || !p.Observer.valid() ||
		s.Stream.Symbol != standardV2BI2XContract || s.Stream.ReleaseRef != h.Release ||
		s.Stream.ReleaseEpoch != x.ReleaseEpoch || s.CheckpointRef != x.CheckpointRef ||
		s.SnapshotDigest != x.SnapshotSHA256 || s.CheckpointSequence != x.Sequence ||
		a.Writer != base.Writer || s.WalletWriter != base.Writer ||
		a.WriterGeneration != base.WriterGeneration || s.WalletGeneration != base.WriterGeneration ||
		s.JournalURI != p.Journal.AuthorityURI || s.ObserverURI != p.Observer.AuthorityURI ||
		p.Journal.ClientURI != s.PublisherURI || p.Observer.ClientURI != s.PublisherURI ||
		s.NotBefore > now.Unix() || s.Expires <= now.Unix() ||
		!validOperatorPublicKey(p.OperatorKey) || !validOperatorPublicKey(p.VerifierKey) {
		return nil, errV2OperatorProvision
	}

	// No gateway, matcher recovery, stock delivery, observer or producer
	// workload may be reused to enter the BI2X held atomic scope.
	used := map[string]bool{
		base.Wallet.ClientURI: true, base.Wallet.AuthorityURI: true,
		stock.Listener.ServerURI: true, stock.Listener.Gateway.URI: true, stock.Listener.CloseGateway.URI: true,
	}
	for _, lane := range stock.Lanes {
		if lane.Recovery.ReleaseEpoch != x.ReleaseEpoch {
			return nil, errV2OperatorProvision
		}
		for _, t := range []standardV2OperatorTLS{lane.Wallet, lane.Journal, lane.Observer} {
			used[t.ClientURI], used[t.AuthorityURI] = true, true
		}
	}
	for _, uri := range []string{a.Wallet.ClientURI, a.Wallet.AuthorityURI, s.JournalURI, s.ObserverURI, s.PublisherURI, s.ProducerKafkaURI, s.ObserverKafkaURI} {
		if !protectedV2Identity(uri) || used[uri] {
			return nil, errV2OperatorProvision
		}
		used[uri] = true
	}
	if a.ServerSPKI == base.ServerSPKI || a.ServerSPKI == s.JournalSPKI || a.ServerSPKI == s.ObserverSPKI {
		return nil, errV2OperatorProvision
	}
	keys := map[string]bool{}
	for _, k := range []string{standardV2PreflightDigest(x.Signer), a.PlacementSignerSHA, a.MarkSignerSHA, a.IntentSignerSHA,
		standardV2PreflightDigest(p.OperatorKey), standardV2PreflightDigest(p.VerifierKey)} {
		if !validStandardV2Digest(k) || keys[k] {
			return nil, errV2OperatorProvision
		}
		keys[k] = true
	}

	// Authorization of an individual order, a live writer grant and the
	// network mutation listener are not assumed. Do not retain write client.
	atomic, err := wallet.NewBI2XHeldAtomicRestingClient(wallet.Config{Origin: a.Wallet.Origin, ServerName: a.Wallet.ServerName,
		WalletURI: a.Wallet.AuthorityURI, WriterURI: a.Wallet.ClientURI, Symbol: base.Symbol, Writer: a.Writer,
		ServerCAPEM: a.Wallet.AuthorityCAPEM, WriterCertPEM: a.Wallet.ClientCertPEM, WriterKeyPEM: a.Wallet.ClientKeyPEM}, a.ServerSPKI,
		h.Release, x.ReleaseEpoch, a.WriterGeneration, a.LeaseToken, a.LeaseSHA256, wallet.BI2XHeldAtomicPlacementPins{
			PlacementSigner: a.PlacementSigner, PlacementSignerSHA: a.PlacementSignerSHA, RecoverySignerSHA: standardV2PreflightDigest(x.Signer),
			MarkSignerSHA: a.MarkSignerSHA, IntentSignerSHA: a.IntentSignerSHA})
	if err != nil {
		return nil, errV2OperatorProvision
	}
	atomic.Close()

	transport, err := wallet.NewBI2XHeldPublication(wallet.BI2XHeldPublicationConfig{Target: p.Kafka,
		Journal: wallet.PublicationJournalConfig{Origin: p.Journal.Origin, ServerName: p.Journal.ServerName, AuthorityURI: p.Journal.AuthorityURI,
			PublisherURI: p.Journal.ClientURI, ServerCAPEM: p.Journal.AuthorityCAPEM, PublisherCertPEM: p.Journal.ClientCertPEM,
			PublisherKeyPEM: p.Journal.ClientKeyPEM, Stream: s.Stream, Destination: s.Destination},
		Destination: wallet.KafkaDestinationClientConfig{Origin: p.Observer.Origin, ServerName: p.Observer.ServerName, ObserverURI: p.Observer.AuthorityURI,
			PublisherURI: p.Observer.ClientURI, ServerCAPEM: p.Observer.AuthorityCAPEM, PublisherCertPEM: p.Observer.ClientCertPEM,
			PublisherKeyPEM: p.Observer.ClientKeyPEM, Target: p.Kafka, Verifier: s.Verifier, VerifierKey: p.VerifierKey},
		ProducerCredentials: wallet.SecureKafkaCredentials{ServerCAPEM: p.KafkaAuth.ServerCAPEM, ClientCertPEM: p.KafkaAuth.ClientCertPEM,
			ClientKeyPEM: p.KafkaAuth.ClientKeyPEM, SCRAMUser: p.KafkaAuth.SCRAMUser, SCRAMPassword: p.KafkaAuth.SCRAMPassword},
		PublisherToken: p.PublisherToken, RecoveryPin: x, Checkpoint: p.Checkpoint}, p.Approval, p.OperatorKey)
	if err != nil {
		return nil, errV2OperatorProvision
	}
	return &standardV2BI2XHeldRuntimeProof{release: h.Release, releaseEpoch: x.ReleaseEpoch, checkpoint: x.CheckpointRef, writer: base.Writer,
		writerGeneration: base.WriterGeneration, sequence: x.Sequence, snapshot: x.SnapshotSHA256, expires: s.Expires,
		readHead: transport.AssertHeldCaughtUp, closeReadTransport: transport.Close}, nil
}

func (p *standardV2BI2XHeldRuntimeProof) state(ctx context.Context, reg *matching.Registry, stock *standardV2CandidateService,
	mirror *standardV2BI2XHeldRecovered, coverage []standardV2StageEntry, sourceTime, now time.Time) string {
	if p == nil {
		return bi2xRuntimeOff
	}
	if ctx == nil || ctx.Err() != nil || !freshStandardV2PlatformSourceTime(sourceTime, now) || now.Unix() >= p.expires ||
		p.readHead == nil || !allTenHolds(reg) || !sameStandardStagedRelease(stock, p.release) ||
		stock.legacy != reg || stock.release != p.release || stock.bindState.Load() != 0 || stock.startup.dispatch.closed.Load() ||
		!standardV2AllFuturesStaged(coverage) || mirror == nil || mirror.book == nil {
		return bi2xRuntimeWithheld
	}
	s := mirror.snapshot
	if s.Symbol != standardV2BI2XContract || s.Release != p.release || s.ReleaseEpoch != p.releaseEpoch ||
		s.Writer != p.writer || s.WriterGeneration != p.writerGeneration || s.Checkpoint != p.checkpoint ||
		s.Sequence != p.sequence || s.Digest != p.snapshot {
		return bi2xRuntimeWithheld
	}
	bounded, stop := context.WithTimeout(ctx, 4*time.Second)
	defer stop()
	if bounded.Err() != nil || p.readHead(bounded, s, int64(len(s.Outbox))) != nil {
		return bi2xRuntimeWithheld
	}
	after := time.Now().UTC()
	if bounded.Err() != nil || !allTenHolds(reg) || stock.bindState.Load() != 0 || stock.startup.dispatch.closed.Load() ||
		!after.Before(time.Unix(p.expires, 0)) || !freshStandardV2PlatformSourceTime(sourceTime, after) {
		return bi2xRuntimeWithheld
	}
	// Receipt observer is configured and pinned, not called. A journal head
	// + broker metadata reports these reads only, never a receipt or GO.
	return bi2xRuntimeReadProof
}
