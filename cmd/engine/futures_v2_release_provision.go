package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/dex/matching-engine/internal/futuresv2scope"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

const standardV2OperatorDirectory = "/etc/bitdx/futures-v2"
const standardV2OperatorAnchor = "hold.json"
const standardV2OperatorManifest = "candidate.json"
const standardV2OperatorFeed = "platform-feed.json"
const standardV2OperatorBI2XHeldFile = "bi2x-held-wallet.json"

var errV2OperatorProvision = errors.New("protected Futures V2 operator provisioning unavailable")

type standardV2OperatorHold struct {
	Version                             int
	HostRef, Release                    string
	Symbols                             []string
	CandidateSHA256, PlatformFeedSHA256 string
	BI2XHeldWalletSHA256                string `json:",omitempty"`
	BI2XHeldRuntimeSHA256               string `json:",omitempty"`
}

type standardV2OperatorTLS struct {
	Origin, ServerName, AuthorityURI, ClientURI string
	AuthorityCAPEM, ClientCertPEM, ClientKeyPEM []byte
}
type standardV2OperatorKafkaAuth struct {
	ServerCAPEM, ClientCertPEM, ClientKeyPEM []byte
	SCRAMUser, SCRAMPassword                 string
}
type standardV2OperatorLane struct {
	Recovery                         wallet.RecoveryExpectation
	Pins                             standardV2RuntimePins
	Wallet, Journal, Observer        standardV2OperatorTLS
	Writer                           string
	WriterGeneration, PublisherEpoch int64
	WriterLease, PublisherLease      string
	Kafka                            wallet.SecureKafkaTarget
	KafkaAuth                        standardV2OperatorKafkaAuth
	ClosePins                        standardV2PairedClosePins
}
type standardV2OperatorListener struct {
	Address, ServerURI                       string
	ServerCertPEM, ServerKeyPEM, ClientCAPEM []byte
	Gateway, CloseGateway                    standardV2PrivateGatewayIdentity
}
type standardV2OperatorCandidate struct {
	Version   int
	Candidate standardV2CandidateConfig
	Listener  standardV2OperatorListener
	Lanes     []standardV2OperatorLane
}

// These objects contain client private keys and opaque leases. Never format
// them, do not pass them through logs/events, and never expose a config dump.
type standardV2ProductionProvision struct {
	hold        matching.HeldFuturesContracts
	cfg         standardV2CandidateConfig
	provider    *standardV2SignedRuntimeProvider
	listener    standardV2PrivateListenerConfig
	platform    *standardV2PlatformFeed
	bi2xHeld    *standardV2BI2XHeldStage
	bi2xRuntime *standardV2BI2XHeldRuntimeProof
}

func (*standardV2ProductionProvision) String() string {
	return "protected Futures V2 release provisioning"
}
func (p *standardV2ProductionProvision) GoString() string { return p.String() }
func (*standardV2ProductionProvision) MarshalJSON() ([]byte, error) {
	return nil, errV2OperatorProvision
}

func (p *standardV2ProductionProvision) close() {
	if p != nil {
		p.platform.close()
		p.bi2xHeld.close()
		p.bi2xRuntime.close()
	}
	if p != nil && p.provider != nil {
		for _, l := range p.provider.Lanes {
			if l.Close != nil {
				l.Close()
			}
		}
	}
}

func loadStandardV2ProductionProvision(now time.Time) (*standardV2ProductionProvision, error) {
	// Refuse a writable/symlink operator parent even if the candidate
	// directory itself is absent; deleting a child must not become an
	// ambient activation choice available to the service account.
	parent := filepath.Dir(standardV2OperatorDirectory)
	st, e := os.Lstat(parent)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return nil, errV2OperatorProvision
	}
	if e == nil && !protectedV2Directory(parent, st, 0) {
		return nil, errV2OperatorProvision
	}
	return loadProtectedV2Provision(standardV2OperatorDirectory, 0, now)
}

// A separate root-owned sibling checkpoint is deny-only. If present, it
// requires the exact same complete typed primary hold identity. It cannot
// grant an authority, establish a monotonic generation, or survive removal
// of both roots or execution of a binary which does not enforce this check.
func readStandardV2RetirementCheckpoint(root string, owner uint32) (*standardV2OperatorHold, error) {
	path := root + "-retirement"
	st, e := os.Lstat(path)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil || !protectedV2Directory(path, st, owner) {
		return nil, errV2OperatorProvision
	}
	parent := filepath.Dir(path)
	if parentStat, e := os.Lstat(parent); e != nil || !protectedV2Directory(parent, parentStat, owner) {
		return nil, errV2OperatorProvision
	}
	raw, e := readProtectedV2OperatorFile(path, standardV2OperatorAnchor, owner, 8192, false)
	var h standardV2OperatorHold
	if e != nil || standardV2PreflightDecode(raw, &h) != nil || h.Version != 1 ||
		!v2DispatchID.MatchString(h.HostRef) || !v2DispatchID.MatchString(h.Release) ||
		len(h.Symbols) == 0 || !sort.StringsAreSorted(h.Symbols) {
		return nil, errV2OperatorProvision
	}
	if _, e := matching.NewHeldFuturesContracts(h.Symbols); e != nil {
		return nil, errV2OperatorProvision
	}
	return &h, nil
}

func sameStandardV2RetirementHold(checkpoint *standardV2OperatorHold, h standardV2OperatorHold) bool {
	if checkpoint == nil {
		return true
	}
	a, e := json.Marshal(checkpoint)
	b, be := json.Marshal(h)
	return e == nil && be == nil && bytes.Equal(a, b)
}

// No active/disabled environment switch, request header, relative path, or
// caller-provided trust root is read by normal main. Absence of the directory
// is the legacy default only before the operator establishes a hold. An
// existing directory with a missing/invalid anchor is a startup failure.
func loadProtectedV2Provision(root string, owner uint32, now time.Time) (*standardV2ProductionProvision, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || now.IsZero() {
		return nil, errV2OperatorProvision
	}
	checkpoint, e := readStandardV2RetirementCheckpoint(root, owner)
	if e != nil {
		return nil, errV2OperatorProvision
	}
	dir, e := os.Lstat(root)
	if errors.Is(e, os.ErrNotExist) {
		if checkpoint != nil {
			return nil, errV2OperatorProvision
		}
		return &standardV2ProductionProvision{}, nil
	}
	if e != nil || !protectedV2Directory(root, dir, owner) {
		return nil, errV2OperatorProvision
	}
	anchor, e := readProtectedV2OperatorFile(root, standardV2OperatorAnchor, owner, 8192, false)
	var h standardV2OperatorHold
	if e != nil || standardV2PreflightDecode(anchor, &h) != nil || h.Version != 1 || !v2DispatchID.MatchString(h.HostRef) ||
		!v2DispatchID.MatchString(h.Release) || len(h.Symbols) == 0 || !sort.StringsAreSorted(h.Symbols) || !sameStandardV2RetirementHold(checkpoint, h) {
		return nil, errV2OperatorProvision
	}
	holds, e := matching.NewHeldFuturesContracts(h.Symbols)
	if e != nil {
		return nil, errV2OperatorProvision
	}
	p := &standardV2ProductionProvision{hold: holds}
	var bi2xConfig standardV2OperatorBI2XHeld
	if h.BI2XHeldRuntimeSHA256 != "" && (h.BI2XHeldWalletSHA256 == "" || h.PlatformFeedSHA256 == "" || h.CandidateSHA256 == "") {
		return nil, errV2OperatorProvision
	}
	if h.PlatformFeedSHA256 != "" {
		var wire standardV2OperatorPlatformFeed
		f, e := readProtectedV2OperatorFile(root, standardV2OperatorFeed, owner, 128<<10, true)
		if e != nil || !validStandardV2Digest(h.PlatformFeedSHA256) || subtle.ConstantTimeCompare([]byte(h.PlatformFeedSHA256), []byte(standardV2PreflightDigest(f))) != 1 ||
			standardV2PreflightDecode(f, &wire) != nil {
			return nil, errV2OperatorProvision
		}
		p.platform, e = newStandardV2PlatformFeed(wire, h)
		if e != nil {
			return nil, e
		}
	}
	if h.BI2XHeldWalletSHA256 != "" {
		f, e := readProtectedV2OperatorFile(root, standardV2OperatorBI2XHeldFile, owner, 128<<10, true)
		if e != nil || p.platform == nil || len(h.Symbols) != 9 ||
			!validStandardV2Digest(h.CandidateSHA256) || !validStandardV2Digest(h.BI2XHeldWalletSHA256) ||
			subtle.ConstantTimeCompare([]byte(h.BI2XHeldWalletSHA256), []byte(standardV2PreflightDigest(f))) != 1 ||
			standardV2PreflightDecode(f, &bi2xConfig) != nil || !bi2xConfig.Wallet.valid() {
			p.close()
			return nil, errV2OperatorProvision
		}
		p.bi2xHeld, e = newStandardV2BI2XHeldStage(bi2xConfig, h)
		if e != nil {
			p.close()
			return nil, e
		}
		p.hold = p.hold.WithBI2XReadOnlyHold()
	}
	if h.CandidateSHA256 == "" {
		// Explicit durable hold-only policy permits safe legacy maintenance
		// without standing up any new private matcher authority.
		return p, nil
	}
	if !validStandardV2Digest(h.CandidateSHA256) {
		p.close()
		return nil, errV2OperatorProvision
	}
	payload, e := readProtectedV2OperatorFile(root, standardV2OperatorManifest, owner, 6<<20, true)
	if e != nil || subtle.ConstantTimeCompare([]byte(h.CandidateSHA256), []byte(standardV2PreflightDigest(payload))) != 1 {
		p.close()
		return nil, errV2OperatorProvision
	}
	var wire standardV2OperatorCandidate
	if standardV2PreflightDecode(payload, &wire) != nil {
		p.close()
		return nil, errV2OperatorProvision
	}
	if e = p.load(h, wire, now); e != nil {
		p.close()
		return nil, e
	}
	if h.BI2XHeldRuntimeSHA256 != "" {
		c, readErr := loadStandardV2BI2XHeldRuntime(root, owner, h.BI2XHeldRuntimeSHA256)
		if readErr != nil {
			p.close()
			return nil, errV2OperatorProvision
		}
		p.bi2xRuntime, e = newStandardV2BI2XHeldRuntimeProof(c, h, bi2xConfig, wire, now)
		if e != nil {
			p.close()
			return nil, errV2OperatorProvision
		}
	}
	return p, nil
}

func protectedV2Identity(s string) bool {
	if !strictlyPrivateIdentity(s) {
		return false
	}
	// Production main never accepts the isolated test cert trust domain from
	// existing integration harnesses, even if someone copies a fixture JSON.
	host := strings.SplitN(strings.TrimPrefix(s, "spiffe://"), "/", 2)[0]
	return host != "fixture.local" && !strings.HasSuffix(host, ".test") && !strings.HasSuffix(host, ".invalid") && !strings.HasSuffix(host, ".localhost")
}

func (w standardV2OperatorTLS) valid() bool {
	return protectedV2Identity(w.AuthorityURI) && protectedV2Identity(w.ClientURI) && w.AuthorityURI != w.ClientURI
}

func validOperatorPublicKey(k ed25519.PublicKey) bool {
	return len(k) == ed25519.PublicKeySize && !bytes.Equal(k, make([]byte, ed25519.PublicKeySize))
}

func (p *standardV2ProductionProvision) load(h standardV2OperatorHold, wire standardV2OperatorCandidate, now time.Time) error {
	c := wire.Candidate
	l := wire.Listener
	if wire.Version != 1 || c.Mode != "prepare" || c.HostRef != h.HostRef || c.Release != h.Release || len(c.Contracts) != len(h.Symbols) ||
		len(wire.Lanes) != len(h.Symbols) || !protectedV2Identity(l.ServerURI) || !protectedV2Identity(l.Gateway.URI) ||
		!protectedV2Identity(l.CloseGateway.URI) {
		return errV2OperatorProvision
	}
	p.cfg = c
	p.provider = &standardV2SignedRuntimeProvider{Lanes: map[string]standardV2RuntimeLane{}}
	p.listener = standardV2PrivateListenerConfig{Address: l.Address, ServerURI: l.ServerURI, ServerCertPEM: l.ServerCertPEM,
		ServerKeyPEM: l.ServerKeyPEM, ClientCAPEM: l.ClientCAPEM, Gateway: l.Gateway, CloseGateway: l.CloseGateway,
		ClosePins: map[string]standardV2PairedClosePins{}}
	if _, e := candidateListenerTLS(p.listener); e != nil {
		return errV2OperatorProvision
	}

	shadow := matching.NewRegistryWithHeldFutures(nil, nil, nil, nil, p.hold)
	defer shadow.StopAll()
	approved := map[string]standardV2ProviderRequest{}
	for _, item := range c.Contracts {
		var pins standardV2PreflightPins
		if !validStandardV2Digest(item.ApprovedManifestSHA) || standardV2PreflightDigest(item.ManifestJSON) != item.ApprovedManifestSHA ||
			standardV2PreflightDecode(item.ManifestJSON, &pins) != nil || pins.Version != 1 || pins.Topology != "SINGLE_HOST_SINGLE_MATCHER" ||
			pins.HostRef != h.HostRef || pins.DryRun.Release != h.Release {
			return errV2OperatorProvision
		}
		held, e := verifyStandardV2HoldExport(c.HoldInventoryJSON, pins)
		if e != nil || !slices.Equal(held.HeldSymbols, h.Symbols) {
			return errV2OperatorProvision
		}
		res, e := verifyStandardV2RolloutDryRun(pins.DryRun, now, shadow, item.Chain)
		if e != nil || res.Step != v2DryRunCandidate {
			return errV2OperatorProvision
		}
		x := item.Chain[len(item.Chain)-1].State
		cash, e := verifyStandardV2CustodyExport(item.CustodyJSON, pins, x)
		if e != nil || x.Locks.V2UnresolvedEffects != 0 || x.Locks.V2PendingLiabilityRaw != 0 || x.PublishedCursor != x.OutboxCursor {
			return errV2OperatorProvision
		}
		if _, dup := approved[x.Symbol]; dup {
			return errV2OperatorProvision
		}
		approved[x.Symbol] = standardV2ProviderRequest{Scope: futuresV2Scope{Symbol: x.Symbol, Release: x.Release, Writer: x.WriterID,
			Checkpoint: x.WalletCheckpoint, Epoch: x.WriterGeneration}, WalletAuthorityRef: cash.WalletAuthorityRef,
			ApprovalRef: pins.DryRun.ApprovalRef, LeaseIdentityDigest: x.LeaseIdentityDigest}
	}
	for _, raw := range wire.Lanes {
		if p.bi2xHeld != nil && (raw.Recovery.ReleaseEpoch != p.bi2xHeld.releaseEpoch ||
			raw.Wallet.ClientURI == p.bi2xHeld.writerURI || raw.Journal.ClientURI == p.bi2xHeld.writerURI ||
			raw.Observer.ClientURI == p.bi2xHeld.writerURI || l.Gateway.URI == p.bi2xHeld.writerURI ||
			l.CloseGateway.URI == p.bi2xHeld.writerURI || l.ServerURI == p.bi2xHeld.writerURI) {
			return errV2OperatorProvision
		}
		symbol := raw.Pins.Symbol
		req, ok := approved[symbol]
		if !ok {
			return errV2OperatorProvision
		}
		delete(approved, symbol)
		if e := p.loadLane(req, raw); e != nil {
			// The exact contract is public scope, never include lower-layer
			// transport errors (which may mention a protected endpoint).
			return fmt.Errorf("%w: %s", errV2OperatorProvision, symbol)
		}
	}
	if len(approved) != 0 {
		return errV2OperatorProvision
	}
	return nil
}

func (p *standardV2ProductionProvision) loadLane(req standardV2ProviderRequest, r standardV2OperatorLane) error {
	s := req.Scope
	k, t := r.Pins, r.Kafka
	ex := r.Recovery
	closePin := r.ClosePins
	if !r.Wallet.valid() || !r.Journal.valid() || !r.Observer.valid() ||
		r.Journal.ClientURI != r.Observer.ClientURI || r.Wallet.ClientURI == r.Journal.ClientURI ||
		r.Observer.Origin == r.Journal.Origin || r.Observer.AuthorityURI == r.Journal.AuthorityURI ||
		!k.valid(req) || !validOperatorPublicKey(k.AuthorityKey) || !validOperatorPublicKey(k.DeliveryKey) || !validOperatorPublicKey(k.VerifierKey) ||
		ex.ReleaseRef != s.Release || ex.ReleaseEpoch != k.ReleaseEpoch || ex.CheckpointRef != s.Checkpoint ||
		ex.ApprovalRef != req.ApprovalRef || ex.Sequence <= 0 || !validStandardV2Digest(ex.SnapshotSHA256) || !validOperatorPublicKey(ex.Signer) ||
		ex.Signer.Equal(k.AuthorityKey) || ex.Signer.Equal(k.DeliveryKey) || ex.Signer.Equal(k.VerifierKey) ||
		closePin.Scope != s || closePin.ReleaseEpoch != ex.ReleaseEpoch || closePin.ApprovalRef != req.ApprovalRef || !v2DispatchID.MatchString(closePin.FeePolicyRef) ||
		!validOperatorPublicKey(closePin.Key) || closePin.Key.Equal(ex.Signer) || closePin.Key.Equal(k.AuthorityKey) ||
		closePin.Key.Equal(k.DeliveryKey) || closePin.Key.Equal(k.VerifierKey) ||
		t.Stream != (wallet.PublicationStream{Symbol: s.Symbol, ReleaseRef: s.Release, ReleaseEpoch: k.ReleaseEpoch}) ||
		t.Topic != k.Topic || t.ClusterID != k.ClusterID || t.Destination != k.Recipient || !validStandardV2Digest(k.KafkaRoutingDigest) ||
		standardV2KafkaRoutingDigest(t) != k.KafkaRoutingDigest || r.Writer != s.Writer || r.WriterGeneration != s.Epoch {
		return errV2OperatorProvision
	}
	lease, e := wallet.NewLease(s.Symbol, r.Writer, r.WriterGeneration, r.WriterLease)
	if e != nil || !lease.MatchesCommitment(req.LeaseIdentityDigest) {
		return errV2OperatorProvision
	}
	w, e := wallet.NewClient(wallet.Config{Origin: r.Wallet.Origin, ServerName: r.Wallet.ServerName,
		WalletURI: r.Wallet.AuthorityURI, WriterURI: r.Wallet.ClientURI, Symbol: s.Symbol, Writer: r.Writer,
		ServerCAPEM: r.Wallet.AuthorityCAPEM, WriterCertPEM: r.Wallet.ClientCertPEM, WriterKeyPEM: r.Wallet.ClientKeyPEM})
	if e != nil {
		return errV2OperatorProvision
	}
	fail := true
	defer func() {
		if fail {
			w.Close()
		}
	}()
	pub, e := wallet.NewPublicationJournalLease(t.Stream, t.Destination, r.Journal.ClientURI, r.PublisherEpoch, r.PublisherLease)
	if e != nil {
		return errV2OperatorProvision
	}
	kc := wallet.SecureKafkaCredentials{ServerCAPEM: r.KafkaAuth.ServerCAPEM, ClientCertPEM: r.KafkaAuth.ClientCertPEM, ClientKeyPEM: r.KafkaAuth.ClientKeyPEM,
		SCRAMUser: r.KafkaAuth.SCRAMUser, SCRAMPassword: r.KafkaAuth.SCRAMPassword}
	d := &standardV2ReleaseDeliveryConfig{
		Journal: wallet.PublicationJournalConfig{Origin: r.Journal.Origin, ServerName: r.Journal.ServerName, AuthorityURI: r.Journal.AuthorityURI,
			PublisherURI: r.Journal.ClientURI, ServerCAPEM: r.Journal.AuthorityCAPEM, PublisherCertPEM: r.Journal.ClientCertPEM,
			PublisherKeyPEM: r.Journal.ClientKeyPEM, Stream: t.Stream, Destination: t.Destination},
		Observer: wallet.KafkaDestinationClientConfig{Origin: r.Observer.Origin, ServerName: r.Observer.ServerName, ObserverURI: r.Observer.AuthorityURI,
			PublisherURI: r.Observer.ClientURI, ServerCAPEM: r.Observer.AuthorityCAPEM, PublisherCertPEM: r.Observer.ClientCertPEM,
			PublisherKeyPEM: r.Observer.ClientKeyPEM, Target: t, Verifier: k.VerifierRef, VerifierKey: k.VerifierKey},
		Lease: pub,
	}
	lane := standardV2RuntimeLane{PinnedRecovery: ex, Pins: k, Evidence: &standardV2PrivateRuntimeEvidence{w, lease}, Client: w,
		Lease: lease, KafkaTarget: t, KafkaCredential: kc, Delivery: d, Close: w.Close}
	// Instantiate and close local transports to validate proof/credential
	// shapes before any normal main service or wallet/SQL I/O is started.
	check, e := newStandardV2ReleaseDelivery(lane)
	if e != nil {
		return errV2OperatorProvision
	}
	check.Close()
	p.provider.Lanes[s.Symbol] = lane
	p.listener.ClosePins[s.Symbol] = closePin
	fail = false
	return nil
}

func (p *standardV2ProductionProvision) prepare(ctx context.Context, r *matching.Registry, now time.Time) (*standardV2CandidateService, error) {
	if p == nil || p.provider == nil {
		return nil, nil // explicit held-only or wholly disabled
	}
	return composeStandardV2Candidate(ctx, r, p.cfg, p.provider, p.listener, now)
}

type standardV2StageEntry struct {
	Symbol string
	State  string
	Feed   string
}

func standardV2StagingInventory(reg *matching.Registry, staged *standardV2CandidateService) []standardV2StageEntry {
	return standardV2StagingInventoryWithPlatform(reg, staged, "NOT_CONFIGURED")
}

func standardV2StagingInventoryWithPlatform(reg *matching.Registry, staged *standardV2CandidateService, platform string) []standardV2StageEntry {
	return standardV2StagingInventoryWithBI2X(reg, staged, platform, nil)
}

func standardV2StagingInventoryWithBI2X(reg *matching.Registry, staged *standardV2CandidateService, platform string, native *standardV2BI2XHeldRecovered) []standardV2StageEntry {
	var out []standardV2StageEntry
	for _, m := range currentMarkets {
		if m.market != models.Futures {
			continue
		}
		row := standardV2StageEntry{Symbol: m.symbol, State: "V1_UNCHANGED"}
		switch {
		case !futuresv2scope.EligibleContract(m.symbol):
			// The BI2X platform feed requires its own downstream evidence,
			// not the external USD/USDT scopes used for other contracts.
			row.State = "PLATFORM_FEED_AND_RUNTIME_GATE_PENDING"
			row.Feed = platform
			if platform == "EXACT_NATIVE_FEED_OBSERVED" {
				row.State = "PLATFORM_WALLET_RUNTIME_PENDING"
				if native != nil && native.snapshot.Symbol == m.symbol && native.book != nil &&
					sameStandardStagedRelease(staged, native.snapshot.Release) &&
					reg != nil && errors.Is(reg.CheckLegacyBook(m.symbol, m.market), matching.ErrFuturesBookHeld) {
					row.State = "PLATFORM_HELD_OPENING_RECOVERY_STAGED"
				}
			}
		case reg != nil && errors.Is(reg.CheckLegacyBook(m.symbol, m.market), matching.ErrFuturesBookHeld):
			row.State = "V1_HELD_V2_NOT_STAGED"
			if staged != nil && staged.startup != nil && staged.startup.dispatch != nil {
				if _, ok := staged.startup.dispatch.lanes[m.symbol]; ok {
					row.State = "STAGED_ONLY"
				}
			}
		}
		out = append(out, row)
	}
	return out
}

func sameStandardStagedRelease(staged *standardV2CandidateService, release string) bool {
	if staged == nil || staged.startup == nil || staged.startup.dispatch == nil || release == "" {
		return false
	}
	lanes := staged.startup.dispatch.lanes
	if len(lanes) != 9 {
		return false
	}
	for symbol, lane := range lanes {
		if !futuresv2scope.EligibleContract(symbol) || lane.scope.Symbol != symbol || lane.scope.Release != release {
			return false
		}
	}
	return true
}

// Covers all Futures only if the exact catalog is represented once and
// every entry has reached signed wallet + matcher recovery. A healthy
// feed sample cannot satisfy the missing wallet stage on its own.
func standardV2AllFuturesStaged(rows []standardV2StageEntry) bool {
	want := map[string]bool{}
	for _, m := range currentMarkets {
		if m.market == models.Futures {
			want[m.symbol] = true
		}
	}
	if len(rows) != len(want) {
		return false
	}
	for _, row := range rows {
		if !want[row.Symbol] {
			return false
		}
		if row.Symbol == standardV2BI2XContract {
			if row.State != "PLATFORM_HELD_OPENING_RECOVERY_STAGED" || row.Feed != "EXACT_NATIVE_FEED_OBSERVED" {
				return false
			}
		} else if row.State != "STAGED_ONLY" {
			return false
		}
		delete(want, row.Symbol)
	}
	return len(want) == 0
}

func (p *standardV2ProductionProvision) platformState(ctx context.Context) string {
	state, _ := p.platformStateWithSourceTime(ctx)
	return state
}

func freshStandardV2PlatformSourceTime(source, now time.Time) bool {
	return !source.IsZero() && !now.IsZero() && !source.After(now) && source.Add(standardV2BI2XMarkAge).After(now)
}

func (p *standardV2ProductionProvision) platformStateWithSourceTime(ctx context.Context) (string, time.Time) {
	if p == nil || p.platform == nil {
		return "NOT_CONFIGURED", time.Time{}
	}
	observed, e := p.platform.read(ctx)
	switch {
	case e == nil:
		return "EXACT_NATIVE_FEED_OBSERVED", observed.ObservedAt
	case errors.Is(e, errV2PlatformQuote):
		return "QUOTE_NOT_APPROVED", time.Time{}
	case errors.Is(e, errV2PlatformIdentity):
		return "SOURCE_OR_FRAME_NOT_APPROVED", time.Time{}
	case errors.Is(e, errV2PlatformStale):
		return "STALE_OR_FUTURE", time.Time{}
	default:
		return "UNAVAILABLE", time.Time{}
	}
}
