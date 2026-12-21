package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
)

var errStandardV2RuntimeIncomplete = errors.New("Futures V2 production registration is off: independently approved canonical runtime, funded custody and receipt delivery are required")

// These pins are provisioned independently by the release operator. Keys or
// routing policy returned by a startup remote are never substituted for pins.
// ReleaseEpoch is the economic release, distinct from the active writer fence.
type standardV2RuntimePins struct {
	KafkaRoutingDigest                       string
	ReleaseEpoch                             int64
	Symbol, Release                          string
	AuthorityRef, DeliveryRef                string
	ClusterID, Topic, Recipient, ProducerRef string
	VerifierRef                              string
	VerifierKey                              ed25519.PublicKey
	AuthorityKey, DeliveryKey                ed25519.PublicKey
}

type standardV2RuntimeAttestation struct {
	KafkaRoutingDigest                          string
	Version, ExpiresUnix, ReleaseEpoch          int64
	Nonce                                       string
	Request                                     standardV2ProviderRequest
	AuthorityRef, DeliveryRef                   string
	ClusterID, Topic, Recipient                 string
	ProducerRef, VerifierRef, VerifierKeyDigest string
	// Unimplemented or partial runtimes cannot be mounted. Signing is allowed
	// only after independent proof of these specific operations in scope.
	Admission, Cancel, FundedExit, Recovery, HoldReconciled, DurableReceipt bool
}

type standardV2SignedRuntime struct {
	Attestation                           standardV2RuntimeAttestation
	AuthoritySignature, DeliverySignature []byte
}

func standardV2RuntimeAttestationBytes(role string, a standardV2RuntimeAttestation) []byte {
	raw, _ := json.Marshal(a)
	return append([]byte("BITDX_FUTURES_V2_RUNTIME_V1/"+role+"\n"), raw...)
}

func standardV2RuntimeChallenge() (string, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(nonce[:]), nil
}

func (p standardV2RuntimePins) valid(req standardV2ProviderRequest) bool {
	for _, id := range []string{p.Symbol, p.Release, p.AuthorityRef, p.DeliveryRef, p.ProducerRef, p.Recipient, p.VerifierRef} {
		if !v2DispatchID.MatchString(id) {
			return false
		}
	}
	return p.ReleaseEpoch > 0 && p.Symbol == req.Scope.Symbol && p.Release == req.Scope.Release &&
		p.AuthorityRef == req.WalletAuthorityRef && p.DeliveryRef != p.AuthorityRef && p.ProducerRef != p.VerifierRef &&
		len(p.AuthorityKey) == ed25519.PublicKeySize && len(p.DeliveryKey) == ed25519.PublicKeySize &&
		len(p.VerifierKey) == ed25519.PublicKeySize && !p.AuthorityKey.Equal(p.DeliveryKey) &&
		!p.AuthorityKey.Equal(p.VerifierKey) && !p.DeliveryKey.Equal(p.VerifierKey)
}

func (p standardV2RuntimePins) verify(req standardV2ProviderRequest, nonce string, sealed standardV2SignedRuntime, now time.Time) error {
	a := sealed.Attestation
	if !p.valid(req) || !validStandardV2Digest(p.KafkaRoutingDigest) || a.KafkaRoutingDigest != p.KafkaRoutingDigest || !validStandardV2Digest(nonce) || a.Version != 1 || a.Nonce != nonce || a.Request != req ||
		a.ExpiresUnix <= now.Unix() || a.ExpiresUnix > req.ExpiresUnix || a.ExpiresUnix-now.Unix() > 120 ||
		a.ReleaseEpoch != p.ReleaseEpoch || a.AuthorityRef != p.AuthorityRef || a.DeliveryRef != p.DeliveryRef ||
		a.ClusterID != p.ClusterID || a.Topic != p.Topic || a.Recipient != p.Recipient ||
		a.ProducerRef != p.ProducerRef || a.VerifierRef != p.VerifierRef || a.VerifierKeyDigest != standardV2PreflightDigest(p.VerifierKey) ||
		!a.Admission || !a.Cancel || !a.FundedExit || !a.Recovery || !a.HoldReconciled || !a.DurableReceipt ||
		!ed25519.Verify(p.AuthorityKey, standardV2RuntimeAttestationBytes("wallet", a), sealed.AuthoritySignature) ||
		!ed25519.Verify(p.DeliveryKey, standardV2RuntimeAttestationBytes("delivery", a), sealed.DeliverySignature) {
		return errStandardV2RuntimeIncomplete
	}
	return nil
}

// This mounted boundary requires the pinned private wallet client to obtain
// independently signed evidence. It never accepts preloaded response bytes.
type standardV2PrivateRuntimeEvidence struct {
	client *wallet.Client
	lease  wallet.Lease
}

func (c *standardV2PrivateRuntimeEvidence) ReadRuntimeEvidence(ctx context.Context, req standardV2ProviderRequest, nonce string) (standardV2SignedRuntime, error) {
	var out standardV2SignedRuntime
	if c == nil || c.client == nil {
		return out, errStandardV2RuntimeIncomplete
	}
	body, e := json.Marshal(req)
	if e != nil {
		return out, errStandardV2RuntimeIncomplete
	}
	raw, e := c.client.ReadRuntimeEvidence(ctx, c.lease, nonce, body)
	if e != nil || standardV2PreflightDecode(raw, &out) != nil {
		return out, errStandardV2RuntimeIncomplete
	}
	return out, nil
}

func standardV2KafkaRoutingDigest(target wallet.SecureKafkaTarget) string {
	raw, _ := json.Marshal(target)
	return standardV2PreflightDigest(raw)
}

// The deployment creates these bindings from independently approved protected
// configuration. Authority and delivery are retained by the owning runtime;
// a Kafka metadata result or a producer offset is never an independent proof.
type standardV2RuntimeLane struct {
	PinnedRecovery  wallet.RecoveryExpectation
	Pins            standardV2RuntimePins
	Evidence        *standardV2PrivateRuntimeEvidence
	Client          *wallet.Client
	Lease           wallet.Lease
	KafkaTarget     wallet.SecureKafkaTarget
	KafkaCredential wallet.SecureKafkaCredentials
	Delivery        *standardV2ReleaseDeliveryConfig
	Close           func()
}

type standardV2SignedRuntimeProvider struct {
	Lanes map[string]standardV2RuntimeLane
}

func (p *standardV2SignedRuntimeProvider) OpenApprovedLane(ctx context.Context, req standardV2ProviderRequest) (standardV2ProviderBinding, error) {
	var out standardV2ProviderBinding
	if p == nil || ctx == nil {
		return out, errStandardV2RuntimeIncomplete
	}
	l, ok := p.Lanes[req.Scope.Symbol]
	// Bind cleanup before any network so partially opened production resources
	// cannot survive denial of one candidate lane.
	out.Close = l.Close
	out.Client = l.Client
	t := l.KafkaTarget
	k := l.Pins
	if !ok || l.Close == nil || l.Evidence == nil || l.Client == nil ||
		!k.valid(req) || !l.Evidence.client.MatchesBinding(req.Scope.Symbol, req.Scope.Writer) ||
		!l.Evidence.lease.Matches(req.Scope.Symbol, req.Scope.Writer, req.Scope.Epoch) ||
		!l.Evidence.lease.MatchesCommitment(req.LeaseIdentityDigest) || !l.Client.MatchesBinding(req.Scope.Symbol, req.Scope.Writer) ||
		!l.Lease.Matches(req.Scope.Symbol, req.Scope.Writer, req.Scope.Epoch) || !l.Lease.MatchesCommitment(req.LeaseIdentityDigest) ||
		t.Stream != (wallet.PublicationStream{Symbol: k.Symbol, ReleaseRef: k.Release, ReleaseEpoch: k.ReleaseEpoch}) ||
		t.ClusterID != k.ClusterID || t.Topic != k.Topic || t.Destination != k.Recipient || standardV2KafkaRoutingDigest(t) != k.KafkaRoutingDigest {
		return out, errStandardV2RuntimeIncomplete
	}
	challenge, e := standardV2RuntimeChallenge()
	if e != nil {
		return out, errStandardV2RuntimeIncomplete
	}
	signed, e := l.Evidence.ReadRuntimeEvidence(ctx, req, challenge)
	if e != nil || k.verify(req, challenge, signed, time.Now().UTC()) != nil {
		return out, errStandardV2RuntimeIncomplete
	}
	pin := l.PinnedRecovery
	if pin.ReleaseRef != req.Scope.Release || pin.ReleaseEpoch != k.ReleaseEpoch || pin.CheckpointRef != req.Scope.Checkpoint ||
		pin.ApprovalRef != req.ApprovalRef || len(pin.Signer) != ed25519.PublicKeySize || pin.Signer.Equal(k.DeliveryKey) {
		return out, errStandardV2RuntimeIncomplete
	}
	snapshot, e := l.Client.ReadRecovery(ctx, l.Lease, pin)
	projection, projectionErr := standardV2OwnedRecoveryProjection(req.Scope, snapshot)
	if e != nil || projectionErr != nil || standardV2Hash(projection.Orders) != req.BookDigest {
		return out, errStandardV2RuntimeIncomplete
	}
	delivery, e := newStandardV2ReleaseDelivery(l)
	if e != nil {
		return out, errStandardV2RuntimeIncomplete
	}
	keep := false
	defer func() {
		if !keep {
			delivery.Close()
		}
	}()
	// A correct broker/topic alone cannot recover or release anyone's hold.
	// Require independent signature plus exact durable journal head covering
	// the signed snapshot's entire immutable outbox and wallet effect set.
	admission, e := wallet.NewOwnedAuthorityClient(l.Client, k.Release, k.ReleaseEpoch)
	if e != nil {
		return out, errStandardV2RuntimeIncomplete
	}
	authority := &standardV2SignedBookAuthority{l.Client, admission, l.Lease, pin, req}
	if delivery.checkStartup(ctx, snapshot, req) != nil || authority.AssertCurrent(ctx, req.Scope) != nil ||
		time.Now().UTC().Unix() >= signed.Attestation.ExpiresUnix {
		return out, errStandardV2RuntimeIncomplete
	}
	out.OwnedAdmission = &standardV2PrivateOwnedAdmission{admission, k.ReleaseEpoch, signed.Attestation.ExpiresUnix}
	out.Attestation, out.Authority, out.Lease = signed.Attestation.Request, authority, l.Lease
	out.Delivery, out.RecoverySigner = delivery, pin.Signer
	out.Close = sync.OnceFunc(func() { delivery.Close(); l.Close() })
	keep = true
	return out, nil
}

// One standard startup composition point. main supplies an empty configuration
// and no runtime until a protected deployment composer implements the real
// authority, evidence source, bounded exits and independent delivery runner.
// Do not expose a flag to turn the provider on or fall back to the legacy book.
func registerStandardFuturesV2Runtime(ctx context.Context, registry *matching.Registry, cfg standardV2CandidateConfig,
	provider *standardV2SignedRuntimeProvider, now time.Time) (*standardV2PreparedStartup, error) {
	if cfg.Mode == "" || cfg.Mode == "disabled" {
		if provider != nil {
			return nil, errStandardV2RuntimeIncomplete
		}
		return prepareStandardFuturesV2Startup(ctx, registry, cfg, nil, now)
	}
	if cfg.Mode != "prepare" || provider == nil || len(provider.Lanes) != len(cfg.Contracts) {
		return nil, errStandardV2RuntimeIncomplete
	}
	copied := &standardV2SignedRuntimeProvider{Lanes: make(map[string]standardV2RuntimeLane, len(provider.Lanes))}
	for symbol, l := range provider.Lanes {
		l := l
		if l.Close != nil {
			oldClose := l.Close
			l.Close = sync.OnceFunc(oldClose)
		}
		copied.Lanes[symbol] = l
	}
	out, err := prepareStandardFuturesV2Startup(ctx, registry, cfg, copied, now)
	if err != nil {
		// Release all explicitly provided lanes, including those not reached
		// before a prior lane refused. Compound registration is all or none.
		for _, l := range copied.Lanes {
			if l.Close != nil {
				l.Close()
			}
			if l.Client != nil {
				l.Client.Close()
			}
		}
	}
	return out, err
}
