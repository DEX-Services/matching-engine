package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
)

const BI2XHeldAtomicPlacePath = "/internal/v2/futures/bi2x/held/opening/place"
const BI2XHeldAtomicRestingPurpose = "BI2X_HELD_RESTING_ATOMIC_PLACE_V1"

// Exact independently signed wallet a113025 authority wire. No matcher
// allocation, signer key, order generator, generic wallet or inspect role.
type BI2XHeldAtomicRestingAuthority struct {
	Version                                                                           int
	Purpose, PolicyRef, ApprovalID, IntentID, Account, ClientID                       string
	Release, Writer, Checkpoint, CandidateDigest, ReserveDigest, MarkDigest           string
	ReleaseEpoch, WriterGeneration, CheckpointSequence, ObservedMillis, ExpiresMillis int64
}

type BI2XHeldAtomicRestingRequest struct {
	Request             BI2XHeldOpeningEvidenceRequest `json:"request"`
	Authority           BI2XHeldAtomicRestingAuthority `json:"authority"`
	AuthoritySignature  []byte                         `json:"authoritySignature"`
	GatewayTicketDigest string                         `json:"gatewayTicketDigest"`
	ReserveCommand      []byte                         `json:"reserveCommand"`
}

func (BI2XHeldAtomicRestingRequest) String() string {
	return "private exact BI2X atomic resting request"
}
func (x BI2XHeldAtomicRestingRequest) GoString() string { return x.String() }

func (a BI2XHeldAtomicRestingAuthority) SigningBytes() []byte {
	b, _ := json.Marshal(a)
	return append([]byte("BITDX_FUTURES_V2_BI2X_HELD_ATOMIC_RESTING_AUTHORITY_V1\n"), b...)
}
func (in BI2XHeldAtomicRestingRequest) expectedPlacementDigest() string {
	pin, _ := hex.DecodeString(in.Request.CandidateDigest)
	command := sha256.Sum256(in.ReserveCommand)
	decision := sha256.Sum256(append(in.Authority.SigningBytes(), in.AuthoritySignature...))
	raw := append([]byte("BITDX_FUTURES_V2_BI2X_HELD_ATOMIC_RESTING_RESULT_V1\n"), pin...)
	raw = append(raw, command[:]...)
	raw = append(raw, decision[:]...)
	return ownedDigest(raw)
}

type BI2XHeldAtomicPlacementPins struct {
	PlacementSigner    ed25519.PublicKey
	PlacementSignerSHA string
	RecoverySignerSHA  string
	MarkSignerSHA      string
	IntentSignerSHA    string
}

type BI2XHeldAtomicRestingClient struct {
	target, release, callerURI string
	epoch                      int64
	http                       *http.Client
	lease                      Lease
	pins                       BI2XHeldAtomicPlacementPins
}

func (*BI2XHeldAtomicRestingClient) String() string {
	return "private exact BI2X atomic resting writer"
}
func (c *BI2XHeldAtomicRestingClient) GoString() string { return c.String() }

func NewBI2XHeldAtomicRestingClient(c Config, spki, release string, epoch, generation int64, opaque, leaseDigest string,
	p BI2XHeldAtomicPlacementPins) (*BI2XHeldAtomicRestingClient, error) {
	if c.Symbol != BI2XHeldSymbol || !validRecoveryDigest(spki) || !recoveryID.MatchString(release) ||
		!writerID.MatchString(c.Writer) || epoch < 1 || generation < 1 || !leaseToken.MatchString(opaque) ||
		len(p.PlacementSigner) != ed25519.PublicKeySize || bytes.Equal(p.PlacementSigner, make([]byte, ed25519.PublicKeySize)) ||
		p.PlacementSignerSHA != ownedDigest(p.PlacementSigner) {
		return nil, ErrAuthority
	}
	seen := map[string]bool{}
	for _, k := range []string{p.PlacementSignerSHA, p.RecoverySignerSHA, p.MarkSignerSHA, p.IntentSignerSHA} {
		if !validRecoveryDigest(k) || seen[k] {
			return nil, ErrAuthority
		}
		seen[k] = true
	}
	l := Lease{symbol: BI2XHeldSymbol, owner: c.Writer, epoch: generation, token: opaque}
	if !l.MatchesCommitment(leaseDigest) {
		return nil, ErrAuthority
	}
	target, h, err := privateAuthorityTransportWithPin(c, BI2XHeldAtomicPlacePath, spki)
	if err != nil {
		return nil, err
	}
	p.PlacementSigner = bytes.Clone(p.PlacementSigner)
	return &BI2XHeldAtomicRestingClient{target: target, release: release, callerURI: c.WriterURI, epoch: epoch, http: h, lease: l, pins: p}, nil
}

func (c *BI2XHeldAtomicRestingClient) Close() {
	if c != nil {
		c.http.CloseIdleConnections()
	}
}

func (c *BI2XHeldAtomicRestingClient) MatchesProtectedOpening(release, writer string, epoch, generation int64,
	recoveryURI, recoveryDigest, markDigest, intentDigest string) bool {
	return c != nil && c.release == release && c.epoch == epoch && c.callerURI != recoveryURI &&
		c.lease.Matches(BI2XHeldSymbol, writer, generation) && c.pins.RecoverySignerSHA == recoveryDigest &&
		c.pins.MarkSignerSHA == markDigest && c.pins.IntentSignerSHA == intentDigest
}

func (c *BI2XHeldAtomicRestingClient) ValidExact(in BI2XHeldAtomicRestingRequest) bool {
	r, a := in.Request, in.Authority
	if c == nil || !r.Valid() || r.ReleaseRef != c.release || r.ReleaseEpoch != c.epoch ||
		!c.lease.Matches(BI2XHeldSymbol, a.Writer, r.WriterGeneration) ||
		a.Version != 1 || a.Purpose != BI2XHeldAtomicRestingPurpose || !recoveryID.MatchString(a.PolicyRef) || !recoveryID.MatchString(a.ApprovalID) ||
		a.IntentID != r.IntentID || a.Account != r.Account || a.ClientID != r.ClientID || a.Release != r.ReleaseRef ||
		a.ReleaseEpoch != r.ReleaseEpoch || a.WriterGeneration != r.WriterGeneration ||
		a.Checkpoint != r.CheckpointRef || a.CheckpointSequence != r.CheckpointSequence || a.CandidateDigest != r.CandidateDigest ||
		a.MarkDigest != r.MarkDigest || a.ReserveDigest != ownedDigest(in.ReserveCommand) ||
		a.ObservedMillis <= 0 || a.ExpiresMillis <= a.ObservedMillis || a.ExpiresMillis-a.ObservedMillis > 4000 ||
		!validRecoveryDigest(in.GatewayTicketDigest) || len(in.ReserveCommand) < 1 || len(in.ReserveCommand) > 4096 ||
		!ed25519.Verify(c.pins.PlacementSigner, a.SigningBytes(), in.AuthoritySignature) {
		return false
	}
	var cmd Command
	if !strictRecoveryJSON(in.ReserveCommand, &cmd) || cmd.ValidateEnvelope() != nil || cmd.Kind != "reserve" || cmd.TimeInForce != "GTC" ||
		cmd.Symbol != BI2XHeldSymbol || cmd.EffectID != "reserve-"+r.OrderID || cmd.OrderID != r.OrderID || cmd.UserID != r.Account ||
		cmd.QtyRaw != r.QtyRaw || cmd.LimitPriceRaw != r.PriceRaw || cmd.Leverage != r.Leverage || cmd.Side != r.Side || cmd.RiskRaw < 1 {
		return false
	}
	canonical, _ := json.Marshal(cmd)
	return bytes.Equal(canonical, in.ReserveCommand)
}

func (c *BI2XHeldAtomicRestingClient) ExactCommitted(in BI2XHeldAtomicRestingRequest, r BI2XHeldOpeningEvidence) bool {
	return c.ValidExact(in) && r.State == "committed" && r.Request == in.Request &&
		r.OrderVersion == 1 && r.FilledRaw == 0 && r.PlacementDigest == in.expectedPlacementDigest()
}

// PlaceOnce sends only this exact intent and never retries automatically.
// The native peer authoritatively decides first placement vs already
// committed historical replay using its DB clock and the original receipt.
func (c *BI2XHeldAtomicRestingClient) PlaceOnce(ctx context.Context, in BI2XHeldAtomicRestingRequest) (BI2XHeldOpeningEvidence, error) {
	var z BI2XHeldOpeningEvidence
	if ctx == nil || ctx.Err() != nil || !c.ValidExact(in) {
		return z, ErrAuthority
	}
	body, err := json.Marshal(in)
	if err != nil || len(body) > maxRuntimeEvidence {
		return z, ErrAuthority
	}
	raw, err := bi2xHeldExitRoundTrip(ctx, c.http, c.target, c.lease, body)
	if err != nil {
		return z, err
	}
	var out BI2XHeldOpeningEvidence
	if !strictRecoveryJSON(raw, &out) || !exactBI2XOpeningEvidenceReply(raw, out, in.Request, true) || !c.ExactCommitted(in, out) {
		return z, ErrUnknown
	}
	return out, nil
}
