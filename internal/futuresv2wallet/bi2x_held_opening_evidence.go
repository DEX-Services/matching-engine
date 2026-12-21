package futuresv2wallet

import (
	"context"
	"encoding/json"
	"net/http"
)

const (
	BI2XHeldOpeningInspectPath = "/internal/v2/futures/bi2x/held/opening/inspect"
	BI2XHeldOpeningConfirmPath = "/internal/v2/futures/bi2x/held/opening/confirm"
)

// No mutating interface. In particular this transport cannot call admit,
// reserve, generic settlement, Market/Cross, or the stock owned authority.
// A ready reply is only evidence of inspection, not an admission, and an
// HTTP failure must never be interpreted as effect absence.
type BI2XHeldOpeningEvidenceClient struct {
	inspect, confirm, release, readerURI string
	epoch                                int64
	h                                    *http.Client
	identity                             Lease
}

func (*BI2XHeldOpeningEvidenceClient) String() string {
	return "private read-only BI2X held opening evidence transport"
}
func (c *BI2XHeldOpeningEvidenceClient) GoString() string { return c.String() }

type BI2XHeldOpeningEvidenceRequest struct {
	Symbol             string `json:"symbol"`
	ReleaseRef         string `json:"releaseRef"`
	ReleaseEpoch       int64  `json:"releaseEpoch"`
	WriterGeneration   int64  `json:"writerGeneration"`
	CheckpointRef      string `json:"checkpointRef"`
	CheckpointSequence int64  `json:"checkpointSequence"`
	SnapshotDigest     string `json:"snapshotDigest"`
	Account            string `json:"account"`
	ClientID           string `json:"clientId"`
	OrderID            string `json:"orderId"`
	IntentID           string `json:"intentId"`
	Side               string `json:"side"`
	PriceRaw           int64  `json:"priceRaw"`
	QtyRaw             int64  `json:"qtyRaw"`
	Leverage           int64  `json:"leverage"`
	MarkDigest         string `json:"markDigest"`
	CandidateDigest    string `json:"candidateDigest"`
}

type BI2XHeldOpeningEvidence struct {
	State           string                         `json:"state"`
	Request         BI2XHeldOpeningEvidenceRequest `json:"request"`
	PlacementDigest string                         `json:"placementDigest"`
	OrderVersion    int64                          `json:"orderVersion"`
	FilledRaw       int64                          `json:"filledRaw"`
}

// Digest explicitly excludes its own field; separate from opening settlement
// proofs and from the permit/task IDs on other Futures contracts.
func (r BI2XHeldOpeningEvidenceRequest) Digest() string {
	r.CandidateDigest = ""
	b, _ := json.Marshal(r)
	return ownedDigest(append([]byte("BITDX_FUTURES_V2_BI2X_HELD_RESTING_CANDIDATE_V1\n"), b...))
}

func (r BI2XHeldOpeningEvidenceRequest) Valid() bool {
	orderKey, _ := json.Marshal([4]string{r.Symbol, r.ReleaseRef, r.Account, r.ClientID})
	return r.Symbol == BI2XHeldSymbol && recoveryID.MatchString(r.ReleaseRef) &&
		r.ReleaseEpoch > 0 && r.WriterGeneration > 0 && recoveryID.MatchString(r.CheckpointRef) && r.CheckpointSequence > 0 &&
		validRecoveryDigest(r.SnapshotDigest) && recoveryID.MatchString(r.Account) && recoveryID.MatchString(r.ClientID) &&
		recoveryID.MatchString(r.IntentID) && r.OrderID == "v2-"+ownedDigest(orderKey) &&
		(r.Side == "LONG" || r.Side == "SHORT") && r.PriceRaw > 0 && r.QtyRaw > 0 && r.Leverage >= 1 && r.Leverage <= 50 &&
		validRecoveryDigest(r.MarkDigest) && validRecoveryDigest(r.CandidateDigest) && r.CandidateDigest == r.Digest()
}

func NewBI2XHeldOpeningEvidenceClient(c Config, spki, release string, epoch, generation int64, token, leaseDigest string) (*BI2XHeldOpeningEvidenceClient, error) {
	if c.Symbol != BI2XHeldSymbol || !validRecoveryDigest(spki) || !recoveryID.MatchString(release) ||
		!writerID.MatchString(c.Writer) || epoch < 1 || generation < 1 || !leaseToken.MatchString(token) {
		return nil, ErrAuthority
	}
	l := Lease{symbol: BI2XHeldSymbol, owner: c.Writer, epoch: generation, token: token}
	if !l.MatchesCommitment(leaseDigest) {
		return nil, ErrAuthority
	}
	u, h, e := privateAuthorityTransportWithPin(c, BI2XHeldOpeningInspectPath, spki)
	if e != nil {
		return nil, e
	}
	base := u[:len(u)-len(BI2XHeldOpeningInspectPath)]
	return &BI2XHeldOpeningEvidenceClient{inspect: u, confirm: base + BI2XHeldOpeningConfirmPath,
		release: release, readerURI: c.WriterURI, epoch: epoch, h: h, identity: l}, nil
}

func (c *BI2XHeldOpeningEvidenceClient) Close() {
	if c != nil {
		c.h.CloseIdleConnections()
	}
}

func (c *BI2XHeldOpeningEvidenceClient) Matches(release, writer string, epoch, generation int64, recoveryURI string) bool {
	return c != nil && c.h != nil && c.release == release && c.epoch == epoch &&
		c.readerURI != recoveryURI && c.identity.Matches(BI2XHeldSymbol, writer, generation)
}

func (c *BI2XHeldOpeningEvidenceClient) Inspect(ctx context.Context, r BI2XHeldOpeningEvidenceRequest) (BI2XHeldOpeningEvidence, error) {
	return c.read(ctx, r, false)
}
func (c *BI2XHeldOpeningEvidenceClient) Confirm(ctx context.Context, r BI2XHeldOpeningEvidenceRequest) (BI2XHeldOpeningEvidence, error) {
	return c.read(ctx, r, true)
}
func (c *BI2XHeldOpeningEvidenceClient) read(ctx context.Context, r BI2XHeldOpeningEvidenceRequest, confirmation bool) (BI2XHeldOpeningEvidence, error) {
	var z BI2XHeldOpeningEvidence
	if c == nil || ctx == nil || !r.Valid() || r.ReleaseRef != c.release || r.ReleaseEpoch != c.epoch || r.WriterGeneration != c.identity.epoch {
		return z, ErrAuthority
	}
	target := c.inspect
	if confirmation {
		target = c.confirm
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > 4096 {
		return z, ErrAuthority
	}
	body, e := bi2xHeldExitRoundTrip(ctx, c.h, target, c.identity, raw)
	if e != nil {
		return z, e
	}
	var v BI2XHeldOpeningEvidence
	if !strictRecoveryJSON(body, &v) || !exactBI2XOpeningEvidenceReply(body, v, r, confirmation) {
		return z, ErrUnknown
	}
	return v, nil
}

func exactBI2XOpeningEvidenceReply(raw []byte, v BI2XHeldOpeningEvidence, r BI2XHeldOpeningEvidenceRequest, confirmation bool) bool {
	if v.Request != r || v.FilledRaw != 0 || !exactOwnedKeys(raw, "state", "request", "placementDigest", "orderVersion", "filledRaw") {
		return false
	}
	switch v.State {
	case "ready":
		return !confirmation && v.OrderVersion == 0 && v.PlacementDigest == ""
	case "committed":
		return v.OrderVersion > 0 && validRecoveryDigest(v.PlacementDigest)
	default:
		return false
	}
}
