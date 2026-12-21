package futuresv2wallet

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

const (
	BI2XHeldClosePreparePath = "/internal/v2/futures/bi2x/held/close/prepare"
	BI2XHeldCloseConfirmPath = "/internal/v2/futures/bi2x/held/close/confirm"
	BI2XHeldCloseExecutePath = "/internal/v2/futures/bi2x/held/close/execute"
)

// Approval verification is independently enforced by both matcher and
// canonical wallet. This client cannot mint a proof or call generic settlement.
type BI2XHeldCloseClient struct {
	base         string
	h            *http.Client
	l            Lease
	release      string
	releaseEpoch int64
}

func (*BI2XHeldCloseClient) String() string     { return "private scoped BI2X paired close transport" }
func (c *BI2XHeldCloseClient) GoString() string { return c.String() }
func NewBI2XHeldCloseClient(c Config, spki, release string, releaseEpoch, generation int64, opaque, leaseDigest string) (*BI2XHeldCloseClient, error) {
	if c.Symbol != BI2XHeldSymbol || !writerID.MatchString(c.Writer) || !recoveryID.MatchString(release) || releaseEpoch < 1 ||
		generation < 1 || !leaseToken.MatchString(opaque) || !validRecoveryDigest(spki) {
		return nil, ErrAuthority
	}
	l := Lease{symbol: BI2XHeldSymbol, owner: c.Writer, token: opaque, epoch: generation}
	if !l.MatchesCommitment(leaseDigest) {
		return nil, ErrAuthority
	}
	u, h, e := privateAuthorityTransportWithPin(c, BI2XHeldCloseConfirmPath, spki)
	if e != nil {
		return nil, e
	}
	return &BI2XHeldCloseClient{base: u[:len(u)-len(BI2XHeldCloseConfirmPath)], h: h, l: l, release: release, releaseEpoch: releaseEpoch}, nil
}
func (c *BI2XHeldCloseClient) Matches(release, writer string, releaseEpoch, generation int64) bool {
	return c != nil && c.release == release && c.releaseEpoch == releaseEpoch && c.l.Matches(BI2XHeldSymbol, writer, generation)
}
func (c *BI2XHeldCloseClient) Close() {
	if c != nil {
		c.h.CloseIdleConnections()
	}
}
func (c *BI2XHeldCloseClient) call(ctx context.Context, path string, in any, out any) error {
	if c == nil || ctx == nil {
		return ErrAuthority
	}
	body, e := json.Marshal(in)
	if e != nil || len(body) > maxRuntimeEvidence {
		return ErrAuthority
	}
	data, e := bi2xHeldExitRoundTrip(ctx, c.h, c.base+path, c.l, body)
	if e != nil {
		return e
	}
	if !strictRecoveryJSON(data, out) {
		return ErrUnknown
	}
	return nil
}
func (c *BI2XHeldCloseClient) Prepare(ctx context.Context, in PairedCloseProof) (PairedCloseEvidence, error) {
	var out PairedCloseEvidence
	if !validCloseApprovalEnvelope(in.Approval, in.ApprovalSignature) || len(in.Candidate) > 4096 || !json.Valid(in.Candidate) ||
		!validRecoveryDigest(in.CandidateDigest) || ownedDigest(in.Candidate) != in.CandidateDigest {
		return out, ErrAuthority
	}
	if e := c.call(ctx, BI2XHeldClosePreparePath, in, &out); e != nil {
		return PairedCloseEvidence{}, e
	}
	if !pairedCloseEffect(out.EffectID) || out.CandidateDigest != in.CandidateDigest ||
		out.EvidenceID != "approved-close-"+in.CandidateDigest || !recoveryID.MatchString(out.TradeID) {
		return PairedCloseEvidence{}, ErrUnknown
	}
	return out, nil
}
func (c *BI2XHeldCloseClient) Confirm(ctx context.Context, in PairedCloseLookup) (PairedCloseCommit, error) {
	var out PairedCloseCommit
	if in.Symbol != BI2XHeldSymbol || !pairedCloseEffect(in.EffectID) || !validCloseApprovalEnvelope(in.Approval, in.ApprovalSignature) {
		return out, ErrAuthority
	}
	if e := c.call(ctx, BI2XHeldCloseConfirmPath, in, &out); e != nil {
		return PairedCloseCommit{}, e
	}
	if out.EffectID != in.EffectID || out.WriterGeneration < 1 || out.WriterGeneration > c.l.epoch {
		return PairedCloseCommit{}, ErrUnknown
	}
	switch out.State {
	case "absent":
		if out.EvidenceID != "" || out.CandidateDigest != "" || out.TradeID != "" || out.PriceRaw != 0 || out.QtyRaw != 0 ||
			out.ExecutedAt != "" || out.WriterGeneration != c.l.epoch {
			return PairedCloseCommit{}, ErrUnknown
		}
	case "committed":
		at, e := time.Parse(time.RFC3339Nano, out.ExecutedAt)
		if e != nil || at.UTC().Format(time.RFC3339Nano) != out.ExecutedAt ||
			!validRecoveryDigest(out.CandidateDigest) || out.EvidenceID != "approved-close-"+out.CandidateDigest ||
			!recoveryID.MatchString(out.TradeID) || out.PriceRaw <= 0 || out.QtyRaw <= 0 {
			return PairedCloseCommit{}, ErrUnknown
		}
	default:
		return PairedCloseCommit{}, ErrUnknown
	}
	return out, nil
}
func (c *BI2XHeldCloseClient) Execute(ctx context.Context, cmd Command) (Receipt, error) {
	var z Receipt
	if cmd.Symbol != BI2XHeldSymbol || !ordinaryStandardCommand(cmd) || cmd.Kind != "execute" || !pairedCloseEffect(cmd.EffectID) ||
		len(cmd.EvidenceID) != len("approved-close-")+64 || cmd.EvidenceID[:len("approved-close-")] != "approved-close-" ||
		!validRecoveryDigest(cmd.EvidenceID[len("approved-close-"):]) {
		return z, ErrAuthority
	}
	var e struct {
		Receipt       Receipt `json:"receipt"`
		CommandDigest string  `json:"commandDigest"`
		WriterEpoch   int64   `json:"writerEpoch"`
	}
	if err := c.call(ctx, BI2XHeldCloseExecutePath, cmd, &e); err != nil {
		return z, err
	}
	b, _ := json.Marshal(cmd)
	if e.CommandDigest != ownedDigest(b) || e.Receipt.CommandDigest != "" || e.Receipt.WriterEpoch != 0 || e.Receipt.RevenueRaw != 0 {
		return z, ErrUnknown
	}
	e.Receipt.CommandDigest, e.Receipt.WriterEpoch = e.CommandDigest, e.WriterEpoch
	raw, _ := json.Marshal(e.Receipt)
	if receipt, ok := exactReceipt(raw, cmd, c.l, e.CommandDigest); ok {
		return receipt, nil
	}
	return z, ErrUnknown
}
