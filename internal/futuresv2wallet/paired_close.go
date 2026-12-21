package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	PairedClosePreparePath = "/internal/v2/futures/owned-close/prepare"
	PairedCloseConfirmPath = "/internal/v2/futures/owned-close/confirm"
	PairedCloseExecutePath = "/internal/v2/futures/owned-close/execute"
)

type PairedCloseProof struct {
	Candidate         []byte `json:"candidate"`
	CandidateDigest   string `json:"candidateDigest"`
	Approval          []byte `json:"approval"`
	ApprovalSignature []byte `json:"approvalSignature"`
}

type PairedCloseEvidence struct {
	EffectID        string `json:"effectId"`
	EvidenceID      string `json:"evidenceId"`
	CandidateDigest string `json:"candidateDigest"`
	TradeID         string `json:"tradeId"`
}

type PairedCloseLookup struct {
	Symbol            string `json:"symbol"`
	EffectID          string `json:"effectId"`
	Approval          []byte `json:"approval"`
	ApprovalSignature []byte `json:"approvalSignature"`
}

type PairedCloseCommit struct {
	State            string `json:"state"`
	EffectID         string `json:"effectId"`
	EvidenceID       string `json:"evidenceId"`
	CandidateDigest  string `json:"candidateDigest"`
	TradeID          string `json:"tradeId"`
	PriceRaw         int64  `json:"priceRaw"`
	QtyRaw           int64  `json:"qtyRaw"`
	ExecutedAt       string `json:"executedAt"`
	WriterGeneration int64  `json:"writerGeneration"`
}

func pairedCloseEffect(id string) bool {
	return strings.HasPrefix(id, "close-") && validRecoveryDigest(strings.TrimPrefix(id, "close-"))
}

func validCloseApprovalEnvelope(b, s []byte) bool {
	return len(b) > 0 && len(b) <= 4096 && json.Valid(b) && len(s) == ed25519.SignatureSize
}

func (c *Client) PreparePairedClose(ctx context.Context, l Lease, in PairedCloseProof) (PairedCloseEvidence, error) {
	var out PairedCloseEvidence
	if !validCloseApprovalEnvelope(in.Approval, in.ApprovalSignature) || len(in.Candidate) > 4096 || !json.Valid(in.Candidate) ||
		!validRecoveryDigest(in.CandidateDigest) || ownedDigest(in.Candidate) != in.CandidateDigest {
		return out, ErrAuthority
	}
	raw, e := c.pairedCloseRoundTrip(ctx, l, PairedClosePreparePath, in)
	if e != nil {
		return out, e
	}
	if !strictRecoveryJSON(raw, &out) || !pairedCloseEffect(out.EffectID) || !recoveryID.MatchString(out.EvidenceID) ||
		out.CandidateDigest != in.CandidateDigest || !recoveryID.MatchString(out.TradeID) {
		return PairedCloseEvidence{}, ErrUnknown
	}
	return out, nil
}

func (c *Client) LookupPairedClose(ctx context.Context, l Lease, in PairedCloseLookup) (PairedCloseCommit, error) {
	var out PairedCloseCommit
	if in.Symbol != l.symbol || !pairedCloseEffect(in.EffectID) || !validCloseApprovalEnvelope(in.Approval, in.ApprovalSignature) {
		return out, ErrAuthority
	}
	raw, e := c.pairedCloseRoundTrip(ctx, l, PairedCloseConfirmPath, in)
	if e != nil {
		return out, e
	}
	if !strictRecoveryJSON(raw, &out) || out.EffectID != in.EffectID || out.WriterGeneration < 1 || out.WriterGeneration > l.epoch {
		return PairedCloseCommit{}, ErrUnknown
	}
	switch out.State {
	case "absent":
		if out.EvidenceID != "" || out.CandidateDigest != "" || out.TradeID != "" || out.PriceRaw != 0 || out.QtyRaw != 0 || out.ExecutedAt != "" || out.WriterGeneration != l.epoch {
			return PairedCloseCommit{}, ErrUnknown
		}
	case "committed":
		at, e := time.Parse(time.RFC3339Nano, out.ExecutedAt)
		if !recoveryID.MatchString(out.EvidenceID) || !validRecoveryDigest(out.CandidateDigest) || !recoveryID.MatchString(out.TradeID) ||
			out.PriceRaw <= 0 || out.QtyRaw <= 0 || e != nil || at.IsZero() || !strings.HasSuffix(out.ExecutedAt, "Z") {
			return PairedCloseCommit{}, ErrUnknown
		}
	default:
		return PairedCloseCommit{}, ErrUnknown
	}
	return out, nil
}

// This endpoint is distinct from ordinary opening; no generic settlement
// fallback. An ambiguous call is resolved only by read-only exact lookup.
func (c *Client) ExecutePairedClose(ctx context.Context, l Lease, cmd Command) (Receipt, error) {
	if !ordinaryStandardCommand(cmd) || cmd.Kind != "execute" || !pairedCloseEffect(cmd.EffectID) || !recoveryID.MatchString(cmd.EvidenceID) ||
		cmd.Symbol != l.symbol {
		return Receipt{}, ErrAuthority
	}
	raw, e := c.pairedCloseRoundTrip(ctx, l, PairedCloseExecutePath, cmd)
	if e != nil {
		return Receipt{}, e
	}
	var envelope struct {
		Receipt       json.RawMessage `json:"receipt"`
		CommandDigest string          `json:"commandDigest"`
		WriterEpoch   int64           `json:"writerEpoch"`
	}
	input, _ := json.Marshal(cmd)
	digest := ownedDigest(input)
	if !strictRecoveryJSON(raw, &envelope) || envelope.CommandDigest != digest || envelope.WriterEpoch != l.epoch {
		return Receipt{}, ErrUnknown
	}
	var value Receipt
	if !strictRecoveryJSON(envelope.Receipt, &value) || value.CommandDigest != "" || value.WriterEpoch != 0 {
		return Receipt{}, ErrUnknown
	}
	value.CommandDigest, value.WriterEpoch = digest, l.epoch
	result, _ := json.Marshal(value)
	if r, ok := exactReceipt(result, cmd, l, digest); ok {
		return r, nil
	}
	return Receipt{}, ErrUnknown
}

func (c *Client) pairedCloseRoundTrip(ctx context.Context, l Lease, path string, in any) ([]byte, error) {
	if c == nil || ctx == nil || !c.MatchesBinding(l.symbol, l.owner) || !l.Matches(c.symbol, c.writer, l.epoch) {
		return nil, ErrAuthority
	}
	base, ok := strings.CutSuffix(c.url, SettlementPath)
	if !ok {
		return nil, ErrAuthority
	}
	raw, e := json.Marshal(in)
	if e != nil || len(raw) > maxRuntimeEvidence {
		return nil, ErrAuthority
	}
	ctx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	r, e := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(raw))
	if e != nil {
		return nil, ErrAuthority
	}
	r.GetBody = nil
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(WriterOwnerHeader, l.owner)
	r.Header.Set(WriterEpochHeader, strconv.FormatInt(l.epoch, 10))
	r.Header.Set(WriterTokenHeader, l.token)
	v, e := c.http.Do(r)
	if e != nil {
		return nil, ErrUnknown
	}
	defer v.Body.Close()
	switch v.StatusCode {
	case http.StatusConflict, http.StatusForbidden, http.StatusBadRequest, http.StatusUnauthorized:
		return nil, &Rejected{Status: v.StatusCode}
	}
	mt, _, e := mime.ParseMediaType(v.Header.Get("Content-Type"))
	if v.StatusCode != http.StatusOK || e != nil || mt != "application/json" || len(v.Header.Values("Content-Type")) != 1 ||
		len(v.Header.Values("Content-Encoding")) != 0 {
		return nil, ErrUnknown
	}
	body, e := io.ReadAll(io.LimitReader(v.Body, maxRuntimeEvidence+1))
	if e != nil || len(body) > maxRuntimeEvidence || !json.Valid(body) {
		return nil, ErrUnknown
	}
	return body, nil
}
