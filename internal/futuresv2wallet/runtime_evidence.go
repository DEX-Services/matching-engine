package futuresv2wallet

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// A private read challenge; this operation never grants or changes a lease.
// The caller verifies both signatures under independently pinned public keys.
const RuntimeEvidencePath = "/internal/v2/futures/runtime-evidence"
const maxRuntimeEvidence = 16 << 10

func (c *Client) ReadRuntimeEvidence(ctx context.Context, lease Lease, nonce string, rawRequest []byte) ([]byte, error) {
	if c == nil || ctx == nil || !c.MatchesBinding(lease.symbol, lease.owner) ||
		!lease.Matches(c.symbol, c.writer, lease.epoch) || !validRecoveryDigest(nonce) ||
		len(rawRequest) == 0 || len(rawRequest) > 8192 || !json.Valid(rawRequest) {
		return nil, ErrAuthority
	}
	base, ok := strings.CutSuffix(c.url, SettlementPath)
	if !ok {
		return nil, ErrAuthority
	}
	body, e := json.Marshal(struct {
		Symbol  string          `json:"symbol"`
		Nonce   string          `json:"nonce"`
		Request json.RawMessage `json:"request"`
	}{c.symbol, nonce, rawRequest})
	if e != nil {
		return nil, ErrAuthority
	}
	ctx, stop := context.WithTimeout(ctx, 4*time.Second)
	defer stop()
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, base+RuntimeEvidencePath, bytes.NewReader(body))
	if e != nil {
		return nil, ErrAuthority
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(WriterOwnerHeader, lease.owner)
	req.Header.Set(WriterEpochHeader, strconv.FormatInt(lease.epoch, 10))
	req.Header.Set(WriterTokenHeader, lease.token)
	r, e := c.http.Do(req)
	if e != nil {
		return nil, ErrAuthority
	}
	defer r.Body.Close()
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.StatusCode != http.StatusOK || e != nil || media != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 {
		return nil, ErrAuthority
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, maxRuntimeEvidence+1))
	if e != nil || len(b) > maxRuntimeEvidence || !json.Valid(b) {
		return nil, ErrAuthority
	}
	return b, nil
}
