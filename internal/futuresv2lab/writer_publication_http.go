//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
)

const WriterPublicationPath = "/internal/v2/futures/publication"

var ErrWriterPublication = errors.New("authoritative Futures durable publication was not confirmed")

// WriterPublication proves one committed, immutable wallet outbox event and
// the epoch that durably claimed it. It is not a resume instruction, a local
// transition to replay in matching, or a permission to publish to WebSocket.
type WriterPublication struct {
	Symbol         string `json:"symbol"`
	EffectID       string `json:"effectId"`
	EvidenceID     string `json:"evidenceId"`
	CommandHash    string `json:"commandHash"`
	CommittedEpoch int64  `json:"committedEpoch"`
	PublishedEpoch int64  `json:"publishedEpoch"`
	Replayed       bool   `json:"replayed"`
}

// CommitWriterPublication confirms durable local outbox visibility via an
// epoch-fenced wallet transaction. Retry exact request to reconcile an
// ambiguous network reply; never independently publish based on this reply.
func (c *Client) CommitWriterPublication(ctx context.Context, symbol, effect, evidence string) (WriterPublication, error) {
	var empty WriterPublication
	if ctx == nil || c == nil || c.http == nil || c.writerLease == nil || c.writerLease.symbol != symbol || !c.writerLease.valid() ||
		!bookRecoverySymbol.MatchString(symbol) || !id.MatchString(evidence) || !id.MatchString(effect) || effect != effectFor(evidence) ||
		!strings.HasSuffix(c.url, SettlementPath) {
		return empty, ErrWriterPublication
	}
	cmd := struct {
		Symbol   string `json:"symbol"`
		Effect   string `json:"effectId"`
		Evidence string `json:"evidenceId"`
	}{symbol, effect, evidence}
	data, e := json.Marshal(cmd)
	if e != nil {
		return empty, ErrWriterPublication
	}
	for range 2 {
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(c.url, SettlementPath)+WriterPublicationPath, bytes.NewReader(data))
		if e != nil {
			return empty, ErrWriterPublication
		}
		req.Header.Set("X-Engine-Secret", c.secret)
		req.Header.Set("Content-Type", "application/json")
		c.writerLease.attach(req.Header)
		res, e := c.http.Do(req)
		if e != nil {
			if ctx.Err() != nil {
				break
			}
			continue
		}
		if res.StatusCode != http.StatusOK {
			_ = res.Body.Close()
			if res.StatusCode >= 500 {
				continue
			}
			return empty, &HTTPError{Status: res.StatusCode}
		}
		typ, _, e := mime.ParseMediaType(res.Header.Get("Content-Type"))
		b, be := io.ReadAll(io.LimitReader(res.Body, 1025))
		_ = res.Body.Close()
		if be != nil {
			continue
		}
		if e != nil || typ != "application/json" || len(b) > 1024 {
			break
		}
		var out WriterPublication
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if d.Decode(&out) != nil || d.Decode(new(any)) != io.EOF || out.Symbol != symbol || out.EffectID != effect || out.EvidenceID != evidence ||
			!recoveryHex64.MatchString(out.CommandHash) || out.CommittedEpoch < 1 || out.PublishedEpoch < out.CommittedEpoch ||
			out.PublishedEpoch > c.writerLease.epoch || (!out.Replayed && out.PublishedEpoch != c.writerLease.epoch) {
			break
		}
		return out, nil
	}
	return empty, ErrWriterPublication
}
