package futuresv2wallet

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
	"time"
)

const (
	BI2XHeldCancelResolvePath = "/internal/v2/futures/bi2x/held/cancel/resolve"
	BI2XHeldCancelExecutePath = "/internal/v2/futures/bi2x/held/cancel/execute"
)

// BI2XHeldCancelClient knows only the dedicated scoped exit endpoints. It
// does not implement or expose the standard settlement client or writer lease.
type BI2XHeldCancelClient struct {
	resolve, execute string
	h                *http.Client
	identity         Lease
	release          string
	releaseEpoch     int64
}

func (*BI2XHeldCancelClient) String() string     { return "private scoped BI2X cancellation transport" }
func (c *BI2XHeldCancelClient) GoString() string { return c.String() }

func NewBI2XHeldCancelClient(c Config, spki, release string, releaseEpoch, generation int64, opaque, leaseDigest string) (*BI2XHeldCancelClient, error) {
	if c.Symbol != BI2XHeldSymbol || !writerID.MatchString(c.Writer) || !recoveryID.MatchString(release) || releaseEpoch < 1 || generation < 1 ||
		!leaseToken.MatchString(opaque) || !validRecoveryDigest(spki) {
		return nil, ErrAuthority
	}
	l := Lease{symbol: BI2XHeldSymbol, owner: c.Writer, epoch: generation, token: opaque}
	if !l.MatchesCommitment(leaseDigest) {
		return nil, ErrAuthority
	}
	url, h, e := privateAuthorityTransportWithPin(c, BI2XHeldCancelResolvePath, spki)
	if e != nil {
		return nil, e
	}
	base := url[:len(url)-len(BI2XHeldCancelResolvePath)]
	return &BI2XHeldCancelClient{resolve: url, execute: base + BI2XHeldCancelExecutePath, h: h, identity: l, release: release, releaseEpoch: releaseEpoch}, nil
}
func (c *BI2XHeldCancelClient) Close() {
	if c != nil {
		c.h.CloseIdleConnections()
	}
}
func (c *BI2XHeldCancelClient) Matches(release, writer string, releaseEpoch, generation int64) bool {
	return c != nil && c.release == release && c.releaseEpoch == releaseEpoch && c.identity.Matches(BI2XHeldSymbol, writer, generation)
}
func (c *BI2XHeldCancelClient) Resolve(ctx context.Context, in OwnedCancelRequest) (OwnedCancelResult, bool, error) {
	p, e := c.call(ctx, in, false)
	if e != nil {
		return OwnedCancelResult{}, false, e
	}
	if p.ValidFresh(in, c.identity.epoch) {
		return p, false, nil
	}
	if p.Receipt.Replayed && p.ValidFor(in, c.identity.epoch) {
		return p, true, nil
	}
	return OwnedCancelResult{}, false, ErrUnknown
}
func (c *BI2XHeldCancelClient) Execute(ctx context.Context, in OwnedCancelRequest) (OwnedCancelResult, error) {
	p, e := c.call(ctx, in, true)
	if e != nil {
		return OwnedCancelResult{}, e
	}
	if !p.ValidFor(in, c.identity.epoch) {
		return OwnedCancelResult{}, ErrUnknown
	}
	return p, nil
}
func (c *BI2XHeldCancelClient) call(ctx context.Context, in OwnedCancelRequest, write bool) (OwnedCancelResult, error) {
	var z OwnedCancelResult
	if c == nil || ctx == nil || !in.Valid() || in.Command.Symbol != BI2XHeldSymbol || in.ReleaseRef != c.release || in.ReleaseEpoch != c.releaseEpoch {
		return z, ErrAuthority
	}
	body, e := json.Marshal(in)
	if e != nil || len(body) > 4096 {
		return z, ErrAuthority
	}
	target := c.resolve
	if write {
		target = c.execute
	}
	raw, e := bi2xHeldExitRoundTrip(ctx, c.h, target, c.identity, body)
	if e != nil {
		return z, e
	}
	if !strictRecoveryJSON(raw, &z) {
		return OwnedCancelResult{}, ErrUnknown
	}
	return z, nil
}

// No redirects or automatically replayable POSTs. A lost reply after a
// wallet mutation is reconciled through the explicit read, never guessed.
func bi2xHeldExitRoundTrip(ctx context.Context, h *http.Client, target string, l Lease, body []byte) ([]byte, error) {
	ctx, stop := context.WithTimeout(ctx, 4*time.Second)
	defer stop()
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if e != nil {
		return nil, ErrAuthority
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(WriterOwnerHeader, l.owner)
	req.Header.Set(WriterEpochHeader, strconv.FormatInt(l.epoch, 10))
	req.Header.Set(WriterTokenHeader, l.token)
	res, e := h.Do(req)
	if e != nil {
		return nil, ErrUnknown
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusBadRequest, http.StatusConflict, http.StatusUnprocessableEntity:
		return nil, &Rejected{Status: res.StatusCode}
	}
	media, _, e := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || e != nil || media != "application/json" ||
		len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 {
		return nil, ErrUnknown
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, maxRuntimeEvidence+1))
	if e != nil || len(raw) > maxRuntimeEvidence || !json.Valid(raw) {
		return nil, ErrUnknown
	}
	return raw, nil
}
