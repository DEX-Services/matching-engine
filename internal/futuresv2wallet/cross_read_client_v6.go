package futuresv2wallet

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Two separately configured fixed read-only clients. The current endpoint
// exposes only an unsigned complete roster/head read, the original endpoint
// only the independently configured original action and plan. Neither can
// submit, sign a checkpoint, acknowledge or make an order matchable.
type CrossV6ReadClientConfig struct {
	TLS              Config
	Scope            CrossScopeV1
	ServerSPKISHA256 string
}
type CrossV6OriginalReadClientConfig struct {
	CrossV6ReadClientConfig
	ActionRef, PlanSHA256 string
}

func (CrossV6ReadClientConfig) String() string               { return "private Cross V6 current read configuration" }
func (c CrossV6ReadClientConfig) GoString() string           { return c.String() }
func (CrossV6ReadClientConfig) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }
func (CrossV6OriginalReadClientConfig) String() string {
	return "private Cross V6 original read configuration"
}
func (c CrossV6OriginalReadClientConfig) GoString() string           { return c.String() }
func (CrossV6OriginalReadClientConfig) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type crossV6ReadTransport struct {
	base, path, writer, symbol                   string
	clientURI, serverURI, clientSPKI, serverSPKI string
	scope                                        CrossScopeV1
	http                                         *http.Client
}
type CrossV6CurrentReadClient struct{ transport *crossV6ReadTransport }
type CrossV6OriginalReadClient struct {
	transport    *crossV6ReadTransport
	action, plan string
}

func newCrossV6ReadTransport(p CrossV6ReadClientConfig, path string) (*crossV6ReadTransport, error) {
	if path != CrossV6CurrentReadPath && path != CrossV6OriginalReadPath {
		return nil, ErrAuthority
	}
	raw, ok := strings.CutPrefix(p.TLS.Origin, "https://")
	ap, e := netip.ParseAddrPort(raw)
	if !ok || e != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || p.TLS.ServerName != ap.Addr().String() || !ownerModeStockV3(p.TLS.Symbol) || !writerID.MatchString(p.TLS.Writer) || !crossScopeValidV1(p.Scope) || p.Scope.Lane != "STOCK_NINE" || !ownerModeValidDigestV3(p.ServerSPKISHA256) {
		return nil, ErrAuthority
	}
	target, h, e := privateAuthorityTransportWithPin(p.TLS, path, p.ServerSPKISHA256)
	if e != nil {
		return nil, e
	}
	base, ok := strings.CutSuffix(target, path)
	if !ok {
		h.CloseIdleConnections()
		return nil, ErrAuthority
	}
	key, ok := crossV6InstalledClientSPKI(h)
	if !ok {
		h.CloseIdleConnections()
		return nil, ErrAuthority
	}
	return &crossV6ReadTransport{base: base, path: path, writer: p.TLS.Writer, symbol: p.TLS.Symbol, scope: p.Scope,
		clientURI: p.TLS.WriterURI, serverURI: p.TLS.WalletURI, clientSPKI: key, serverSPKI: p.ServerSPKISHA256, http: h}, nil
}
func NewCrossV6CurrentReadClient(p CrossV6ReadClientConfig) (*CrossV6CurrentReadClient, error) {
	c, e := newCrossV6ReadTransport(p, CrossV6CurrentReadPath)
	if e != nil {
		return nil, e
	}
	return &CrossV6CurrentReadClient{c}, nil
}
func NewCrossV6OriginalReadClient(p CrossV6OriginalReadClientConfig) (*CrossV6OriginalReadClient, error) {
	if !ownerModeIDsV3(p.ActionRef) || !ownerModeValidDigestV3(p.PlanSHA256) {
		return nil, ErrAuthority
	}
	c, e := newCrossV6ReadTransport(p.CrossV6ReadClientConfig, CrossV6OriginalReadPath)
	if e != nil {
		return nil, e
	}
	return &CrossV6OriginalReadClient{c, p.ActionRef, p.PlanSHA256}, nil
}
func (c *CrossV6CurrentReadClient) Close() {
	if c != nil && c.transport != nil && c.transport.http != nil {
		c.transport.http.CloseIdleConnections()
	}
}
func (c *CrossV6OriginalReadClient) Close() {
	if c != nil && c.transport != nil && c.transport.http != nil {
		c.transport.http.CloseIdleConnections()
	}
}
func (c *crossV6ReadTransport) scopeWire() CrossV6ReadScope {
	return CrossV6ReadScope{ReleaseRef: c.scope.ReleaseRef, ReleaseEpoch: c.scope.ReleaseEpoch, Symbol: c.symbol, OwnerID: c.scope.OwnerID, CustodyRef: c.scope.CustodyRef}
}
func (c *crossV6ReadTransport) bound(l CrossNativeReadLeaseV6, path string) bool {
	return c != nil && c.http != nil && c.path == path && crossScopeValidV1(c.scope) && c.scope.Lane == "STOCK_NINE" && c.scope == l.scope && l.symbol == c.symbol && l.writer == c.writer && l.generation > 0 && leaseToken.MatchString(l.token)
}
func (c *crossV6ReadTransport) post(ctx context.Context, l CrossNativeReadLeaseV6, path string, body []byte, max int) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !c.bound(l, path) || len(body) == 0 || len(body) > 1024 {
		return nil, ErrAuthority
	}
	bounded, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	req, e := http.NewRequestWithContext(bounded, http.MethodPost, c.base+path, bytes.NewReader(body))
	if e != nil {
		return nil, ErrAuthority
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(WriterOwnerHeader, l.writer)
	req.Header.Set(WriterEpochHeader, strconv.FormatInt(l.generation, 10))
	req.Header.Set(WriterTokenHeader, l.token)
	res, e := c.http.Do(req)
	if e != nil {
		return nil, ErrUnknown
	}
	defer res.Body.Close()
	mt, params, e := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || e != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > int64(max) {
		return nil, ErrUnknown
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, int64(max)+1))
	if e != nil || bounded.Err() != nil || len(raw) == 0 || len(raw) > max || !json.Valid(raw) {
		return nil, ErrUnknown
	}
	return raw, nil
}
func (c *CrossV6CurrentReadClient) ReadCrossNativeCurrent(ctx context.Context, l CrossNativeReadLeaseV6) (CrossNativeReadbackV6, error) {
	var z CrossNativeReadbackV6
	if c == nil || !c.transport.bound(l, CrossV6CurrentReadPath) {
		return z, ErrAuthority
	}
	t := c.transport
	b, e := json.Marshal(CrossV6CurrentReadRequest{Symbol: t.symbol, OwnerID: t.scope.OwnerID})
	if e != nil {
		return z, ErrAuthority
	}
	raw, e := t.post(ctx, l, CrossV6CurrentReadPath, b, CrossV6CurrentReplyMax)
	if e != nil {
		return z, e
	}
	var r CrossV6CurrentReadReply
	if !ownerModeDecodeV3(raw, &r, CrossV6CurrentReplyMax) || !ValidateCrossV6CurrentReadScope(r, t.scopeWire(), l.writer, ownerModeDigestV3([]byte(l.token)), l.generation) || ctx.Err() != nil {
		return z, ErrUnknown
	}
	return CrossNativeReadbackV6{bytes.Clone(r.RosterBytes), bytes.Clone(r.HeadBytes)}, nil
}
func (c *CrossV6OriginalReadClient) MatchesOriginal(scope CrossScopeV1, target, action, plan string) bool {
	return c != nil && c.transport != nil && c.transport.path == CrossV6OriginalReadPath && scope == c.transport.scope && target == c.transport.symbol && action == c.action && plan == c.plan
}
func (c *CrossV6OriginalReadClient) ReadCrossNativeOriginal(ctx context.Context, l CrossNativeReadLeaseV6) (CrossNativeOriginalReadbackV6, error) {
	var z CrossNativeOriginalReadbackV6
	if c == nil || !c.transport.bound(l, CrossV6OriginalReadPath) || !ownerModeIDsV3(c.action) || !ownerModeValidDigestV3(c.plan) {
		return z, ErrAuthority
	}
	t := c.transport
	b, e := json.Marshal(CrossV6OriginalReadRequest{Symbol: t.symbol, OwnerID: t.scope.OwnerID, ActionRef: c.action, PlanSHA256: c.plan})
	if e != nil {
		return z, ErrAuthority
	}
	raw, e := t.post(ctx, l, CrossV6OriginalReadPath, b, CrossV6OriginalReplyMax)
	if e != nil {
		return z, e
	}
	var r CrossV6OriginalReadReply
	if !ownerModeDecodeV3(raw, &r, CrossV6OriginalReplyMax) || !ValidateCrossV6OriginalReadScope(r, t.scopeWire(), c.action, c.plan) || ctx.Err() != nil {
		return z, ErrUnknown
	}
	return CrossNativeOriginalReadbackV6{bytes.Clone(r.OriginalBytes), bytes.Clone(r.BeforeRoster), bytes.Clone(r.AfterRoster), bytes.Clone(r.BeforeHeads), bytes.Clone(r.AfterHeads)}, nil
}
