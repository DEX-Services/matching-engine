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

// Each constructor is admitted only with the actual dedicated protected
// current-reader peer TLS identity, not an old original reader or executor.
type NativePrestateClientConfigV1 struct {
	TLS                          Config
	ServerSPKISHA256, ReleaseRef string
	ReleaseEpoch                 int64
}

func (NativePrestateClientConfigV1) String() string {
	return "private native current prestate transport"
}
func (c NativePrestateClientConfigV1) GoString() string           { return c.String() }
func (NativePrestateClientConfigV1) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type nativePrestateHTTPV1 struct {
	target, symbol, writer, release string
	epoch                           int64
	version                         int
	http                            *http.Client
}
type NativeStockPrestateClientV1 struct{ core *nativePrestateHTTPV1 }
type NativeBI2XPrestateClientV1 struct{ core *nativePrestateHTTPV1 }
type NativeFeePrestateClientV1 struct{ core *nativePrestateHTTPV1 }

func newNativePrestateHTTPV1(cfg NativePrestateClientConfigV1, version int) (*nativePrestateHTTPV1, error) {
	var path, lane string
	switch version {
	case 3:
		path, lane = NativeStockPrestatePathV1, NativeStockPlanLaneV1
	case 4:
		path, lane = NativeBI2XPrestatePathV1, BI2XAtomicCustodyLaneV1
	case 5:
		path, lane = NativeFeePrestatePathV1, OwnerFeeLaneV1
	default:
		return nil, ErrAuthority
	}
	_, _, ok := nativePlanLaneV1(version, lane, cfg.TLS.Symbol)
	raw, yes := strings.CutPrefix(cfg.TLS.Origin, "https://")
	ap, e := netip.ParseAddrPort(raw)
	if !ok || !yes || e != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || cfg.TLS.ServerName != ap.Addr().String() || !writerID.MatchString(cfg.TLS.Writer) || !ownerModeIDsV3(cfg.ReleaseRef) || cfg.ReleaseEpoch < 1 || !ownerModeDigestsV3(cfg.ServerSPKISHA256) {
		return nil, ErrAuthority
	}
	target, h, e := privateAuthorityTransportWithPin(cfg.TLS, path, cfg.ServerSPKISHA256)
	if e != nil {
		return nil, e
	}
	return &nativePrestateHTTPV1{target, cfg.TLS.Symbol, cfg.TLS.Writer, cfg.ReleaseRef, cfg.ReleaseEpoch, version, h}, nil
}
func NewNativeStockPrestateClientV1(c NativePrestateClientConfigV1) (*NativeStockPrestateClientV1, error) {
	p, e := newNativePrestateHTTPV1(c, 3)
	if e != nil {
		return nil, e
	}
	return &NativeStockPrestateClientV1{p}, nil
}
func NewNativeBI2XPrestateClientV1(c NativePrestateClientConfigV1) (*NativeBI2XPrestateClientV1, error) {
	p, e := newNativePrestateHTTPV1(c, 4)
	if e != nil {
		return nil, e
	}
	return &NativeBI2XPrestateClientV1{p}, nil
}
func NewNativeFeePrestateClientV1(c NativePrestateClientConfigV1) (*NativeFeePrestateClientV1, error) {
	p, e := newNativePrestateHTTPV1(c, 5)
	if e != nil {
		return nil, e
	}
	return &NativeFeePrestateClientV1{p}, nil
}
func (c *nativePrestateHTTPV1) matches(symbol, writer, release string, epoch int64, version int) bool {
	return c != nil && c.http != nil && c.version == version && c.symbol == symbol && c.writer == writer && c.release == release && c.epoch == epoch
}
func (c *NativeStockPrestateClientV1) MatchesBinding(symbol, writer, release string, epoch int64) bool {
	return c != nil && c.core.matches(symbol, writer, release, epoch, 3)
}
func (c *NativeBI2XPrestateClientV1) MatchesBinding(symbol, writer, release string, epoch int64) bool {
	return c != nil && c.core.matches(symbol, writer, release, epoch, 4)
}
func (c *NativeFeePrestateClientV1) MatchesBinding(symbol, writer, release string, epoch int64) bool {
	return c != nil && c.core.matches(symbol, writer, release, epoch, 5)
}
func (c *nativePrestateHTTPV1) close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *NativeStockPrestateClientV1) Close() {
	if c != nil {
		c.core.close()
	}
}
func (c *NativeBI2XPrestateClientV1) Close() {
	if c != nil {
		c.core.close()
	}
}
func (c *NativeFeePrestateClientV1) Close() {
	if c != nil {
		c.core.close()
	}
}
func (c *NativeStockPrestateClientV1) ReadStockNativePrestate(ctx context.Context, l Lease) ([]byte, error) {
	if c == nil || c.core == nil || c.core.version != 3 || !l.Matches(c.core.symbol, c.core.writer, l.epoch) {
		return nil, ErrAuthority
	}
	return c.core.read(ctx, l.owner, l.epoch, l.token)
}
func (c *NativeBI2XPrestateClientV1) ReadBI2XNativePrestate(ctx context.Context, l BI2XAtomicRecoveryLeaseV1) ([]byte, error) {
	if c == nil || c.core == nil || c.core.version != 4 || !l.Matches(c.core.symbol, c.core.writer, l.epoch) {
		return nil, ErrAuthority
	}
	return c.core.read(ctx, l.owner, l.epoch, l.token)
}
func (c *NativeFeePrestateClientV1) ReadFeeNativePrestate(ctx context.Context, l OwnerFeeRecoveryLeaseV5) ([]byte, error) {
	if c == nil || c.core == nil || c.core.version != 5 || !l.Matches(c.core.symbol, c.core.writer, l.epoch) {
		return nil, ErrAuthority
	}
	return c.core.read(ctx, l.owner, l.epoch, l.token)
}
func (c *nativePrestateHTTPV1) read(ctx context.Context, writer string, generation int64, token string) ([]byte, error) {
	if c == nil || c.http == nil || ctx == nil || ctx.Err() != nil || writer != c.writer || generation < 1 || !leaseToken.MatchString(token) {
		return nil, ErrAuthority
	}
	body, e := json.Marshal(NativePrestateRequestV1{Symbol: c.symbol})
	if e != nil || len(body) > 1024 {
		return nil, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	req, e := http.NewRequestWithContext(bound, http.MethodPost, c.target, bytes.NewReader(body))
	if e != nil {
		return nil, ErrAuthority
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(WriterOwnerHeader, writer)
	req.Header.Set(WriterEpochHeader, strconv.FormatInt(generation, 10))
	req.Header.Set(WriterTokenHeader, token)
	res, e := c.http.Do(req)
	if e != nil {
		return nil, ErrUnknown
	}
	defer res.Body.Close()
	mt, params, me := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > 4<<20 {
		return nil, ErrUnknown
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, (4<<20)+1))
	if e != nil || bound.Err() != nil || len(raw) == 0 || len(raw) > 4<<20 || !json.Valid(raw) {
		return nil, ErrUnknown
	}
	// Raw current bytes are not authority. The independent checkpoint
	// signature and exact complete image verifier is mandatory at consumer.
	return raw, nil
}
