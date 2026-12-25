package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"time"
)

// The actual backend 30a51bd listener grants one independent read-only
// principal, not the current native writer. Exact one-next cursor and current lease digest pinned at
// both ends; no raw writer token, authorization header or generic lookup.
type HistoricalStockOrderedReviewClientConfigV1 struct {
	TLS                                                                                Config
	ReviewPin                                                                          HistoricalStockIndependentReviewPinV1
	ServerSPKISHA256, ReaderCertificateSHA256, ReaderSPKISHA256                        string
	HistoricalWriterURI, HistoricalWriterCertificateSHA256, HistoricalWriterSPKISHA256 string
}

func (HistoricalStockOrderedReviewClientConfigV1) String() string {
	return "private fixed historical ordered original REVIEW-only configuration"
}
func (c HistoricalStockOrderedReviewClientConfigV1) GoString() string { return c.String() }
func (HistoricalStockOrderedReviewClientConfigV1) MarshalJSON() ([]byte, error) {
	return nil, ErrAuthority
}

type HistoricalStockOrderedReviewClientV1 struct {
	scope     HistoricalStockOrderedReviewScopeV1
	reviewPin HistoricalStockIndependentReviewPinV1
	target    string
	http      *http.Client
}

func NewHistoricalStockOrderedReviewClientV1(c HistoricalStockOrderedReviewClientConfigV1) (*HistoricalStockOrderedReviewClientV1, error) {
	p, owned := OwnHistoricalStockIndependentReviewPinV1(c.ReviewPin, time.Now().UTC().Unix())
	s := p.Scope
	raw, ok := strings.CutPrefix(c.TLS.Origin, "https://")
	ap, e := netip.ParseAddrPort(raw)
	if !ok || e != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || c.TLS.ServerName != ap.Addr().String() || !owned || time.Now().UTC().Unix() >= s.Pin.ExpiresUnix || c.TLS.Symbol != s.Pin.Original.Symbol || c.TLS.Writer != s.Pin.Original.WriterID || !validIdentityURI(c.HistoricalWriterURI) || c.HistoricalWriterURI == c.TLS.WriterURI || c.HistoricalWriterURI == c.TLS.WalletURI || !ownerModeDigestsV3(c.ServerSPKISHA256, c.ReaderCertificateSHA256, c.ReaderSPKISHA256, c.HistoricalWriterCertificateSHA256, c.HistoricalWriterSPKISHA256) || c.ReaderCertificateSHA256 == c.HistoricalWriterCertificateSHA256 || c.ReaderSPKISHA256 == c.HistoricalWriterSPKISHA256 || c.ServerSPKISHA256 == c.ReaderSPKISHA256 || c.ServerSPKISHA256 == c.HistoricalWriterSPKISHA256 {
		return nil, ErrAuthority
	}
	leaf, e := tls.X509KeyPair(c.TLS.WriterCertPEM, c.TLS.WriterKeyPEM)
	if e != nil || leaf.Leaf == nil || !exactIdentity(leaf.Leaf, c.TLS.WriterURI) {
		return nil, ErrAuthority
	}
	d, k := sha256.Sum256(leaf.Leaf.Raw), sha256.Sum256(leaf.Leaf.RawSubjectPublicKeyInfo)
	if hex.EncodeToString(d[:]) != c.ReaderCertificateSHA256 || hex.EncodeToString(k[:]) != c.ReaderSPKISHA256 {
		return nil, ErrAuthority
	}
	roles := []ed25519.PublicKey{s.Pin.Original.Owner, s.Pin.Original.Release, s.Pin.Original.Checkpoint}
	for _, role := range roles {
		spki, e := x509.MarshalPKIXPublicKey(role)
		if e != nil {
			return nil, ErrAuthority
		}
		d := ownerModeDigestV3(spki)
		if d == c.ReaderSPKISHA256 || d == c.HistoricalWriterSPKISHA256 || d == c.ServerSPKISHA256 {
			return nil, ErrAuthority
		}
	}
	if k, ok := leaf.Leaf.PublicKey.(ed25519.PublicKey); ok && ownerModeDigestV3(k) == s.Pin.ApprovalKeySHA256 {
		return nil, ErrAuthority
	}
	target, h, e := privateAuthorityTransportWithPin(c.TLS, HistoricalStockOrderedReviewPathV1, c.ServerSPKISHA256)
	if e != nil {
		return nil, e
	}
	tr, ok := h.Transport.(*http.Transport)
	if !ok {
		return nil, ErrAuthority
	}
	prev := tr.TLSClientConfig.VerifyConnection
	tr.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		if prev == nil || prev(cs) != nil || len(cs.PeerCertificates) == 0 {
			return ErrAuthority
		}
		leaf := cs.PeerCertificates[0]
		if ownerModeDigestV3(leaf.Raw) == c.ReaderCertificateSHA256 || ownerModeDigestV3(leaf.Raw) == c.HistoricalWriterCertificateSHA256 {
			return ErrAuthority
		}
		if k, ok := leaf.PublicKey.(ed25519.PublicKey); ok && ownerModeDigestV3(k) == s.Pin.ApprovalKeySHA256 {
			return ErrAuthority
		}
		return nil
	}
	tr.ResponseHeaderTimeout = 13 * time.Second
	h.Timeout = 15 * time.Second
	return &HistoricalStockOrderedReviewClientV1{scope: s, reviewPin: p, target: target, http: h}, nil
}
func (c *HistoricalStockOrderedReviewClientV1) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *HistoricalStockOrderedReviewClientV1) MatchesScope(s HistoricalStockOrderedReviewScopeV1) bool {
	owned, ok := OwnHistoricalStockOrderedReviewScopeV1(s, time.Now().UTC().Unix())
	return c != nil && c.http != nil && ok && reflect.DeepEqual(c.scope, owned) && time.Now().UTC().Unix() < owned.Pin.ExpiresUnix
}
func (c *HistoricalStockOrderedReviewClientV1) ReadNext(ctx context.Context) ([]byte, error) {
	if c == nil || !c.MatchesScope(c.scope) || ctx == nil || ctx.Err() != nil {
		return nil, ErrAuthority
	}
	s := c.scope
	raw, e := json.Marshal(HistoricalStockOrderedReviewRequestV1{s.Pin.Original.Symbol})
	if e != nil || len(raw) > 1024 {
		return nil, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 14*time.Second)
	defer stop()
	checked, end := context.WithDeadline(bound, time.Unix(s.Pin.ExpiresUnix, 0))
	defer end()
	req, e := http.NewRequestWithContext(checked, http.MethodPost, c.target, bytes.NewReader(raw))
	if e != nil {
		return nil, ErrAuthority
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	res, e := c.http.Do(req)
	if e != nil {
		return nil, ErrUnknown
	}
	defer res.Body.Close()
	mt, params, me := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > HistoricalStockOrderedReviewMaxV1 {
		return nil, ErrUnknown
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, HistoricalStockOrderedReviewMaxV1+1))
	if e != nil || checked.Err() != nil || len(b) == 0 || len(b) > HistoricalStockOrderedReviewMaxV1 || ownerModeDigestV3(b) != c.reviewPin.RawReviewSHA256 {
		return nil, ErrUnknown
	}
	if _, e = DecodeHistoricalStockOrderedReviewV1(b, s.Pin, s.CurrentProof, time.Now().UTC().Unix()); e != nil || checked.Err() != nil || !c.MatchesScope(s) {
		return nil, ErrUnknown
	}
	return b, nil
}

// Read-only review uses two equal bounded native reads. No publish,
// ACK, retrying an effect, or advancement of any cursor occurs here.
func (c *HistoricalStockOrderedReviewClientV1) ReadAndVerifyNext(ctx context.Context, p HistoricalStockIndependentReviewPinV1) (HistoricalStockVerifiedReviewV1, error) {
	var z HistoricalStockVerifiedReviewV1
	p, ok := OwnHistoricalStockIndependentReviewPinV1(p, time.Now().UTC().Unix())
	if !ok || c == nil || !reflect.DeepEqual(c.reviewPin, p) || !c.MatchesScope(p.Scope) || ctx == nil || ctx.Err() != nil {
		return z, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	checked, end := context.WithDeadline(bound, time.Unix(p.Scope.Pin.ExpiresUnix, 0))
	defer end()
	a, e := c.ReadNext(checked)
	if e != nil || ownerModeDigestV3(a) != p.RawReviewSHA256 {
		return z, ErrUnknown
	}
	b, e := c.ReadNext(checked)
	if e != nil || checked.Err() != nil || !bytes.Equal(a, b) {
		return z, ErrUnknown
	}
	v, e := VerifyHistoricalStockIndependentReviewV1(a, p, time.Now().UTC().Unix())
	if e != nil || checked.Err() != nil || !c.MatchesScope(p.Scope) {
		return z, ErrUnknown
	}
	return v, nil
}
