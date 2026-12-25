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

// The actual backend a0bdffbd listener grants one independent read-only
// principal, not the current native writer. Exact one-next cursor and current lease digest pinned at
// both ends; no raw writer token, authorization header or generic lookup.
type StockUnionPublicationReviewClientConfigV1 struct {
	TLS                                                                    Config
	ReviewPin                                                              StockUnionIndependentReviewPinV1
	ServerSPKISHA256, ReaderCertificateSHA256, ReaderSPKISHA256            string
	NativeWriterURI, NativeWriterCertificateSHA256, NativeWriterSPKISHA256 string
}

func (StockUnionPublicationReviewClientConfigV1) String() string {
	return "private fixed ordered union publication REVIEW-only configuration"
}
func (c StockUnionPublicationReviewClientConfigV1) GoString() string { return c.String() }
func (StockUnionPublicationReviewClientConfigV1) MarshalJSON() ([]byte, error) {
	return nil, ErrAuthority
}

type StockUnionPublicationReviewClientV1 struct {
	scope     StockUnionPublicationReviewPinV1
	reviewPin StockUnionIndependentReviewPinV1
	target    string
	http      *http.Client
}

func NewStockUnionPublicationReviewClientV1(c StockUnionPublicationReviewClientConfigV1) (*StockUnionPublicationReviewClientV1, error) {
	p, owned := OwnStockUnionIndependentReviewPinV1(c.ReviewPin)
	s := p.Scope
	raw, ok := strings.CutPrefix(c.TLS.Origin, "https://")
	ap, e := netip.ParseAddrPort(raw)
	if !ok || e != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || c.TLS.ServerName != ap.Addr().String() || !owned || time.Now().UTC().Unix() >= s.ExpiresUnix || c.TLS.Symbol != s.Head.Symbol || c.TLS.Writer != s.Head.WriterID || !validIdentityURI(c.NativeWriterURI) || c.NativeWriterURI == c.TLS.WriterURI || c.NativeWriterURI == c.TLS.WalletURI || !ownerModeDigestsV3(c.ServerSPKISHA256, c.ReaderCertificateSHA256, c.ReaderSPKISHA256, c.NativeWriterCertificateSHA256, c.NativeWriterSPKISHA256) || c.ReaderCertificateSHA256 == c.NativeWriterCertificateSHA256 || c.ReaderSPKISHA256 == c.NativeWriterSPKISHA256 || c.ServerSPKISHA256 == c.ReaderSPKISHA256 || c.ServerSPKISHA256 == c.NativeWriterSPKISHA256 {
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
	roles := []OwnerFeeSignerPinV1{s.CurrentCheckpointSigner}
	if p.OriginalRecoverySignerRef != "" {
		roles = append(roles, OwnerFeeSignerPinV1{Ref: p.OriginalRecoverySignerRef, Key: p.OriginalRecoveryKey})
	}
	for _, role := range roles {
		spki, e := x509.MarshalPKIXPublicKey(role.Key)
		if e != nil {
			return nil, ErrAuthority
		}
		d := ownerModeDigestV3(spki)
		if d == c.ReaderSPKISHA256 || d == c.NativeWriterSPKISHA256 || d == c.ServerSPKISHA256 {
			return nil, ErrAuthority
		}
	}
	if k, ok := leaf.Leaf.PublicKey.(ed25519.PublicKey); ok && ownerModeDigestV3(k) == s.ReadApprovalKeySHA256 {
		return nil, ErrAuthority
	}
	target, h, e := privateAuthorityTransportWithPin(c.TLS, StockUnionPublicationReviewPathV1, c.ServerSPKISHA256)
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
		if ownerModeDigestV3(leaf.Raw) == c.ReaderCertificateSHA256 || ownerModeDigestV3(leaf.Raw) == c.NativeWriterCertificateSHA256 {
			return ErrAuthority
		}
		if k, ok := leaf.PublicKey.(ed25519.PublicKey); ok && ownerModeDigestV3(k) == s.ReadApprovalKeySHA256 {
			return ErrAuthority
		}
		return nil
	}
	tr.ResponseHeaderTimeout = 13 * time.Second
	h.Timeout = 15 * time.Second
	return &StockUnionPublicationReviewClientV1{scope: s, reviewPin: p, target: target, http: h}, nil
}
func (c *StockUnionPublicationReviewClientV1) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *StockUnionPublicationReviewClientV1) MatchesScope(s StockUnionPublicationReviewPinV1) bool {
	owned, ok := OwnStockUnionPublicationReviewPinV1(s)
	return c != nil && c.http != nil && ok && reflect.DeepEqual(c.scope, owned) && time.Now().UTC().Unix() < owned.ExpiresUnix
}
func (c *StockUnionPublicationReviewClientV1) ReadNext(ctx context.Context) ([]byte, error) {
	if c == nil || !c.MatchesScope(c.scope) || ctx == nil || ctx.Err() != nil {
		return nil, ErrAuthority
	}
	s := c.scope
	raw, e := json.Marshal(StockUnionPublicationReviewRequestV1{s.Head.Symbol})
	if e != nil || len(raw) > 1024 {
		return nil, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 14*time.Second)
	defer stop()
	checked, end := context.WithDeadline(bound, time.Unix(s.ExpiresUnix, 0))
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
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > StockUnionPublicationReviewMaxV1 {
		return nil, ErrUnknown
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, StockUnionPublicationReviewMaxV1+1))
	if e != nil || checked.Err() != nil || len(b) == 0 || len(b) > StockUnionPublicationReviewMaxV1 {
		return nil, ErrUnknown
	}
	if _, e = DecodeStockUnionPublicationReviewV1(b, s, time.Now().UTC().Unix()); e != nil || checked.Err() != nil || !c.MatchesScope(s) {
		return nil, ErrUnknown
	}
	return b, nil
}

// Read-only review uses two equal bounded native reads. No publish,
// ACK, retrying an effect, or advancement of any cursor occurs here.
func (c *StockUnionPublicationReviewClientV1) ReadAndVerifyNext(ctx context.Context, p StockUnionIndependentReviewPinV1, current NativePlanVerifiedPrestateV1, original StockUnionVerifiedOriginalEvidenceV1) (StockUnionVerifiedReviewV1, error) {
	var z StockUnionVerifiedReviewV1
	p, ok := OwnStockUnionIndependentReviewPinV1(p)
	if !ok || c == nil || !reflect.DeepEqual(c.reviewPin, p) || !c.MatchesScope(p.Scope) || ctx == nil || ctx.Err() != nil {
		return z, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	checked, end := context.WithDeadline(bound, time.Unix(p.Scope.ExpiresUnix, 0))
	defer end()
	a, e := c.ReadNext(checked)
	if e != nil || ownerModeDigestV3(a) != p.RawReviewSHA256 {
		return z, ErrUnknown
	}
	b, e := c.ReadNext(checked)
	if e != nil || checked.Err() != nil || !bytes.Equal(a, b) {
		return z, ErrUnknown
	}
	v, e := VerifyStockUnionIndependentReviewV1(a, p, current, original, time.Now().UTC().Unix())
	if e != nil || checked.Err() != nil || !c.MatchesScope(p.Scope) {
		return z, ErrUnknown
	}
	return v, nil
}
