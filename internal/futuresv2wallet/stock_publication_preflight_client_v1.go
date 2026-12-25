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

// The actual backend ef50593 listener grants one independent read-only
// principal, not the current native writer. Exact one-next cursor and current lease digest pinned at
// both ends; no raw writer token, authorization header or generic lookup.
type StockPublicationPreflightClientConfigV1 struct {
	TLS                                                                    Config
	ReviewPin                                                              StockPublicationPreflightPinV1
	ServerSPKISHA256, ReaderCertificateSHA256, ReaderSPKISHA256            string
	NativeWriterURI, NativeWriterCertificateSHA256, NativeWriterSPKISHA256 string
}

func (StockPublicationPreflightClientConfigV1) String() string {
	return "private fixed stock publication preflight HELD-only configuration"
}
func (c StockPublicationPreflightClientConfigV1) GoString() string { return c.String() }
func (StockPublicationPreflightClientConfigV1) MarshalJSON() ([]byte, error) {
	return nil, ErrAuthority
}

type StockPublicationPreflightClientV1 struct {
	scope     StockPublicationPreflightPinV1
	signerTLS [3]string
	target    string
	http      *http.Client
}

func NewStockPublicationPreflightClientV1(c StockPublicationPreflightClientConfigV1) (*StockPublicationPreflightClientV1, error) {
	p, owned := OwnStockPublicationPreflightPinV1(c.ReviewPin, time.Now().UTC().Unix())
	s := p
	var writer, path, approvalKey string
	var roles []ed25519.PublicKey
	if !owned {
		return nil, ErrAuthority
	}
	if p.Mode == StockPublicationActiveReviewModeV1 {
		writer = p.Active.Head.WriterID
		path = StockPublicationActivePreflightPathV1
		approvalKey = p.Active.ReadApprovalKeySHA256
		roles = []ed25519.PublicKey{p.Active.CurrentCheckpointSigner.Key}
	} else {
		writer = p.Historical.Pin.Original.WriterID
		path = StockPublicationHistoricalPreflightPathV1
		approvalKey = p.Historical.Pin.ApprovalKeySHA256
		roles = []ed25519.PublicKey{p.Historical.Pin.Original.Owner, p.Historical.Pin.Original.Release, p.Historical.Pin.Original.Checkpoint}
	}
	raw, ok := strings.CutPrefix(c.TLS.Origin, "https://")
	ap, e := netip.ParseAddrPort(raw)
	if !ok || e != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || c.TLS.ServerName != ap.Addr().String() || !owned || time.Now().UTC().Unix() >= s.ExpiresUnix || c.TLS.Symbol != s.Reference.Symbol || c.TLS.Writer != writer || !validIdentityURI(c.NativeWriterURI) || c.NativeWriterURI == c.TLS.WriterURI || c.NativeWriterURI == c.TLS.WalletURI || !ownerModeDigestsV3(c.ServerSPKISHA256, c.ReaderCertificateSHA256, c.ReaderSPKISHA256, c.NativeWriterCertificateSHA256, c.NativeWriterSPKISHA256) || c.ReaderCertificateSHA256 == c.NativeWriterCertificateSHA256 || c.ReaderSPKISHA256 == c.NativeWriterSPKISHA256 || c.ServerSPKISHA256 == c.ReaderSPKISHA256 || c.ServerSPKISHA256 == c.NativeWriterSPKISHA256 {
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
	for _, role := range roles {
		spki, e := x509.MarshalPKIXPublicKey(role)
		if e != nil {
			return nil, ErrAuthority
		}
		d := ownerModeDigestV3(spki)
		if d == c.ReaderSPKISHA256 || d == c.NativeWriterSPKISHA256 || d == c.ServerSPKISHA256 {
			return nil, ErrAuthority
		}
	}
	if k, ok := leaf.Leaf.PublicKey.(ed25519.PublicKey); ok && ownerModeDigestV3(k) == approvalKey {
		return nil, ErrAuthority
	}
	target, h, e := privateAuthorityTransportWithPin(c.TLS, path, c.ServerSPKISHA256)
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
		if k, ok := leaf.PublicKey.(ed25519.PublicKey); ok && ownerModeDigestV3(k) == approvalKey {
			return ErrAuthority
		}
		return nil
	}
	tr.ResponseHeaderTimeout = 21 * time.Second
	h.Timeout = 23 * time.Second
	return &StockPublicationPreflightClientV1{scope: s, signerTLS: [3]string{c.ServerSPKISHA256, c.ReaderSPKISHA256, c.NativeWriterSPKISHA256}, target: target, http: h}, nil
}
func (c *StockPublicationPreflightClientV1) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *StockPublicationPreflightClientV1) MatchesScope(s StockPublicationPreflightPinV1) bool {
	owned, ok := OwnStockPublicationPreflightPinV1(s, time.Now().UTC().Unix())
	return c != nil && c.http != nil && ok && reflect.DeepEqual(c.scope, owned) && time.Now().UTC().Unix() < owned.ExpiresUnix
}
func (c *StockPublicationPreflightClientV1) read(ctx context.Context) ([]byte, error) {
	if c == nil || !c.MatchesScope(c.scope) || ctx == nil || ctx.Err() != nil {
		return nil, ErrAuthority
	}
	s := c.scope
	raw, e := json.Marshal(StockUnionPublicationReviewRequestV1{s.Reference.Symbol})
	if e != nil || len(raw) > 1024 {
		return nil, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 22*time.Second)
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
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > StockPublicationPreflightMaxV1 {
		return nil, ErrUnknown
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, StockPublicationPreflightMaxV1+1))
	if e != nil || checked.Err() != nil || len(b) == 0 || len(b) > StockPublicationPreflightMaxV1 {
		return nil, ErrUnknown
	}
	if checked.Err() != nil || !c.MatchesScope(s) {
		return nil, ErrUnknown
	}
	return b, nil
}

// The actual ef50593 server holds two equal native reads before returning
// this single handoff. The matcher independently reconstructs the retained
// proof DTO and never promotes it into a publication or cursor capability.
func (c *StockPublicationPreflightClientV1) ReadAndVerifyHeld(ctx context.Context, p StockPublicationPreflightPinV1) (StockPublicationVerifiedPreflightV1, error) {
	var z StockPublicationVerifiedPreflightV1
	if c == nil || !c.MatchesScope(p) || ctx == nil || ctx.Err() != nil {
		return z, ErrAuthority
	}
	raw, e := c.read(ctx)
	if e != nil {
		return z, e
	}
	v, e := VerifyStockPublicationHeldPreflightV1(raw, c.scope, time.Now().UTC().Unix())
	if e != nil || ctx.Err() != nil || !c.MatchesScope(p) {
		return z, ErrUnknown
	}
	for _, s := range v.proofSignerSPKI {
		for _, t := range c.signerTLS {
			if s == t {
				return z, ErrAuthority
			}
		}
	}
	return v, nil
}
