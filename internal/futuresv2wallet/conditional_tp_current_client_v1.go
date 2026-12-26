package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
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

// The actual backend 68c9b937 listener grants one independent read-only
// principal, not the current native writer. Combined checkpoint/lease digest pinned at
// both ends; no raw writer token, authorization header or generic lookup.
type ConditionalTPCurrentClientConfigV1 struct {
	TLS                                                                    Config
	Scope                                                                  ConditionalTPCurrentPinV1
	ServerSPKISHA256, ReaderCertificateSHA256, ReaderSPKISHA256            string
	NativeWriterURI, NativeWriterCertificateSHA256, NativeWriterSPKISHA256 string
}

func (ConditionalTPCurrentClientConfigV1) String() string {
	return "private fixed combined TP current read-only configuration"
}
func (c ConditionalTPCurrentClientConfigV1) GoString() string           { return c.String() }
func (ConditionalTPCurrentClientConfigV1) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type ConditionalTPCurrentClientV1 struct {
	scope     ConditionalTPCurrentPinV1
	target    string
	http      *http.Client
	principal conditionalDualReadPrincipalV1
}

func NewConditionalTPCurrentClientV1(c ConditionalTPCurrentClientConfigV1) (*ConditionalTPCurrentClientV1, error) {
	s, owned := OwnConditionalTPCurrentPinV1(c.Scope)
	raw, ok := strings.CutPrefix(c.TLS.Origin, "https://")
	ap, e := netip.ParseAddrPort(raw)
	if !ok || e != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || c.TLS.ServerName != ap.Addr().String() || !owned || time.Now().UTC().Unix() >= s.ExpiresUnix || c.TLS.Symbol != s.Head.Symbol || c.TLS.Writer != s.Head.WriterID || !validIdentityURI(c.NativeWriterURI) || c.NativeWriterURI == c.TLS.WriterURI || c.NativeWriterURI == c.TLS.WalletURI || !ownerModeDigestsV3(c.ServerSPKISHA256, c.ReaderCertificateSHA256, c.ReaderSPKISHA256, c.NativeWriterCertificateSHA256, c.NativeWriterSPKISHA256) || c.ReaderCertificateSHA256 == c.NativeWriterCertificateSHA256 || c.ReaderSPKISHA256 == c.NativeWriterSPKISHA256 || c.ServerSPKISHA256 == c.ReaderSPKISHA256 || c.ServerSPKISHA256 == c.NativeWriterSPKISHA256 {
		return nil, ErrAuthority
	}
	leaf, e := tls.X509KeyPair(c.TLS.WriterCertPEM, c.TLS.WriterKeyPEM)
	if e != nil || leaf.Leaf == nil || !exactIdentity(leaf.Leaf, c.TLS.WriterURI) {
		return nil, ErrAuthority
	}
	if pub, ok := leaf.Leaf.PublicKey.(ed25519.PublicKey); ok && ownerModeDigestV3(pub) == s.CombinedSignerKeySHA256 {
		return nil, ErrAuthority
	}
	d, k := sha256.Sum256(leaf.Leaf.Raw), sha256.Sum256(leaf.Leaf.RawSubjectPublicKeyInfo)
	if hex.EncodeToString(d[:]) != c.ReaderCertificateSHA256 || hex.EncodeToString(k[:]) != c.ReaderSPKISHA256 {
		return nil, ErrAuthority
	}
	target, h, e := privateAuthorityTransportWithPin(c.TLS, ConditionalTPCurrentPathV1, c.ServerSPKISHA256)
	if e != nil {
		return nil, e
	}
	tr, ok := h.Transport.(*http.Transport)
	if !ok {
		return nil, ErrAuthority
	}
	// Prove the exact key installed by the actual private transport,
	// not merely a role name or caller-supplied certificate commitment.
	if tr.TLSClientConfig == nil || len(tr.TLSClientConfig.Certificates) != 1 ||
		tr.TLSClientConfig.Certificates[0].Leaf == nil ||
		ownerModeDigestV3(tr.TLSClientConfig.Certificates[0].Leaf.Raw) != c.ReaderCertificateSHA256 ||
		ownerModeDigestV3(tr.TLSClientConfig.Certificates[0].Leaf.RawSubjectPublicKeyInfo) != c.ReaderSPKISHA256 {
		h.CloseIdleConnections()
		return nil, ErrAuthority
	}
	prev := tr.TLSClientConfig.VerifyConnection
	tr.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		if prev == nil || prev(cs) != nil || len(cs.PeerCertificates) == 0 {
			return ErrAuthority
		}
		cert := cs.PeerCertificates[0]
		if ownerModeDigestV3(cert.Raw) == c.ReaderCertificateSHA256 || ownerModeDigestV3(cert.Raw) == c.NativeWriterCertificateSHA256 {
			return ErrAuthority
		}
		if pub, ok := cert.PublicKey.(ed25519.PublicKey); ok && ownerModeDigestV3(pub) == s.CombinedSignerKeySHA256 {
			return ErrAuthority
		}
		return nil
	}
	tr.ResponseHeaderTimeout = 13 * time.Second
	h.Timeout = 15 * time.Second
	return &ConditionalTPCurrentClientV1{scope: s, target: target, http: h, principal: conditionalDualReadPrincipalV1{c.TLS.Origin, c.TLS.WriterURI, c.TLS.WalletURI, c.ReaderSPKISHA256, c.ServerSPKISHA256, c.NativeWriterURI, c.NativeWriterCertificateSHA256, c.NativeWriterSPKISHA256}}, nil
}
func (c *ConditionalTPCurrentClientV1) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *ConditionalTPCurrentClientV1) MatchesScope(s ConditionalTPCurrentPinV1) bool {
	owned, ok := OwnConditionalTPCurrentPinV1(s)
	return c != nil && c.http != nil && ok && reflect.DeepEqual(c.scope, owned) && time.Now().UTC().Unix() < owned.ExpiresUnix
}
func (c *ConditionalTPCurrentClientV1) ReadCurrent(ctx context.Context) ([]byte, error) {
	if c == nil || !c.MatchesScope(c.scope) || ctx == nil || ctx.Err() != nil {
		return nil, ErrAuthority
	}
	s := c.scope
	raw, e := json.Marshal(ConditionalTPCurrentRequestV1{s.Head.Symbol, s.CombinedCheckpointRef})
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
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > ConditionalTPCurrentMaxV1 {
		return nil, ErrUnknown
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, ConditionalTPCurrentMaxV1+1))
	if e != nil || checked.Err() != nil || len(b) == 0 || len(b) > ConditionalTPCurrentMaxV1 {
		return nil, ErrUnknown
	}
	if _, e = DecodeConditionalTPCurrentReadbackV1(b, s, time.Now().UTC().Unix()); e != nil || checked.Err() != nil || !c.MatchesScope(s) {
		return nil, ErrUnknown
	}
	return b, nil
}

// Independently authenticated current combined read and complete expected
// protective roster, verified twice; no execution or signing.
func (c *ConditionalTPCurrentClientV1) ReadAndVerifyCurrent(ctx context.Context, p ConditionalTPCurrentReviewPinV1, base NativePlanVerifiedPrestateV1, protection []StockConditionalBookRowV1) (VerifiedConditionalTPCurrentV1, error) {
	var z VerifiedConditionalTPCurrentV1
	if !c.MatchesScope(p.Scope) || ctx == nil || ctx.Err() != nil || !ownerModeDigestsV3(p.OriginalReadSHA256, p.IndependentCombinedProofSHA256, p.ProtectionRosterSHA256, p.IndependentProtectionRosterProofSHA256) || len(protection) > 512 {
		return z, ErrAuthority
	}
	if protection == nil {
		return z, ErrAuthority
	}
	protection = append([]StockConditionalBookRowV1{}, protection...)
	bound, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	checked, end := context.WithDeadline(bound, time.Unix(p.Scope.ExpiresUnix, 0))
	defer end()
	a, e := c.ReadCurrent(checked)
	if e != nil || ownerModeDigestV3(a) != p.OriginalReadSHA256 {
		return z, ErrUnknown
	}
	b, e := c.ReadCurrent(checked)
	if e != nil || checked.Err() != nil || !bytes.Equal(a, b) {
		return z, ErrUnknown
	}
	v, e := VerifyConditionalTPCurrentV1(a, p, base, protection, time.Now().UTC().Unix())
	if e != nil || checked.Err() != nil || !c.MatchesScope(p.Scope) {
		return z, ErrUnknown
	}
	return v, nil
}
