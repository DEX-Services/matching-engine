package futuresv2wallet

import (
	"bytes"
	"context"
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

// The actual backend 621117d listener grants one exact incident independent read-only
// principal, not the current native writer. Scope/lease digest pinned at
// both ends; no raw writer token, authorization header or generic lookup.
type RiskIncidentOriginalClientConfigV7 struct {
	TLS                                                                    Config
	Scope                                                                  RiskIncidentOriginalReadScopeV7
	ServerSPKISHA256, ReaderCertificateSHA256, ReaderSPKISHA256            string
	NativeWriterURI, NativeWriterCertificateSHA256, NativeWriterSPKISHA256 string
}

func (RiskIncidentOriginalClientConfigV7) String() string {
	return "private fixed V7 original read-only configuration"
}
func (c RiskIncidentOriginalClientConfigV7) GoString() string           { return c.String() }
func (RiskIncidentOriginalClientConfigV7) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type RiskIncidentOriginalClientV7 struct {
	scope  RiskIncidentOriginalReadScopeV7
	target string
	http   *http.Client
}

func NewRiskIncidentOriginalClientV7(c RiskIncidentOriginalClientConfigV7) (*RiskIncidentOriginalClientV7, error) {
	s, owned := OwnRiskIncidentOriginalReadScopeV7(c.Scope)
	if !owned {
		return nil, ErrAuthority
	}
	raw, ok := strings.CutPrefix(c.TLS.Origin, "https://")
	ap, e := netip.ParseAddrPort(raw)
	if !ok || e != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || c.TLS.ServerName != ap.Addr().String() || !s.Valid() || time.Now().UTC().Unix() >= s.ExpiresUnix || c.TLS.Symbol != s.Symbol || c.TLS.Writer != s.WriterID || !validIdentityURI(c.NativeWriterURI) || c.NativeWriterURI == c.TLS.WriterURI || c.NativeWriterURI == c.TLS.WalletURI || !ownerModeDigestsV3(c.ServerSPKISHA256, c.ReaderCertificateSHA256, c.ReaderSPKISHA256, c.NativeWriterCertificateSHA256, c.NativeWriterSPKISHA256) || c.ReaderCertificateSHA256 == c.NativeWriterCertificateSHA256 || c.ReaderSPKISHA256 == c.NativeWriterSPKISHA256 || c.ServerSPKISHA256 == c.ReaderSPKISHA256 || c.ServerSPKISHA256 == c.NativeWriterSPKISHA256 {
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
	target, h, e := privateAuthorityTransportWithPin(c.TLS, RiskIncidentOriginalReadPathV7, c.ServerSPKISHA256)
	if e != nil {
		return nil, e
	}
	tr, ok := h.Transport.(*http.Transport)
	if !ok {
		h.CloseIdleConnections()
		return nil, ErrAuthority
	}
	tr.ResponseHeaderTimeout = 22 * time.Second
	h.Timeout = 25 * time.Second
	return &RiskIncidentOriginalClientV7{s, target, h}, nil
}
func (c *RiskIncidentOriginalClientV7) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *RiskIncidentOriginalClientV7) MatchesScope(s RiskIncidentOriginalReadScopeV7) bool {
	return c != nil && c.http != nil && reflect.DeepEqual(c.scope, s) && s.Valid() && time.Now().UTC().Unix() < s.ExpiresUnix
}
func (c *RiskIncidentOriginalClientV7) ReadOriginal(ctx context.Context) ([]byte, error) {
	if c == nil || !c.MatchesScope(c.scope) || ctx == nil || ctx.Err() != nil {
		return nil, ErrAuthority
	}
	s := c.scope
	raw, e := json.Marshal(RiskIncidentOriginalReadRequestV7{s.Symbol, s.IncidentID})
	if e != nil || len(raw) > 1024 {
		return nil, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 24*time.Second)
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
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > RiskIncidentOriginalReadMaxV7 {
		return nil, ErrUnknown
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, RiskIncidentOriginalReadMaxV7+1))
	if e != nil || checked.Err() != nil || len(b) == 0 || len(b) > RiskIncidentOriginalReadMaxV7 {
		return nil, ErrUnknown
	}
	if _, e = DecodeRiskIncidentOriginalReadbackV7(b, s); e != nil || checked.Err() != nil || !c.MatchesScope(s) {
		return nil, ErrUnknown
	}
	return b, nil
}

// One fixed scope, two identical actual native complete original reads; the
// independent proof pins are owned before any I/O. The 32MiB incident role
// is read-only and has a separate bounded horizon matching native server.
func (c *RiskIncidentOriginalClientV7) ReadAndReviewOriginal(ctx context.Context, p RiskIncidentOriginalReviewPinV7) (RiskIncidentVerifiedOriginalV7, error) {
	var z RiskIncidentVerifiedOriginalV7
	var ok bool
	p, ok = ownIncidentReviewPinV7(p)
	if !ok || !c.MatchesScope(p.Scope) || ctx == nil || ctx.Err() != nil || !ownerModeDigestsV3(p.OriginalReadSHA256, p.IndependentReadApprovalProofSHA256, p.IndependentReadProofSHA256, p.IndependentCurrentHeadsProofSHA256, p.NamespaceSHA256) {
		return z, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 50*time.Second)
	defer stop()
	checked, end := context.WithDeadline(bound, time.Unix(p.Scope.ExpiresUnix, 0))
	defer end()
	first, e := c.ReadOriginal(checked)
	if e != nil || ownerModeDigestV3(first) != p.OriginalReadSHA256 {
		return z, ErrUnknown
	}
	second, e := c.ReadOriginal(checked)
	if e != nil || checked.Err() != nil || !bytes.Equal(first, second) {
		return z, ErrUnknown
	}
	v, e := VerifyRiskIncidentOriginalV7(checked, first, p)
	if e != nil || checked.Err() != nil || !c.MatchesScope(p.Scope) {
		return z, ErrUnknown
	}
	return v, nil
}
