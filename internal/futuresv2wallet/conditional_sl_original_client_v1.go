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

// The actual backend 2234bce listener grants one independent read-only
// principal, not the current native writer. Group/lease digest pinned at
// both ends; no raw writer token, authorization header or generic lookup.
type ConditionalSLOriginalClientConfigV1 struct {
	TLS                                                                    Config
	Scope                                                                  ConditionalSLOriginalReadPinV1
	ServerSPKISHA256, ReaderCertificateSHA256, ReaderSPKISHA256            string
	NativeWriterURI, NativeWriterCertificateSHA256, NativeWriterSPKISHA256 string
}

func (ConditionalSLOriginalClientConfigV1) String() string {
	return "private fixed SL original read-only configuration"
}
func (c ConditionalSLOriginalClientConfigV1) GoString() string           { return c.String() }
func (ConditionalSLOriginalClientConfigV1) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type ConditionalSLOriginalClientV1 struct {
	scope  ConditionalSLOriginalReadPinV1
	target string
	http   *http.Client
}

func NewConditionalSLOriginalClientV1(c ConditionalSLOriginalClientConfigV1) (*ConditionalSLOriginalClientV1, error) {
	s, owned := OwnConditionalSLOriginalReadPinV1(c.Scope)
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
	target, h, e := privateAuthorityTransportWithPin(c.TLS, ConditionalSLOriginalReadPathV1, c.ServerSPKISHA256)
	if e != nil {
		return nil, e
	}
	tr, ok := h.Transport.(*http.Transport)
	if !ok {
		return nil, ErrAuthority
	}
	tr.ResponseHeaderTimeout = 13 * time.Second
	h.Timeout = 15 * time.Second
	return &ConditionalSLOriginalClientV1{s, target, h}, nil
}
func (c *ConditionalSLOriginalClientV1) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *ConditionalSLOriginalClientV1) MatchesScope(s ConditionalSLOriginalReadPinV1) bool {
	owned, ok := OwnConditionalSLOriginalReadPinV1(s)
	return c != nil && c.http != nil && ok && reflect.DeepEqual(c.scope, owned) && time.Now().UTC().Unix() < owned.ExpiresUnix
}
func (c *ConditionalSLOriginalClientV1) ReadOriginal(ctx context.Context) ([]byte, error) {
	if c == nil || !c.MatchesScope(c.scope) || ctx == nil || ctx.Err() != nil {
		return nil, ErrAuthority
	}
	s := c.scope
	raw, e := json.Marshal(ConditionalSLOriginalReadRequestV1{s.Head.Symbol, s.GroupRef})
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
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > ConditionalSLOriginalReadMaxV1 {
		return nil, ErrUnknown
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, ConditionalSLOriginalReadMaxV1+1))
	if e != nil || checked.Err() != nil || len(b) == 0 || len(b) > ConditionalSLOriginalReadMaxV1 {
		return nil, ErrUnknown
	}
	if _, e = DecodeConditionalSLOriginalReadbackV1(b, s, time.Now().UTC().Unix()); e != nil || checked.Err() != nil || !c.MatchesScope(s) {
		return nil, ErrUnknown
	}
	return b, nil
}

// ReadAndVerifyOriginal is read-only. In particular, a dormant native
// group can have unresolved intents outside this fixed reader's projection.
func (c *ConditionalSLOriginalClientV1) ReadAndVerifyOriginal(ctx context.Context, p ConditionalSLNativeReadPinV1, current, armPrestate NativePlanVerifiedPrestateV1, arm VerifiedConditionalArmV1, opening OwnerModeVerifiedRecoveryV3, openingPlan []byte) (ConditionalSLVerifiedNativeReadV1, error) {
	var z ConditionalSLVerifiedNativeReadV1
	if !c.MatchesScope(p.Scope) || ctx == nil || ctx.Err() != nil || !ownerModeDigestsV3(p.ReadSHA256, p.IndependentReadProofSHA256) {
		return z, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	checked, end := context.WithDeadline(bound, time.Unix(p.Scope.ExpiresUnix, 0))
	defer end()
	a, e := c.ReadOriginal(checked)
	if e != nil || ownerModeDigestV3(a) != p.ReadSHA256 {
		return z, ErrUnknown
	}
	b, e := c.ReadOriginal(checked)
	if e != nil || checked.Err() != nil || !bytes.Equal(a, b) {
		return z, ErrUnknown
	}
	v, e := VerifyConditionalSLNativeReadV1(a, p, current, armPrestate, arm, opening, openingPlan, time.Now().UTC().Unix())
	if e != nil || checked.Err() != nil || !c.MatchesScope(p.Scope) {
		return z, ErrUnknown
	}
	return v, nil
}
