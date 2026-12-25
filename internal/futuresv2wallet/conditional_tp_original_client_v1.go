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

// The actual backend bdacd1a3 listener grants one independent read-only
// principal, not the current native writer. Group/action and combined checkpoint/lease digest pinned at
// both ends; no raw writer token, authorization header or generic lookup.
type ConditionalTPOriginalClientConfigV1 struct {
	TLS                                                                    Config
	Scope                                                                  ConditionalTPOriginalPinV1
	ServerSPKISHA256, ReaderCertificateSHA256, ReaderSPKISHA256            string
	NativeWriterURI, NativeWriterCertificateSHA256, NativeWriterSPKISHA256 string
}

func (ConditionalTPOriginalClientConfigV1) String() string {
	return "private fixed combined TP original read-only configuration"
}
func (c ConditionalTPOriginalClientConfigV1) GoString() string           { return c.String() }
func (ConditionalTPOriginalClientConfigV1) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type ConditionalTPOriginalClientV1 struct {
	scope  ConditionalTPOriginalPinV1
	target string
	http   *http.Client
}

// Exact native dedicated original endpoint rejects any visible TLS
// Ed25519 key alias with independently retained proof roles.
func tpOriginalTLSProofKeyAliasV1(p ConditionalTPOriginalPinV1, k ed25519.PublicKey) bool {
	d := ownerModeDigestV3(k)
	if d == p.Current.CombinedSignerKeySHA256 || d == p.ReadApprovalKeySHA256 {
		return true
	}
	for _, x := range []OwnerFeeSignerPinV1{p.OwnerSigner, p.PolicySigner, p.GroupSigner, p.MarkSigner, p.OriginalRecoverySigner, p.CurrentBaseSigner} {
		if d == ownerModeDigestV3(x.Key) {
			return true
		}
	}
	return false
}

func NewConditionalTPOriginalClientV1(c ConditionalTPOriginalClientConfigV1) (*ConditionalTPOriginalClientV1, error) {
	s, owned := OwnConditionalTPOriginalPinV1(c.Scope)
	raw, ok := strings.CutPrefix(c.TLS.Origin, "https://")
	ap, e := netip.ParseAddrPort(raw)
	if !ok || e != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || c.TLS.ServerName != ap.Addr().String() || !owned || time.Now().UTC().Unix() >= s.ExpiresUnix || c.TLS.Symbol != s.Current.Head.Symbol || c.TLS.Writer != s.Current.Head.WriterID || !validIdentityURI(c.NativeWriterURI) || c.NativeWriterURI == c.TLS.WriterURI || c.NativeWriterURI == c.TLS.WalletURI || !ownerModeDigestsV3(c.ServerSPKISHA256, c.ReaderCertificateSHA256, c.ReaderSPKISHA256, c.NativeWriterCertificateSHA256, c.NativeWriterSPKISHA256) || c.ReaderCertificateSHA256 == c.NativeWriterCertificateSHA256 || c.ReaderSPKISHA256 == c.NativeWriterSPKISHA256 || c.ServerSPKISHA256 == c.ReaderSPKISHA256 || c.ServerSPKISHA256 == c.NativeWriterSPKISHA256 {
		return nil, ErrAuthority
	}
	leaf, e := tls.X509KeyPair(c.TLS.WriterCertPEM, c.TLS.WriterKeyPEM)
	if e != nil || leaf.Leaf == nil || !exactIdentity(leaf.Leaf, c.TLS.WriterURI) {
		return nil, ErrAuthority
	}
	if pub, ok := leaf.Leaf.PublicKey.(ed25519.PublicKey); ok && tpOriginalTLSProofKeyAliasV1(s, pub) {
		return nil, ErrAuthority
	}
	d, k := sha256.Sum256(leaf.Leaf.Raw), sha256.Sum256(leaf.Leaf.RawSubjectPublicKeyInfo)
	if hex.EncodeToString(d[:]) != c.ReaderCertificateSHA256 || hex.EncodeToString(k[:]) != c.ReaderSPKISHA256 {
		return nil, ErrAuthority
	}
	target, h, e := privateAuthorityTransportWithPin(c.TLS, ConditionalTPOriginalPathV1, c.ServerSPKISHA256)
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
		cert := cs.PeerCertificates[0]
		if ownerModeDigestV3(cert.Raw) == c.ReaderCertificateSHA256 || ownerModeDigestV3(cert.Raw) == c.NativeWriterCertificateSHA256 {
			return ErrAuthority
		}
		if pub, ok := cert.PublicKey.(ed25519.PublicKey); ok && tpOriginalTLSProofKeyAliasV1(s, pub) {
			return ErrAuthority
		}
		return nil
	}
	tr.ResponseHeaderTimeout = 13 * time.Second
	h.Timeout = 15 * time.Second
	return &ConditionalTPOriginalClientV1{s, target, h}, nil
}
func (c *ConditionalTPOriginalClientV1) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *ConditionalTPOriginalClientV1) MatchesScope(s ConditionalTPOriginalPinV1) bool {
	owned, ok := OwnConditionalTPOriginalPinV1(s)
	return c != nil && c.http != nil && ok && reflect.DeepEqual(c.scope, owned) && time.Now().UTC().Unix() < owned.ExpiresUnix
}
func (c *ConditionalTPOriginalClientV1) ReadOriginal(ctx context.Context) ([]byte, error) {
	if c == nil || !c.MatchesScope(c.scope) || ctx == nil || ctx.Err() != nil {
		return nil, ErrAuthority
	}
	s := c.scope
	raw, e := json.Marshal(ConditionalTPOriginalRequestV1{s.Current.Head.Symbol, s.GroupRef, s.ActionRef})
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
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > ConditionalTPOriginalMaxV1 {
		return nil, ErrUnknown
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, ConditionalTPOriginalMaxV1+1))
	if e != nil || checked.Err() != nil || len(b) == 0 || len(b) > ConditionalTPOriginalMaxV1 {
		return nil, ErrUnknown
	}
	if _, e = DecodeConditionalTPOriginalReadbackV1(b, s, time.Now().UTC().Unix()); e != nil || checked.Err() != nil || !c.MatchesScope(s) {
		return nil, ErrUnknown
	}
	return b, nil
}

// Two identical actual native original reads; current and historical arm
// independently verified. Empty action remains arm-only, never absence.
func (c *ConditionalTPOriginalClientV1) ReadAndVerifyOriginal(ctx context.Context, p ConditionalTPOriginalReviewPinV1, current, armBefore VerifiedConditionalTPCurrentV1, arm VerifiedConditionalArmV1, opening OwnerModeVerifiedRecoveryV3, openingPlan []byte) (VerifiedConditionalTPOriginalV1, error) {
	var z VerifiedConditionalTPOriginalV1
	if !c.MatchesScope(p.Scope) || ctx == nil || ctx.Err() != nil || !ownerModeDigestsV3(p.OriginalReadSHA256, p.IndependentReadProofSHA256) {
		return z, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	checked, end := context.WithDeadline(bound, time.Unix(p.Scope.ExpiresUnix, 0))
	defer end()
	a, e := c.ReadOriginal(checked)
	if e != nil || ownerModeDigestV3(a) != p.OriginalReadSHA256 {
		return z, ErrUnknown
	}
	b, e := c.ReadOriginal(checked)
	if e != nil || checked.Err() != nil || !bytes.Equal(a, b) {
		return z, ErrUnknown
	}
	v, e := VerifyConditionalTPOriginalV1(a, p, current, armBefore, arm, opening, openingPlan, time.Now().UTC().Unix())
	if e != nil || checked.Err() != nil || !c.MatchesScope(p.Scope) {
		return z, ErrUnknown
	}
	return v, nil
}
