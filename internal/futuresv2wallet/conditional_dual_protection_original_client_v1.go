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

// The actual backend 83a4da22 listener grants one independent read-only
// principal, not the current native writer. Own group/action and combined checkpoint/lease digest pinned at
// both ends; no raw writer token, authorization header or generic lookup.
type ConditionalDualProtectionOriginalClientConfigV1 struct {
	TLS                                                                    Config
	Scope                                                                  ConditionalDualProtectionOriginalPinV1
	ServerSPKISHA256, ReaderCertificateSHA256, ReaderSPKISHA256            string
	NativeWriterURI, NativeWriterCertificateSHA256, NativeWriterSPKISHA256 string
}

func (ConditionalDualProtectionOriginalClientConfigV1) String() string {
	return "private fixed dual protection own-group original read-only configuration"
}
func (c ConditionalDualProtectionOriginalClientConfigV1) GoString() string { return c.String() }
func (ConditionalDualProtectionOriginalClientConfigV1) MarshalJSON() ([]byte, error) {
	return nil, ErrAuthority
}

type ConditionalDualProtectionOriginalClientV1 struct {
	scope  ConditionalDualProtectionOriginalPinV1
	target string
	http   *http.Client
}

func NewConditionalDualProtectionOriginalClientV1(c ConditionalDualProtectionOriginalClientConfigV1) (*ConditionalDualProtectionOriginalClientV1, error) {
	s, owned := OwnConditionalDualProtectionOriginalPinV1(c.Scope)
	raw, ok := strings.CutPrefix(c.TLS.Origin, "https://")
	ap, e := netip.ParseAddrPort(raw)
	if !ok || e != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || c.TLS.ServerName != ap.Addr().String() || !owned || time.Now().UTC().Unix() >= s.Group.ExpiresUnix || c.TLS.Symbol != s.Group.Current.Head.Symbol || c.TLS.Writer != s.Group.Current.Head.WriterID || !validIdentityURI(c.NativeWriterURI) || c.NativeWriterURI == c.TLS.WriterURI || c.NativeWriterURI == c.TLS.WalletURI || !ownerModeDigestsV3(c.ServerSPKISHA256, c.ReaderCertificateSHA256, c.ReaderSPKISHA256, c.NativeWriterCertificateSHA256, c.NativeWriterSPKISHA256) || c.ReaderCertificateSHA256 == c.NativeWriterCertificateSHA256 || c.ReaderSPKISHA256 == c.NativeWriterSPKISHA256 || c.ServerSPKISHA256 == c.ReaderSPKISHA256 || c.ServerSPKISHA256 == c.NativeWriterSPKISHA256 {
		return nil, ErrAuthority
	}
	leaf, e := tls.X509KeyPair(c.TLS.WriterCertPEM, c.TLS.WriterKeyPEM)
	if e != nil || leaf.Leaf == nil || !exactIdentity(leaf.Leaf, c.TLS.WriterURI) {
		return nil, ErrAuthority
	}
	if pub, ok := leaf.Leaf.PublicKey.(ed25519.PublicKey); ok && tpOriginalTLSProofKeyAliasV1(s.Group, pub) {
		return nil, ErrAuthority
	}
	d, k := sha256.Sum256(leaf.Leaf.Raw), sha256.Sum256(leaf.Leaf.RawSubjectPublicKeyInfo)
	if hex.EncodeToString(d[:]) != c.ReaderCertificateSHA256 || hex.EncodeToString(k[:]) != c.ReaderSPKISHA256 {
		return nil, ErrAuthority
	}
	target, h, e := privateAuthorityTransportWithPin(c.TLS, ConditionalDualProtectionOriginalPathV1, c.ServerSPKISHA256)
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
		if pub, ok := cert.PublicKey.(ed25519.PublicKey); ok && tpOriginalTLSProofKeyAliasV1(s.Group, pub) {
			return ErrAuthority
		}
		return nil
	}
	tr.ResponseHeaderTimeout = 13 * time.Second
	h.Timeout = 15 * time.Second
	return &ConditionalDualProtectionOriginalClientV1{s, target, h}, nil
}
func (c *ConditionalDualProtectionOriginalClientV1) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *ConditionalDualProtectionOriginalClientV1) MatchesScope(s ConditionalDualProtectionOriginalPinV1) bool {
	owned, ok := OwnConditionalDualProtectionOriginalPinV1(s)
	return c != nil && c.http != nil && ok && reflect.DeepEqual(c.scope, owned) && time.Now().UTC().Unix() < owned.Group.ExpiresUnix
}
func (c *ConditionalDualProtectionOriginalClientV1) ReadOriginal(ctx context.Context) ([]byte, error) {
	if c == nil || !c.MatchesScope(c.scope) || ctx == nil || ctx.Err() != nil {
		return nil, ErrAuthority
	}
	s := c.scope
	raw, e := json.Marshal(ConditionalDualProtectionOriginalRequestV1{s.Group.Current.Head.Symbol, s.Group.GroupRef, s.Group.ActionRef})
	if e != nil || len(raw) > 1024 {
		return nil, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 14*time.Second)
	defer stop()
	checked, end := context.WithDeadline(bound, time.Unix(s.Group.ExpiresUnix, 0))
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
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > ConditionalDualProtectionOriginalMaxV1 {
		return nil, ErrUnknown
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, ConditionalDualProtectionOriginalMaxV1+1))
	if e != nil || checked.Err() != nil || len(b) == 0 || len(b) > ConditionalDualProtectionOriginalMaxV1 {
		return nil, ErrUnknown
	}
	if _, e = DecodeConditionalDualProtectionOriginalReadbackV1(b, s, time.Now().UTC().Unix()); e != nil || checked.Err() != nil || !c.MatchesScope(s) {
		return nil, ErrUnknown
	}
	return b, nil
}

// Two equal actual raw responses for ONE fixed independently approved
// own group. The common header cannot authorize a counterpart lookup.
func (c *ConditionalDualProtectionOriginalClientV1) ReadAndVerifyOwnOriginal(ctx context.Context, p ConditionalDualOwnOriginalReviewPinV1, current, actionBefore VerifiedConditionalTPCurrentV1, armOriginal VerifiedConditionalTPOriginalV1, pending VerifiedConditionalIntentV1) (VerifiedConditionalDualOwnOriginalV1, error) {
	var z VerifiedConditionalDualOwnOriginalV1
	owned, ok := OwnConditionalDualProtectionOriginalPinV1(p.Scope)
	if !ok || !c.MatchesScope(owned) || ctx == nil || ctx.Err() != nil || !ownerModeDigestsV3(p.OriginalReadSHA256, p.IndependentOwnReadProofSHA256) {
		return z, ErrAuthority
	}
	p.Scope = owned
	bound, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	checked, end := context.WithDeadline(bound, time.Unix(owned.Group.ExpiresUnix, 0))
	defer end()
	a, e := c.ReadOriginal(checked)
	if e != nil || ownerModeDigestV3(a) != p.OriginalReadSHA256 {
		return z, ErrUnknown
	}
	b, e := c.ReadOriginal(checked)
	if e != nil || checked.Err() != nil || !bytes.Equal(a, b) {
		return z, ErrUnknown
	}
	v, e := VerifyConditionalDualOwnOriginalV1(a, p, current, actionBefore, armOriginal, pending, time.Now().UTC().Unix())
	if e != nil || checked.Err() != nil || !c.MatchesScope(owned) {
		return z, ErrUnknown
	}
	return v, nil
}

// Compose two separately scoped own-group reads. The fixed backend
// endpoint admits exactly one group/action per listener, so a shared
// listener or swapped scope is not a valid shortcut. No state mutation.
func ReadAndVerifyConditionalDualPairV1(ctx context.Context, slClient, tpClient *ConditionalDualProtectionOriginalClientV1, slPin, tpPin ConditionalDualOwnOriginalReviewPinV1, current, actionBefore VerifiedConditionalTPCurrentV1, slArm, tpArm VerifiedConditionalTPOriginalV1, slPending, tpPending VerifiedConditionalIntentV1, slOriginal, tpOriginal AtomicV3VerifiedExitRecovery, pairPin ConditionalDualPairReviewPinV1) (VerifiedConditionalDualPairV1, error) {
	var z VerifiedConditionalDualPairV1
	sp, sok := OwnConditionalDualProtectionOriginalPinV1(slPin.Scope)
	tp, tok := OwnConditionalDualProtectionOriginalPinV1(tpPin.Scope)
	pairPin, pok := ownConditionalDualPairReviewPinV1(pairPin)
	if !pok || ctx == nil || ctx.Err() != nil || !sok || !tok || slClient == nil || tpClient == nil || slClient == tpClient || slClient.target == tpClient.target || sp.Role != "SL" || tp.Role != "TP" || sp.Group.GroupRef == tp.Group.GroupRef || sp.Group.ReadApprovalSHA256 == tp.Group.ReadApprovalSHA256 || sp.Group.Current != tp.Group.Current || !slClient.MatchesScope(sp) || !tpClient.MatchesScope(tp) {
		return z, ErrAuthority
	}
	slPin.Scope, tpPin.Scope = sp, tp
	bound, stop := context.WithTimeout(ctx, 60*time.Second)
	defer stop()
	checked, end := context.WithDeadline(bound, time.Unix(min(sp.Group.ExpiresUnix, tp.Group.ExpiresUnix), 0))
	defer end()
	sl, e := slClient.ReadAndVerifyOwnOriginal(checked, slPin, current, actionBefore, slArm, slPending)
	if e != nil {
		return z, ErrUnknown
	}
	t, e := tpClient.ReadAndVerifyOwnOriginal(checked, tpPin, current, actionBefore, tpArm, tpPending)
	if e != nil || checked.Err() != nil {
		return z, ErrUnknown
	}
	v, e := VerifyConditionalDualPairOriginalV1(sl, t, slOriginal, tpOriginal, pairPin, time.Now().UTC().Unix())
	if e != nil || checked.Err() != nil || !slClient.MatchesScope(sp) || !tpClient.MatchesScope(tp) {
		return z, ErrUnknown
	}
	return v, nil
}
