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

// The actual backend fcb3a67c listener grants one independent read-only
// principal, not the current native writer. Group/roster approval and lease digest pinned at
// both ends; no raw writer token, authorization header or generic lookup.
type ConditionalSLIntentRosterClientConfigV1 struct {
	TLS                                                                    Config
	Scope                                                                  ConditionalSLIntentRosterPinV1
	ServerSPKISHA256, ReaderCertificateSHA256, ReaderSPKISHA256            string
	NativeWriterURI, NativeWriterCertificateSHA256, NativeWriterSPKISHA256 string
}

func (ConditionalSLIntentRosterClientConfigV1) String() string {
	return "private fixed SL positive intent roster read-only configuration"
}
func (c ConditionalSLIntentRosterClientConfigV1) GoString() string { return c.String() }
func (ConditionalSLIntentRosterClientConfigV1) MarshalJSON() ([]byte, error) {
	return nil, ErrAuthority
}

type ConditionalSLIntentRosterClientV1 struct {
	scope  ConditionalSLIntentRosterPinV1
	target string
	http   *http.Client
}

func NewConditionalSLIntentRosterClientV1(c ConditionalSLIntentRosterClientConfigV1) (*ConditionalSLIntentRosterClientV1, error) {
	s, owned := OwnConditionalSLIntentRosterPinV1(c.Scope)
	raw, ok := strings.CutPrefix(c.TLS.Origin, "https://")
	ap, e := netip.ParseAddrPort(raw)
	if !ok || e != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || c.TLS.ServerName != ap.Addr().String() || !owned || time.Now().UTC().Unix() >= s.ExpiresUnix || c.TLS.Symbol != s.Group.Head.Symbol || c.TLS.Writer != s.Group.Head.WriterID || !validIdentityURI(c.NativeWriterURI) || c.NativeWriterURI == c.TLS.WriterURI || c.NativeWriterURI == c.TLS.WalletURI || !ownerModeDigestsV3(c.ServerSPKISHA256, c.ReaderCertificateSHA256, c.ReaderSPKISHA256, c.NativeWriterCertificateSHA256, c.NativeWriterSPKISHA256) || c.ReaderCertificateSHA256 == c.NativeWriterCertificateSHA256 || c.ReaderSPKISHA256 == c.NativeWriterSPKISHA256 || c.ServerSPKISHA256 == c.ReaderSPKISHA256 || c.ServerSPKISHA256 == c.NativeWriterSPKISHA256 {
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
	for _, role := range []OwnerFeeSignerPinV1{s.Group.OwnerSigner, s.Group.PolicySigner, s.Group.GroupSigner, s.Group.MarkSigner, s.Group.OriginalRecoverySigner, s.Group.CheckpointSigner} {
		spki, e := x509.MarshalPKIXPublicKey(role.Key)
		if e != nil {
			return nil, ErrAuthority
		}
		d := ownerModeDigestV3(spki)
		if d == c.ReaderSPKISHA256 || d == c.NativeWriterSPKISHA256 || d == c.ServerSPKISHA256 {
			return nil, ErrAuthority
		}
	}
	if k, ok := leaf.Leaf.PublicKey.(ed25519.PublicKey); ok && (ownerModeDigestV3(k) == s.RosterKeySHA256 || ownerModeDigestV3(k) == s.Group.ReadApprovalKeySHA256) {
		return nil, ErrAuthority
	}
	target, h, e := privateAuthorityTransportWithPin(c.TLS, ConditionalSLIntentRosterPathV1, c.ServerSPKISHA256)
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
		if k, ok := leaf.PublicKey.(ed25519.PublicKey); ok && (ownerModeDigestV3(k) == s.RosterKeySHA256 || ownerModeDigestV3(k) == s.Group.ReadApprovalKeySHA256) {
			return ErrAuthority
		}
		return nil
	}
	tr.ResponseHeaderTimeout = 13 * time.Second
	h.Timeout = 15 * time.Second
	return &ConditionalSLIntentRosterClientV1{s, target, h}, nil
}
func (c *ConditionalSLIntentRosterClientV1) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *ConditionalSLIntentRosterClientV1) MatchesScope(s ConditionalSLIntentRosterPinV1) bool {
	owned, ok := OwnConditionalSLIntentRosterPinV1(s)
	return c != nil && c.http != nil && ok && reflect.DeepEqual(c.scope, owned) && time.Now().UTC().Unix() < owned.ExpiresUnix
}
func (c *ConditionalSLIntentRosterClientV1) ReadRoster(ctx context.Context) ([]byte, error) {
	if c == nil || !c.MatchesScope(c.scope) || ctx == nil || ctx.Err() != nil {
		return nil, ErrAuthority
	}
	s := c.scope
	raw, e := json.Marshal(ConditionalSLIntentRosterRequestV1{s.Group.Head.Symbol, s.Group.GroupRef})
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
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > ConditionalSLIntentRosterMaxV1 {
		return nil, ErrUnknown
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, ConditionalSLIntentRosterMaxV1+1))
	if e != nil || checked.Err() != nil || len(b) == 0 || len(b) > ConditionalSLIntentRosterMaxV1 {
		return nil, ErrUnknown
	}
	if _, _, e = DecodeConditionalSLIntentRosterReadbackV1(b, s, time.Now().UTC().Unix()); e != nil || checked.Err() != nil || !c.MatchesScope(s) {
		return nil, ErrUnknown
	}
	return b, nil
}

// Actual fixed roster read twice. Positive inventory never establishes
// absence, signing authority, or permission to repeat any old candidate.
func (c *ConditionalSLIntentRosterClientV1) ReadAndVerifyRoster(ctx context.Context, p ConditionalSLIntentRosterReviewPinV1, current, armPrestate NativePlanVerifiedPrestateV1, arm VerifiedConditionalArmV1, opening OwnerModeVerifiedRecoveryV3, openingPlan []byte) (VerifiedConditionalSLIntentRosterV1, error) {
	var z VerifiedConditionalSLIntentRosterV1
	scope, ok := OwnConditionalSLIntentRosterPinV1(p.Scope)
	group, gok := OwnConditionalSLOriginalReadPinV1(p.Group.Scope)
	if !ok || !gok || !reflect.DeepEqual(scope.Group, group) || !c.MatchesScope(scope) || ctx == nil || ctx.Err() != nil || !ownerModeDigestsV3(p.OriginalReadSHA256, p.IndependentRosterReadProofSHA256) {
		return z, ErrAuthority
	}
	p.Scope, p.Group.Scope = scope, group
	bound, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	checked, end := context.WithDeadline(bound, time.Unix(p.Scope.ExpiresUnix, 0))
	defer end()
	a, e := c.ReadRoster(checked)
	if e != nil || ownerModeDigestV3(a) != p.OriginalReadSHA256 {
		return z, ErrUnknown
	}
	b, e := c.ReadRoster(checked)
	if e != nil || checked.Err() != nil || !bytes.Equal(a, b) {
		return z, ErrUnknown
	}
	v, e := VerifyConditionalSLIntentRosterV1(a, p, current, armPrestate, arm, opening, openingPlan, time.Now().UTC().Unix())
	if e != nil || checked.Err() != nil || !c.MatchesScope(p.Scope) {
		return z, ErrUnknown
	}
	return v, nil
}
