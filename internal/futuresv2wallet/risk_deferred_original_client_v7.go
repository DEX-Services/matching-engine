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
	"strings"
	"time"
)

// The actual backend cc770e8 listener grants one independent read-only
// principal, not the current native writer. Scope/lease digest pinned at
// both ends; no raw writer token, authorization header or generic lookup.
type RiskDeferredOriginalClientConfigV7 struct {
	TLS                                                                    Config
	Scope                                                                  RiskDeferredOriginalReadScopeV7
	ServerSPKISHA256, ReaderCertificateSHA256, ReaderSPKISHA256            string
	NativeWriterURI, NativeWriterCertificateSHA256, NativeWriterSPKISHA256 string
}

func (RiskDeferredOriginalClientConfigV7) String() string {
	return "private fixed V7 original read-only configuration"
}
func (c RiskDeferredOriginalClientConfigV7) GoString() string           { return c.String() }
func (RiskDeferredOriginalClientConfigV7) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type RiskDeferredOriginalClientV7 struct {
	scope  RiskDeferredOriginalReadScopeV7
	target string
	http   *http.Client
}

func NewRiskDeferredOriginalClientV7(c RiskDeferredOriginalClientConfigV7) (*RiskDeferredOriginalClientV7, error) {
	s := c.Scope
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
	target, h, e := privateAuthorityTransportWithPin(c.TLS, RiskDeferredOriginalReadPathV7, c.ServerSPKISHA256)
	if e != nil {
		return nil, e
	}
	return &RiskDeferredOriginalClientV7{s, target, h}, nil
}
func (c *RiskDeferredOriginalClientV7) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *RiskDeferredOriginalClientV7) MatchesScope(s RiskDeferredOriginalReadScopeV7) bool {
	return c != nil && c.http != nil && c.scope == s && s.Valid() && time.Now().UTC().Unix() < s.ExpiresUnix
}
func (c *RiskDeferredOriginalClientV7) ReadOriginal(ctx context.Context) ([]byte, error) {
	if c == nil || !c.MatchesScope(c.scope) || ctx == nil || ctx.Err() != nil {
		return nil, ErrAuthority
	}
	s := c.scope
	raw, e := json.Marshal(RiskDeferredOriginalReadRequestV7{s.Symbol, s.IncidentID, s.EffectID})
	if e != nil || len(raw) > 1024 {
		return nil, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 5*time.Second)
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
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > RiskDeferredOriginalReadbackMaxV7 {
		return nil, ErrUnknown
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, RiskDeferredOriginalReadbackMaxV7+1))
	if e != nil || checked.Err() != nil || len(b) == 0 || len(b) > RiskDeferredOriginalReadbackMaxV7 {
		return nil, ErrUnknown
	}
	if _, e = DecodeRiskDeferredOriginalReadbackV7(b, s); e != nil || checked.Err() != nil || !c.MatchesScope(s) {
		return nil, ErrUnknown
	}
	return b, nil
}

// Actual complete identical native original readback twice at this exact
// independently protected scope; the pure review validates original cash.
func (c *RiskDeferredOriginalClientV7) ReadAndVerifyOriginal(ctx context.Context, start []byte, entries []RiskNativeEffectInputV1, ledger RiskNativeLedgerPinV1, index int, p RiskDeferredOriginalReviewPinV7) (RiskNativeVerifiedDeferredOriginalV7, error) {
	var z RiskNativeVerifiedDeferredOriginalV7
	if !c.MatchesScope(p.Scope) || ctx == nil || ctx.Err() != nil || !ownerModeDigestsV3(p.OriginalReadSHA256, p.IndependentOriginalReadProofSHA256, p.IndependentCurrentRecoveryProofSHA256, p.CurrentLedgerProofSHA256) || p.CurrentLedgerProofSHA256 != ledger.CurrentIndependentLedgerProofSHA256 {
		return z, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 12*time.Second)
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
	v, e := VerifyRiskDeferredOriginalV7(start, entries, ledger, index, a, p)
	if e != nil || checked.Err() != nil || !c.MatchesScope(p.Scope) {
		return z, ErrUnknown
	}
	return v, nil
}
