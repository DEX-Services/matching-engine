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

// The actual backend ea63ac2 listener grants one exact incident independent read-only
// principal, not the current native writer. Scope/lease digest pinned at
// both ends; no raw writer token, authorization header or generic lookup.
type RiskIncidentRetainedClientConfigV7 struct {
	TLS                                                                    Config
	Scope                                                                  RiskIncidentRetainedObservationPinV7
	ServerSPKISHA256, ReaderCertificateSHA256, ReaderSPKISHA256            string
	NativeWriterURI, NativeWriterCertificateSHA256, NativeWriterSPKISHA256 string
}

func (RiskIncidentRetainedClientConfigV7) String() string {
	return "private fixed V7 retained handoff read-only configuration"
}
func (c RiskIncidentRetainedClientConfigV7) GoString() string           { return c.String() }
func (RiskIncidentRetainedClientConfigV7) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type RiskIncidentRetainedClientV7 struct {
	scope  RiskIncidentRetainedObservationPinV7
	target string
	http   *http.Client
}

func NewRiskIncidentRetainedClientV7(c RiskIncidentRetainedClientConfigV7) (*RiskIncidentRetainedClientV7, error) {
	s, owned := OwnRiskIncidentRetainedObservationPinV7(c.Scope)
	if !owned {
		return nil, ErrAuthority
	}
	raw, ok := strings.CutPrefix(c.TLS.Origin, "https://")
	ap, e := netip.ParseAddrPort(raw)
	if !ok || e != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || c.TLS.ServerName != ap.Addr().String() || time.Now().UTC().Unix() >= s.ExpiresUnix || c.TLS.Symbol != s.Scope.Symbol || c.TLS.Writer != s.Scope.WriterID || !validIdentityURI(c.NativeWriterURI) || c.NativeWriterURI == c.TLS.WriterURI || c.NativeWriterURI == c.TLS.WalletURI || !ownerModeDigestsV3(c.ServerSPKISHA256, c.ReaderCertificateSHA256, c.ReaderSPKISHA256, c.NativeWriterCertificateSHA256, c.NativeWriterSPKISHA256) || c.ReaderCertificateSHA256 == c.NativeWriterCertificateSHA256 || c.ReaderSPKISHA256 == c.NativeWriterSPKISHA256 || c.ServerSPKISHA256 == c.ReaderSPKISHA256 || c.ServerSPKISHA256 == c.NativeWriterSPKISHA256 {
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
	target, h, e := privateAuthorityTransportWithPin(c.TLS, RiskIncidentRetainedObservationPathV7, c.ServerSPKISHA256)
	if e != nil {
		return nil, e
	}
	tr, ok := h.Transport.(*http.Transport)
	if !ok {
		h.CloseIdleConnections()
		return nil, ErrAuthority
	}
	tr.ResponseHeaderTimeout = 45 * time.Second
	h.Timeout = 50 * time.Second
	return &RiskIncidentRetainedClientV7{s, target, h}, nil
}
func (c *RiskIncidentRetainedClientV7) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *RiskIncidentRetainedClientV7) MatchesScope(s RiskIncidentRetainedObservationPinV7) bool {
	owned, ok := OwnRiskIncidentRetainedObservationPinV7(s)
	return c != nil && c.http != nil && ok && reflect.DeepEqual(c.scope, owned) && time.Now().UTC().Unix() < owned.ExpiresUnix
}
func (c *RiskIncidentRetainedClientV7) ReadRetained(ctx context.Context) ([]byte, error) {
	if c == nil || !c.MatchesScope(c.scope) || ctx == nil || ctx.Err() != nil {
		return nil, ErrAuthority
	}
	s := c.scope
	raw, e := json.Marshal(RiskIncidentOriginalReadRequestV7{s.Scope.Symbol, s.Scope.IncidentID})
	if e != nil || len(raw) > 1024 {
		return nil, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 49*time.Second)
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
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > RiskIncidentRetainedObservationMaxV7 {
		return nil, ErrUnknown
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, RiskIncidentRetainedObservationMaxV7+1))
	if e != nil || checked.Err() != nil || len(b) == 0 || len(b) > RiskIncidentRetainedObservationMaxV7 {
		return nil, ErrUnknown
	}
	if _, e = DecodeRiskIncidentRetainedObservationV7(b, s, time.Now().UTC().Unix()); e != nil || checked.Err() != nil || !c.MatchesScope(s) {
		return nil, ErrUnknown
	}
	return b, nil
}

// The fixed retained endpoint already requires two equal owned native
// snapshots on the server and an externally independently authenticated
// expected exact file. One bounded handoff, then the full local proof
// verification (not a second digest-based verdict).
func (c *RiskIncidentRetainedClientV7) ReadAndVerifyRetained(ctx context.Context, p RiskIncidentRetainedObservationPinV7) (RiskIncidentVerifiedOriginalV7, error) {
	var z RiskIncidentVerifiedOriginalV7
	owned, ok := OwnRiskIncidentRetainedObservationPinV7(p)
	if !ok || !c.MatchesScope(owned) || ctx == nil || ctx.Err() != nil {
		return z, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 50*time.Second)
	defer stop()
	checked, end := context.WithDeadline(bound, time.Unix(owned.ExpiresUnix, 0))
	defer end()
	raw, e := c.ReadRetained(checked)
	if e != nil || checked.Err() != nil {
		return z, ErrUnknown
	}
	v, e := VerifyRiskIncidentRetainedObservationV7(checked, raw, owned)
	if e != nil || checked.Err() != nil || !c.MatchesScope(owned) {
		return z, ErrUnknown
	}
	return v, nil
}
