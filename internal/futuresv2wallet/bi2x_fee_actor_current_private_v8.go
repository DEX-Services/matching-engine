package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const BI2XFeeActorCurrentPrivatePathV8 = "/internal/v8/futures/bi2x/fee/bot/actor/current"
const BI2XFeeActorCurrentPrivateMaxOriginalV8 = bi2xFeeActorCurrentReadMaxV8

type BI2XFeeActorCurrentPrivateRequestV8 struct {
	ApprovalRef             string `json:"approvalRef"`
	ApprovalSHA256          string `json:"approvalSha256"`
	ApprovalSignatureSHA256 string `json:"approvalSignatureSha256"`
}

// These are externally independently provisioned transport identity pins,
// never writer tokens or a discovered role from a response. If actual
// current/old/native/writer roles do not have distinct identities, refuse.
type BI2XFeeActorCurrentTLSIdentityV8 struct {
	URI, CertificateSHA256, SPKISHA256 string
}
type BI2XFeeActorCurrentPrivateClientConfigV8 struct {
	TLS                                         Config
	Pins                                        BI2XFeeActorCurrentPinsV8
	ApprovalOriginal, ApprovalSignature         []byte
	ServerCertificateSHA256, ServerSPKISHA256   string
	ReaderCertificateSHA256, ReaderSPKISHA256   string
	NativeWriter, NativeActor, HistoricalReader BI2XFeeActorCurrentTLSIdentityV8
}

func (BI2XFeeActorCurrentPrivateClientConfigV8) String() string {
	return "private fixed BI2X actor-current client configuration"
}
func (c BI2XFeeActorCurrentPrivateClientConfigV8) GoString() string { return c.String() }
func (BI2XFeeActorCurrentPrivateClientConfigV8) MarshalJSON() ([]byte, error) {
	return nil, ErrAuthority
}

type BI2XFeeActorCurrentPrivateClientV8 struct {
	mu                       sync.Mutex
	closed                   bool
	target                   string
	http                     *http.Client
	pins                     BI2XFeeActorCurrentPinsV8
	approval                 BI2XFeeActorCurrentApprovalV8
	approvalRaw, approvalSig []byte
	selector                 []byte
}

func (*BI2XFeeActorCurrentPrivateClientV8) String() string {
	return "private fixed BI2X actor-current read-only client"
}
func (c *BI2XFeeActorCurrentPrivateClientV8) GoString() string { return c.String() }

// Before any transport request, authenticate precisely the same signed
// approval/scope as the full original verifier. This precheck cannot invent
// a native response and is not the result of a protected source read.
func verifyBI2XFeeActorCurrentPrivateApprovalAtV8(p BI2XFeeActorCurrentPinsV8, raw, sig []byte, now int64) (BI2XFeeActorCurrentApprovalV8, bool) {
	var a BI2XFeeActorCurrentApprovalV8
	if now < 1 || p.ApprovedUntilUnix <= now || len(raw) == 0 || len(raw) > bi2xFeeActorCurrentApprovalMaxV8 || len(sig) != 64 || ownerModeDigestV3(raw) != p.ApprovalSHA256 || !ownerModeDecodeV3(raw, &a, bi2xFeeActorCurrentApprovalMaxV8) || !feeVerifyV1(p.Observer, BI2XFeeActorCurrentDomainV8, raw, sig) || a.Version != 1 || a.Kind != BI2XFeeActorCurrentApprovalKindV8 || a.Lane != BI2XFeeLaneV1 || a.CustodyLane != BI2XAtomicCustodyLaneV1 || a.ApprovalRef != p.ApprovalRef || a.ReaderRole != BI2XFeeActorCurrentReaderRoleV8 || a.ObserverRef != p.Observer.Ref || a.ObserverKeySHA256 != ownerModeDigestV3(p.Observer.Key) || a.ReleaseRef != p.ReleaseRef || a.ReleaseEpoch != p.ReleaseEpoch || a.Symbol != p.Symbol || a.WriterID != p.WriterID || a.WriterGeneration != p.WriterGeneration || a.LeaseSHA256 != p.LeaseSHA256 || a.CheckpointRef != p.CheckpointRef || a.CheckpointSignerRef != p.Checkpoint.Ref || a.CheckpointSignerKeySHA256 != ownerModeDigestV3(p.Checkpoint.Key) || !ownerModeDigestsV3(a.CheckpointManifestSHA256, a.CheckpointSignatureSHA256, a.SourceSHA256, a.BookSHA256, a.ActorPrefixSHA256) || a.DispatchSequence < 1 || a.DispatchSequence > 2048 || a.SourceSequence != a.DispatchSequence+1 || a.BookSequence != a.SourceSequence || a.ObservedUnix < 1 || a.ObservedUnix > now || a.ExpiresUnix <= now || a.ExpiresUnix > p.ApprovedUntilUnix {
		return BI2XFeeActorCurrentApprovalV8{}, false
	}
	return a, true
}

func bi2xFeeActorCurrentPrivateProofSPKIsV8(p BI2XFeeActorCurrentPinsV8) (map[string]bool, bool) {
	roles := append([]OwnerFeeSignerPinV1{p.Observer, p.Checkpoint}, p.OtherAuthorities...)
	out := make(map[string]bool, len(roles))
	for _, role := range roles {
		der, e := x509.MarshalPKIXPublicKey(role.Key)
		if e != nil || len(der) == 0 || out[ownerModeDigestV3(der)] {
			return nil, false
		}
		out[ownerModeDigestV3(der)] = true
	}
	return out, true
}
func bi2xFeeActorCurrentPrivateTLSRosterV8(c BI2XFeeActorCurrentPrivateClientConfigV8, proofKeys map[string]bool) bool {
	roles := []BI2XFeeActorCurrentTLSIdentityV8{{c.TLS.WriterURI, c.ReaderCertificateSHA256, c.ReaderSPKISHA256}, {c.TLS.WalletURI, c.ServerCertificateSHA256, c.ServerSPKISHA256}, c.NativeWriter, c.NativeActor, c.HistoricalReader}
	uris, leaves, keys := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, x := range roles {
		if !validIdentityURI(x.URI) || !ownerModeDigestsV3(x.CertificateSHA256, x.SPKISHA256) || uris[x.URI] || leaves[x.CertificateSHA256] || keys[x.SPKISHA256] || proofKeys[x.SPKISHA256] {
			return false
		}
		uris[x.URI], leaves[x.CertificateSHA256], keys[x.SPKISHA256] = true, true, true
	}
	return true
}

// Does not contact any native source. No default route or provider identity
// is inferred; provisioned current TLS reader and all excluded roles must
// have actual separate exact identities before a private client can exist.
func NewBI2XFeeActorCurrentPrivateClientV8(c BI2XFeeActorCurrentPrivateClientConfigV8) (*BI2XFeeActorCurrentPrivateClientV8, error) {
	now := time.Now().UTC().Unix()
	p, ok := ownBI2XFeeActorCurrentPinsV8(c.Pins)
	if !ok || len(c.ApprovalOriginal) == 0 || len(c.ApprovalOriginal) > bi2xFeeActorCurrentApprovalMaxV8 || len(c.ApprovalSignature) != 64 {
		return nil, ErrAuthority
	}
	raw, sig := bytes.Clone(c.ApprovalOriginal), bytes.Clone(c.ApprovalSignature)
	a, ok := verifyBI2XFeeActorCurrentPrivateApprovalAtV8(p, raw, sig, now)
	if !ok {
		return nil, ErrAuthority
	}
	proofKeys, ok := bi2xFeeActorCurrentPrivateProofSPKIsV8(p)
	origin, valid := strings.CutPrefix(c.TLS.Origin, "https://")
	ap, e := netip.ParseAddrPort(origin)
	if !ok || !valid || e != nil || ap.String() != origin || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || c.TLS.ServerName != ap.Addr().String() || c.TLS.Symbol != a.Symbol || c.TLS.Writer != a.WriterID || !bi2xFeeActorCurrentPrivateTLSRosterV8(c, proofKeys) || len(c.TLS.ServerCAPEM) == 0 || len(c.TLS.ServerCAPEM) > 1<<20 || len(c.TLS.WriterCertPEM) == 0 || len(c.TLS.WriterCertPEM) > 128<<10 || len(c.TLS.WriterKeyPEM) == 0 || len(c.TLS.WriterKeyPEM) > 128<<10 {
		return nil, ErrAuthority
	}
	c.TLS.ServerCAPEM, c.TLS.WriterCertPEM, c.TLS.WriterKeyPEM = bytes.Clone(c.TLS.ServerCAPEM), bytes.Clone(c.TLS.WriterCertPEM), bytes.Clone(c.TLS.WriterKeyPEM)
	cert, e := tls.X509KeyPair(c.TLS.WriterCertPEM, c.TLS.WriterKeyPEM)
	if e != nil || cert.Leaf == nil || !exactIdentity(cert.Leaf, c.TLS.WriterURI) {
		return nil, ErrAuthority
	}
	der, e := x509.MarshalPKIXPublicKey(cert.Leaf.PublicKey)
	if e != nil || !bytes.Equal(der, cert.Leaf.RawSubjectPublicKeyInfo) || ownerModeDigestV3(cert.Leaf.Raw) != c.ReaderCertificateSHA256 || ownerModeDigestV3(der) != c.ReaderSPKISHA256 {
		return nil, ErrAuthority
	}
	target, h, e := privateAuthorityTransportWithPin(c.TLS, BI2XFeeActorCurrentPrivatePathV8, c.ServerSPKISHA256)
	if e != nil {
		return nil, e
	}
	tr, ok := h.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil {
		return nil, ErrAuthority
	}
	prev := tr.TLSClientConfig.VerifyConnection
	serverCert, serverSPKI := c.ServerCertificateSHA256, c.ServerSPKISHA256
	tr.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.Version != tls.VersionTLS13 || prev == nil || prev(cs) != nil || len(cs.PeerCertificates) == 0 {
			return ErrAuthority
		}
		x := cs.PeerCertificates[0]
		d, e := x509.MarshalPKIXPublicKey(x.PublicKey)
		if e != nil || !bytes.Equal(d, x.RawSubjectPublicKeyInfo) || ownerModeDigestV3(x.Raw) != serverCert || ownerModeDigestV3(d) != serverSPKI || proofKeys[ownerModeDigestV3(d)] {
			return ErrAuthority
		}
		return nil
	}
	tr.ResponseHeaderTimeout = 13 * time.Second
	h.Timeout = 15 * time.Second
	selector, e := json.Marshal(BI2XFeeActorCurrentPrivateRequestV8{a.ApprovalRef, p.ApprovalSHA256, ownerModeDigestV3(sig)})
	if e != nil || len(selector) == 0 || len(selector) > 1024 || time.Now().UTC().Unix() >= a.ExpiresUnix {
		return nil, ErrAuthority
	}
	return &BI2XFeeActorCurrentPrivateClientV8{target: target, http: h, pins: p, approval: a, approvalRaw: raw, approvalSig: sig, selector: selector}, nil
}

func (c *BI2XFeeActorCurrentPrivateClientV8) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *BI2XFeeActorCurrentPrivateClientV8) readOriginal(ctx context.Context) ([]byte, error) {
	if c == nil || c.closed || c.http == nil || ctx == nil || ctx.Err() != nil || time.Now().UTC().Unix() >= c.approval.ExpiresUnix {
		return nil, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 14*time.Second)
	defer stop()
	req, e := http.NewRequestWithContext(bound, http.MethodPost, c.target, bytes.NewReader(c.selector))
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
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || len(res.Header.Values("Cache-Control")) != 1 || res.Header.Get("Cache-Control") != "private, no-store" || len(res.Header.Values("Set-Cookie")) != 0 || res.ContentLength > BI2XFeeActorCurrentPrivateMaxOriginalV8 {
		return nil, ErrUnknown
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, BI2XFeeActorCurrentPrivateMaxOriginalV8+1))
	if e != nil || bound.Err() != nil || len(raw) == 0 || len(raw) > BI2XFeeActorCurrentPrivateMaxOriginalV8 {
		return nil, ErrUnknown
	}
	return raw, nil
}

// Two separate read-only fixed-role reads must be byte-identical, and
// independently fully verified against the same signed approval at the
// actual clock. Neither success nor failure can authorize a registry
// fence, native actor, dispatch, or any alternative endpoint; no retries.
func (c *BI2XFeeActorCurrentPrivateClientV8) ReadAndVerifyCurrent(ctx context.Context) (VerifiedBI2XFeeActorCurrentV8, error) {
	var z VerifiedBI2XFeeActorCurrentV8
	if c == nil || ctx == nil || ctx.Err() != nil {
		return z, ErrAuthority
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.http == nil {
		return z, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	checked, end := context.WithDeadline(bound, time.Unix(c.approval.ExpiresUnix, 0))
	defer end()
	first, e := c.readOriginal(checked)
	if e != nil {
		return z, ErrUnknown
	}
	if _, e = VerifyBI2XFeeActorCurrentOriginalV8(c.pins, c.approvalRaw, c.approvalSig, first); e != nil || checked.Err() != nil {
		return z, ErrUnknown
	}
	second, e := c.readOriginal(checked)
	if e != nil || checked.Err() != nil || !bytes.Equal(first, second) {
		return z, ErrUnknown
	}
	v, e := VerifyBI2XFeeActorCurrentOriginalV8(c.pins, c.approvalRaw, c.approvalSig, second)
	if e != nil || checked.Err() != nil {
		return z, ErrUnknown
	}
	return v, nil
}
