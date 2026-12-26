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

// Exact private Backend historical BOT reader ABI. No default mount or
// ambient endpoint, writer capability, admission or current Book authority.
const BI2XFeeBotOriginalPrivatePathV1 = "/internal/v8/futures/bi2x/fee/bot/original"
const BI2XFeeBotOriginalPrivateMaxOriginalV1 = bi2xFeeBotOriginalReadMaxV1

type BI2XFeeBotOriginalPrivateRequestV1 struct {
	Symbol         string `json:"symbol"`
	PlanRef        string `json:"planRef"`
	ApprovalSHA256 string `json:"approvalSha256"`
}

// Every pin is independently provisioned outside the read response. The
// original keys are retained historic authorities, not a fresh BOT request.
// NativeWriterURI identifies an excluded role, never a supplied writer lease.
type BI2XFeeBotHistoricalPrivateClientConfigV1 struct {
	TLS                                                                                  Config
	Review                                                                               BI2XFeeBotOriginalReadPinsV1
	Original                                                                             BI2XFeeBotOpenPinsV1
	ServerCertificateSHA256, ServerSPKISHA256, ReaderCertificateSHA256, ReaderSPKISHA256 string
	NativeWriterURI, NativeWriterCertificateSHA256, NativeWriterSPKISHA256               string
}

func (BI2XFeeBotHistoricalPrivateClientConfigV1) String() string {
	return "private BI2X BOT historical original client configuration"
}
func (c BI2XFeeBotHistoricalPrivateClientConfigV1) GoString() string { return c.String() }
func (BI2XFeeBotHistoricalPrivateClientConfigV1) MarshalJSON() ([]byte, error) {
	return nil, ErrAuthority
}

type BI2XFeeBotHistoricalPrivateClientV1 struct {
	mu       sync.Mutex
	closed   bool
	target   string
	http     *http.Client
	review   BI2XFeeBotVerifiedOriginalReadV1
	original BI2XFeeBotOpenPinsV1
}

func (*BI2XFeeBotHistoricalPrivateClientV1) String() string {
	return "private fixed BI2X BOT historical original reader"
}
func (c *BI2XFeeBotHistoricalPrivateClientV1) GoString() string { return c.String() }

// Own every key before any transport request. Exact old/current checkpoint
// role recurrence is allowed only as the same pin; all other configured
// signer refs/keys must be distinct. This client is strictly original OPEN.
func ownBI2XFeeBotHistoricalPinsV1(p BI2XFeeBotOpenPinsV1, r BI2XFeeBotOriginalReadPinsV1, a BI2XFeeBotOriginalReadApprovalV1) (BI2XFeeBotOpenPinsV1, map[string]bool, bool) {
	var z BI2XFeeBotOpenPinsV1
	n := &p.Native
	if !a.RevealExpiredStandingProof || !ownerModeIDsV3(p.RootRef, p.GrantRef, p.RegistryWindowRef, p.RegistryReaderApprovalRef, p.FeeScopeApprovalRef, n.HostRef) ||
		!ownerModeDigestsV3(p.RootSHA256, p.GrantSHA256, p.RegistryWindowSHA256, p.FeeScopeApprovalSHA256, n.ReaderPolicySHA256) ||
		p.RootSHA256 != a.RootSHA256 || p.GrantSHA256 != a.GrantSHA256 || p.RegistryWindowSHA256 != a.RegistryWindowSHA256 ||
		!bi2xFeeBotRoleV1.MatchString(p.NativeActorRole) || len(p.NativeActorRole) > 63 || p.NativeActorRole == BI2XFeeBotNativeOriginalReadRoleV1 ||
		p.ApprovedUntilUnix <= a.ArchiveObservedMillis/1000 || p.ApprovedUntilUnix > maxBI2XFeeBotUnixV1 || len(n.Owners) == 0 || len(n.Owners) > 4096 ||
		n.Match.Ref != "" || len(n.Match.Key) != 0 || len(n.Clearing) != 0 {
		return z, nil, false
	}
	refs, keys, spkis := map[string]bool{a.CurrentWriterID: true}, map[string]bool{}, map[string]bool{}
	own := func(x *OwnerFeeSignerPinV1) bool {
		q, ok := ownBI2XFeeSignerV1(*x)
		if !ok || refs[q.Ref] || keys[string(q.Key)] {
			return false
		}
		der, e := x509.MarshalPKIXPublicKey(q.Key)
		if e != nil {
			return false
		}
		refs[q.Ref], keys[string(q.Key)], spkis[ownerModeDigestV3(der)] = true, true, true
		*x = q
		return true
	}
	for _, x := range []*OwnerFeeSignerPinV1{&r.Reviewer, &n.Policy, &n.Checkpoint, &n.Mark, &n.ReaderIssuer, &n.Recipients, &p.RootSigner, &p.GrantIssuer, &p.RegistryIssuer} {
		if !own(x) {
			return z, nil, false
		}
	}
	if r.CurrentCheckpointSigner.Ref == n.Checkpoint.Ref {
		if !bytes.Equal(r.CurrentCheckpointSigner.Key, n.Checkpoint.Key) {
			return z, nil, false
		}
	} else if !own(&r.CurrentCheckpointSigner) {
		return z, nil, false
	}
	owners := make(map[string]OwnerFeeSignerPinV1, len(n.Owners))
	for id, k := range n.Owners {
		if !ownerModeIDsV3(id) || !own(&k) {
			return z, nil, false
		}
		owners[id] = k
	}
	n.Owners, n.Clearing = owners, nil
	return p, spkis, true
}

// Construction does not issue a socket call. Actual TLS, endpoint enrollment,
// historical archive/review and role keys remain separately provisioned.
func NewBI2XFeeBotHistoricalPrivateClientV1(c BI2XFeeBotHistoricalPrivateClientConfigV1) (*BI2XFeeBotHistoricalPrivateClientV1, error) {
	now := time.Now().UTC().Unix()
	// One bounded owned review snapshot feeds both signed approval verification
	// and TLS role separation; neither can reread a mutable external key.
	if len(c.Review.Reviewer.Key) != 32 || len(c.Review.CurrentCheckpointSigner.Key) != 32 || len(c.Review.ApprovalOriginal) == 0 || len(c.Review.ApprovalOriginal) > 16384 || len(c.Review.ApprovalSignature) != 64 {
		return nil, ErrAuthority
	}
	c.Review.Reviewer.Key, c.Review.CurrentCheckpointSigner.Key = bytes.Clone(c.Review.Reviewer.Key), bytes.Clone(c.Review.CurrentCheckpointSigner.Key)
	c.Review.ApprovalOriginal, c.Review.ApprovalSignature = bytes.Clone(c.Review.ApprovalOriginal), bytes.Clone(c.Review.ApprovalSignature)
	v, e := VerifyBI2XFeeBotOriginalReadApprovalV1(c.Review, now)
	if e != nil {
		return nil, ErrAuthority
	}
	a := v.Scope()
	p, proofKeys, ok := ownBI2XFeeBotHistoricalPinsV1(c.Original, c.Review, a)
	raw, validOrigin := strings.CutPrefix(c.TLS.Origin, "https://")
	ap, parseErr := netip.ParseAddrPort(raw)
	if !ok || !validOrigin || parseErr != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) ||
		c.TLS.ServerName != ap.Addr().String() || c.TLS.Symbol != a.Symbol || c.TLS.Writer != a.CurrentWriterID ||
		!validIdentityURI(c.NativeWriterURI) || c.NativeWriterURI == c.TLS.WriterURI || c.NativeWriterURI == c.TLS.WalletURI ||
		!ownerModeDigestsV3(c.ServerCertificateSHA256, c.ServerSPKISHA256, c.ReaderCertificateSHA256, c.ReaderSPKISHA256, c.NativeWriterCertificateSHA256, c.NativeWriterSPKISHA256) ||
		c.ReaderCertificateSHA256 == c.NativeWriterCertificateSHA256 || c.ServerCertificateSHA256 == c.ReaderCertificateSHA256 || c.ServerCertificateSHA256 == c.NativeWriterCertificateSHA256 ||
		c.ReaderSPKISHA256 == c.NativeWriterSPKISHA256 || c.ServerSPKISHA256 == c.ReaderSPKISHA256 || c.ServerSPKISHA256 == c.NativeWriterSPKISHA256 ||
		proofKeys[c.ReaderSPKISHA256] || proofKeys[c.NativeWriterSPKISHA256] || proofKeys[c.ServerSPKISHA256] ||
		len(c.TLS.ServerCAPEM) == 0 || len(c.TLS.ServerCAPEM) > 1<<20 || len(c.TLS.WriterCertPEM) == 0 || len(c.TLS.WriterCertPEM) > 128<<10 || len(c.TLS.WriterKeyPEM) == 0 || len(c.TLS.WriterKeyPEM) > 128<<10 {
		return nil, ErrAuthority
	}
	c.TLS.ServerCAPEM, c.TLS.WriterCertPEM, c.TLS.WriterKeyPEM = bytes.Clone(c.TLS.ServerCAPEM), bytes.Clone(c.TLS.WriterCertPEM), bytes.Clone(c.TLS.WriterKeyPEM)
	leaf, e := tls.X509KeyPair(c.TLS.WriterCertPEM, c.TLS.WriterKeyPEM)
	if e != nil || leaf.Leaf == nil || !exactIdentity(leaf.Leaf, c.TLS.WriterURI) {
		return nil, ErrAuthority
	}
	der, e := x509.MarshalPKIXPublicKey(leaf.Leaf.PublicKey)
	if e != nil || !bytes.Equal(der, leaf.Leaf.RawSubjectPublicKeyInfo) || ownerModeDigestV3(leaf.Leaf.Raw) != c.ReaderCertificateSHA256 || ownerModeDigestV3(der) != c.ReaderSPKISHA256 {
		return nil, ErrAuthority
	}
	target, h, e := privateAuthorityTransportWithPin(c.TLS, BI2XFeeBotOriginalPrivatePathV1, c.ServerSPKISHA256)
	if e != nil {
		return nil, e
	}
	tr, ok := h.Transport.(*http.Transport)
	if !ok {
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
	return &BI2XFeeBotHistoricalPrivateClientV1{target: target, http: h, review: v, original: p}, nil
}

func (c *BI2XFeeBotHistoricalPrivateClientV1) Close() {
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

func (c *BI2XFeeBotHistoricalPrivateClientV1) readOriginal(ctx context.Context) ([]byte, error) {
	if c == nil || c.closed || c.http == nil || ctx == nil || ctx.Err() != nil || time.Now().UTC().Unix() >= c.review.approval.ApprovedUntilUnix {
		return nil, ErrAuthority
	}
	a := c.review.approval
	raw, e := json.Marshal(BI2XFeeBotOriginalPrivateRequestV1{a.Symbol, a.PlanRef, c.review.approvalSHA})
	if e != nil || len(raw) > 1024 {
		return nil, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 14*time.Second)
	defer stop()
	req, e := http.NewRequestWithContext(bound, http.MethodPost, c.target, bytes.NewReader(raw))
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
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > BI2XFeeBotOriginalPrivateMaxOriginalV1 {
		return nil, ErrUnknown
	}
	result, e := io.ReadAll(io.LimitReader(res.Body, BI2XFeeBotOriginalPrivateMaxOriginalV1+1))
	if e != nil || bound.Err() != nil || len(result) == 0 || len(result) > BI2XFeeBotOriginalPrivateMaxOriginalV1 {
		return nil, ErrUnknown
	}
	return result, nil
}

// Return only a matched historical terminal, never the raw expired standing
// credential archive, current Book, a ready grant, an ACK or replay permit.
// Two independent fixed-role reads must be byte-identical and each pass the
// complete old proof + current signed image + same-XID economic comparator.
func (c *BI2XFeeBotHistoricalPrivateClientV1) ReadAndVerifyHistoricalOriginal(ctx context.Context) (BI2XFeeBotNativeMatchedResultV1, error) {
	var z BI2XFeeBotNativeMatchedResultV1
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
	checked, end := context.WithDeadline(bound, time.Unix(c.review.approval.ApprovedUntilUnix, 0))
	defer end()
	first, e := c.readOriginal(checked)
	if e != nil {
		return z, ErrUnknown
	}
	if _, e = c.review.MatchHistoricalTerminal(first, c.original, time.Now().UTC().Unix()); e != nil || checked.Err() != nil {
		return z, ErrUnknown
	}
	second, e := c.readOriginal(checked)
	if e != nil || checked.Err() != nil || !bytes.Equal(first, second) {
		return z, ErrUnknown
	}
	v, e := c.review.MatchHistoricalTerminal(second, c.original, time.Now().UTC().Unix())
	if e != nil || checked.Err() != nil {
		return z, ErrUnknown
	}
	return v, nil
}
