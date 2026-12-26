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

const StockFeeBotOriginalPrivatePathV5 = "/internal/v5/futures/stock/fee/bot/original"
const StockFeeBotOriginalPrivateMaxOriginalV5 = stockFeeBotOriginalMaxV5

// Exact private historical BOT reader selectors. The signed approval is
// provisioned separately at both ends; the selector cannot re-pin it.
type StockFeeBotOriginalPrivateRequestV5 struct {
	Symbol         string `json:"symbol"`
	PlanRef        string `json:"planRef"`
	ApprovalSHA256 string `json:"approvalSha256"`
}

// Excluded native roles are independently provisioned identities, never
// lease tokens or an identity selected by the returned historical bytes.
type StockFeeBotOriginalTLSIdentityV5 struct {
	URI, CertificateSHA256, SPKISHA256 string
}
type StockFeeBotOriginalPrivateClientConfigV5 struct {
	TLS                                       Config
	Pins                                      StockFeeBotOriginalPinsV5
	ApprovalOriginal, ApprovalSignature       []byte
	ServerCertificateSHA256, ServerSPKISHA256 string
	ReaderCertificateSHA256, ReaderSPKISHA256 string
	NativeWriter, NativeActor                 StockFeeBotOriginalTLSIdentityV5
}

func (StockFeeBotOriginalPrivateClientConfigV5) String() string {
	return "private fixed stock BOT historical client configuration"
}
func (c StockFeeBotOriginalPrivateClientConfigV5) GoString() string { return c.String() }
func (StockFeeBotOriginalPrivateClientConfigV5) MarshalJSON() ([]byte, error) {
	return nil, ErrAuthority
}

type StockFeeBotOriginalPrivateClientV5 struct {
	mu                       sync.Mutex
	closed                   bool
	target                   string
	http                     *http.Client
	pins                     StockFeeBotOriginalPinsV5
	approval                 StockFeeBotOriginalApprovalV5
	approvalRaw, approvalSig []byte
	selector                 []byte
}

func (*StockFeeBotOriginalPrivateClientV5) String() string {
	return "private fixed stock BOT historical read-only client"
}
func (c *StockFeeBotOriginalPrivateClientV5) GoString() string { return c.String() }

// Own every independently configured key including the redundant owner,
// grant and binding copies. Only the exact checkpoint recurrence and same
// owner/grant/binding identity in redundant fields are permitted.
func ownStockFeeBotOriginalPrivatePinsV5(p StockFeeBotOriginalPinsV5) (StockFeeBotOriginalPinsV5, map[string]bool, bool) {
	var z StockFeeBotOriginalPinsV5
	en := &p.Enrollment
	scope := p.Binding.Scope
	if !scope.valid() || len(p.NativeOwners) < 2 || len(p.NativeOwners) > 65 || len(en.Makers) > 64 ||
		!ownerModeIDsV3(p.Destination) || p.GrantEpoch < 1 ||
		scope.Root.RootSHA256 != p.Approval.RootSHA256 || scope.Root.Symbol != p.Approval.Current.Head.Symbol ||
		scope.Root.ReleaseRef != p.Approval.Current.Head.ReleaseRef || scope.Root.ReleaseEpoch != p.Approval.Current.Head.ReleaseEpoch {
		return z, nil, false
	}
	refs, keys, spkis := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, ref := range []string{scope.Head.WriterID, p.Approval.Current.Head.WriterID, scope.WorkerID,
		StockFeeBotNativeExecutorRoleV5, StockFeeBotOriginalReaderRoleV5, StockFeeBotPublicationRoleV5,
		"bitdx_futures_v2_wallet_authority", "bitdx_futures_v3_fee_atomic_executor", "bitdx_futures_v3_fee_exit_executor"} {
		refs[ref] = true
	}
	same := func(a, b OwnerFeeSignerPinV1) bool {
		return feeSignerPinGoodV1(a) && a.Ref == b.Ref && bytes.Equal(a.Key, b.Key)
	}
	own := func(v *OwnerFeeSignerPinV1) bool {
		if !feeSignerPinGoodV1(*v) || refs[v.Ref] || keys[string(v.Key)] {
			return false
		}
		der, e := x509.MarshalPKIXPublicKey(v.Key)
		if e != nil || len(der) == 0 {
			return false
		}
		refs[v.Ref], keys[string(v.Key)], spkis[ownerModeDigestV3(der)] = true, true, true
		v.Key = bytes.Clone(v.Key)
		return true
	}
	if !same(p.Binding.Grant, en.Grant) || !same(p.Binding.Binding, en.Binding) {
		return z, nil, false
	}
	for _, v := range []*OwnerFeeSignerPinV1{&p.Approval.Reviewer, &en.Enrollment, &en.Grant, &en.Binding, &en.RegistryReader, &en.Owner, &en.Policy, &en.CurrentRecipient, &en.Checkpoint, &en.Publication,
		&p.Registry.Inception, &p.Registry.Physical, &p.Registry.Child, &p.Registry.Claim} {
		if !own(v) {
			return z, nil, false
		}
	}
	if same(p.Approval.CurrentCheckpoint, en.Checkpoint) {
		p.Approval.CurrentCheckpoint = en.Checkpoint
	} else if !own(&p.Approval.CurrentCheckpoint) {
		return z, nil, false
	}
	p.Binding.Grant, p.Binding.Binding = en.Grant, en.Binding
	owner, ok := p.NativeOwners[scope.Root.OwnerID]
	if !ok || !same(owner, en.Owner) {
		return z, nil, false
	}
	owners := make(map[string]OwnerFeeSignerPinV1, len(p.NativeOwners))
	for id, k := range p.NativeOwners {
		if !ownerModeIDsV3(id) {
			return z, nil, false
		}
		if id == scope.Root.OwnerID {
			owners[id] = en.Owner
			continue
		}
		if !own(&k) {
			return z, nil, false
		}
		owners[id] = k
	}
	makers := make([]OwnerFeeSignerPinV1, 0, len(en.Makers))
	for _, m := range en.Makers {
		found := false
		for id, k := range owners {
			if id != scope.Root.OwnerID && same(m, k) {
				makers = append(makers, k)
				found = true
				break
			}
		}
		if !found {
			return z, nil, false
		}
	}
	en.Makers = makers
	p.NativeOwners = owners
	return p, spkis, true
}

func stockFeeBotOriginalPrivateTLSRosterV5(c StockFeeBotOriginalPrivateClientConfigV5, proofKeys map[string]bool) bool {
	roles := []StockFeeBotOriginalTLSIdentityV5{{c.TLS.WriterURI, c.ReaderCertificateSHA256, c.ReaderSPKISHA256}, {c.TLS.WalletURI, c.ServerCertificateSHA256, c.ServerSPKISHA256}, c.NativeWriter, c.NativeActor}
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
// is inferred; provisioned historical TLS reader and all excluded roles must
// have actual separate exact identities before a private client can exist.
func NewStockFeeBotOriginalPrivateClientV5(c StockFeeBotOriginalPrivateClientConfigV5) (*StockFeeBotOriginalPrivateClientV5, error) {
	now := time.Now().UTC().Unix()
	p, proofKeys, ok := ownStockFeeBotOriginalPrivatePinsV5(c.Pins)
	if !ok || len(c.ApprovalOriginal) == 0 || len(c.ApprovalOriginal) > stockFeeBotAdmissionMaxV5 || len(c.ApprovalSignature) != 64 {
		return nil, ErrAuthority
	}
	raw, sig := bytes.Clone(c.ApprovalOriginal), bytes.Clone(c.ApprovalSignature)
	a, e := VerifyStockFeeBotOriginalReviewApprovalV5(p.Approval, raw, sig, now)
	if e != nil {
		return nil, ErrAuthority
	}
	origin, valid := strings.CutPrefix(c.TLS.Origin, "https://")
	ap, e := netip.ParseAddrPort(origin)
	if !valid || e != nil || ap.String() != origin || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || c.TLS.ServerName != ap.Addr().String() || c.TLS.Symbol != a.Current.Head.Symbol || c.TLS.Writer != a.Current.Head.WriterID || !stockFeeBotOriginalPrivateTLSRosterV5(c, proofKeys) || len(c.TLS.ServerCAPEM) == 0 || len(c.TLS.ServerCAPEM) > 1<<20 || len(c.TLS.WriterCertPEM) == 0 || len(c.TLS.WriterCertPEM) > 128<<10 || len(c.TLS.WriterKeyPEM) == 0 || len(c.TLS.WriterKeyPEM) > 128<<10 {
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
	target, h, e := privateAuthorityTransportWithPin(c.TLS, StockFeeBotOriginalPrivatePathV5, c.ServerSPKISHA256)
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
	selector, e := json.Marshal(StockFeeBotOriginalPrivateRequestV5{a.Current.Head.Symbol, a.PlanRef, p.Approval.ApprovalSHA256})
	if e != nil || len(selector) == 0 || len(selector) > 4096 || time.Now().UTC().Unix() >= a.ExpiresUnix {
		return nil, ErrAuthority
	}
	return &StockFeeBotOriginalPrivateClientV5{target: target, http: h, pins: p, approval: a, approvalRaw: raw, approvalSig: sig, selector: selector}, nil
}

func (c *StockFeeBotOriginalPrivateClientV5) Close() {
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
func (c *StockFeeBotOriginalPrivateClientV5) readOriginal(ctx context.Context) ([]byte, error) {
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
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || len(res.Header.Values("Cache-Control")) != 1 || res.Header.Get("Cache-Control") != "private, no-store" || len(res.Header.Values("Set-Cookie")) != 0 || res.ContentLength > StockFeeBotOriginalPrivateMaxOriginalV5 {
		return nil, ErrUnknown
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, StockFeeBotOriginalPrivateMaxOriginalV5+1))
	if e != nil || bound.Err() != nil || len(raw) == 0 || len(raw) > StockFeeBotOriginalPrivateMaxOriginalV5 {
		return nil, ErrUnknown
	}
	return raw, nil
}

// Two separate read-only fixed-role reads must be byte-identical, and
// independently fully verified against the same signed approval at the
// actual clock. Neither success nor failure can authorize a registry
// fence, current admission, native actor, dispatch, or any alternative
// endpoint; no retries. Only the verified historical terminal is returned.
func (c *StockFeeBotOriginalPrivateClientV5) ReadAndVerifyHistoricalOriginal(ctx context.Context) (VerifiedStockFeeBotRetainedOriginalV5, error) {
	var z VerifiedStockFeeBotRetainedOriginalV5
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
	if _, e = VerifyStockFeeBotRetainedOriginalV5(c.pins, first, c.approvalRaw, c.approvalSig, time.Now().UTC().Unix()); e != nil || checked.Err() != nil {
		return z, ErrUnknown
	}
	second, e := c.readOriginal(checked)
	if e != nil || checked.Err() != nil || !bytes.Equal(first, second) {
		return z, ErrUnknown
	}
	v, e := VerifyStockFeeBotRetainedOriginalV5(c.pins, second, c.approvalRaw, c.approvalSig, time.Now().UTC().Unix())
	if e != nil || checked.Err() != nil {
		return z, ErrUnknown
	}
	return v, nil
}
