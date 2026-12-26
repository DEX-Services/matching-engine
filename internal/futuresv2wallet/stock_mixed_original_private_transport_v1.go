package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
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

// Exact Backend private fixed-role ABI. Not mounted by the default matcher.
const StockMixedOriginalPrivatePathV1 = "/internal/v3/futures/atomic/mixed/original"
const StockMixedOriginalPrivateMaxResponseV1 = 12 << 20

type StockMixedOriginalPrivateReadRequestV1 struct {
	Symbol         string `json:"symbol"`
	ActionRef      string `json:"actionRef"`
	ApprovalSHA256 string `json:"approvalSha256"`
}

// These are separate, externally admitted protected configuration pins.
// No endpoint, reader certificate, signed review approval, original source
// or current head is discovered from a remote response or request.
type StockMixedOriginalClientConfigV1 struct {
	TLS                                                                    Config
	Review                                                                 StockMixedOriginalReviewPinsV1
	ApprovalOriginal, ApprovalSignature                                    []byte
	RetainedOriginals                                                      []StockMixedScopeRawV1
	ServerSPKISHA256, ReaderCertificateSHA256, ReaderSPKISHA256            string
	NativeWriterURI, NativeWriterCertificateSHA256, NativeWriterSPKISHA256 string
}

func (StockMixedOriginalClientConfigV1) String() string {
	return "private fixed stock mixed original read-only configuration"
}
func (c StockMixedOriginalClientConfigV1) GoString() string           { return c.String() }
func (StockMixedOriginalClientConfigV1) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type StockMixedOriginalClientV1 struct {
	mu                                  sync.Mutex
	closed                              bool
	target                              string
	http                                *http.Client
	pins                                StockMixedOriginalReviewPinsV1
	approval                            StockMixedOriginalApprovalV1
	approvalOriginal, approvalSignature []byte
	retained                            []StockMixedScopeRawV1
}

func (*StockMixedOriginalClientV1) String() string {
	return "private fixed stock mixed original reader"
}
func (c *StockMixedOriginalClientV1) GoString() string { return c.String() }

func ownStockMixedOriginalTransportV1(c StockMixedOriginalClientConfigV1, now int64) (StockMixedOriginalClientConfigV1, StockMixedOriginalApprovalV1, bool) {
	var zero StockMixedOriginalClientConfigV1
	var a StockMixedOriginalApprovalV1
	p := c.Review
	if now < 1 || len(p.Intake.ScopeCheckpoints) != 9 || len(c.RetainedOriginals) != 9 ||
		len(c.ApprovalOriginal) < 1 || len(c.ApprovalOriginal) > 16384 || len(c.ApprovalSignature) != ed25519.SignatureSize ||
		!stockMixedReviewIdentitiesV1(p) || p.Current.Version != 3 || p.Current.Lane != NativeStockPlanLaneV1 ||
		!ownerModeIDsV3(p.Intake.ActionRef, p.Current.WriterID, p.Current.ReleaseRef, p.Current.CheckpointRef, p.Reviewer.Ref) ||
		!ownerModeStockV3(p.Current.Symbol) || !ownerModeDigestsV3(p.ApprovalSHA256, p.Intake.PlanSHA256, p.Current.LeaseSHA256, p.Current.SourceSHA256, p.Current.BookSHA256) {
		return zero, a, false
	}
	p.Reviewer.Key = bytes.Clone(p.Reviewer.Key)
	p.Current.CheckpointSigner = bytes.Clone(p.Current.CheckpointSigner)
	for _, k := range []*OwnerFeeSignerPinV1{&p.Intake.Book.CloseOwner, &p.Intake.Book.ProtectionAbsenceSigner, &p.Intake.Maker, &p.Intake.Plan, &p.Intake.OrdinaryPool, &p.Intake.Publication} {
		if !feeSignerPinGoodV1(*k) {
			return zero, a, false
		}
		k.Key = bytes.Clone(k.Key)
	}
	p.Intake.ScopeCheckpoints = append([]NativePlanPrestatePinV1(nil), p.Intake.ScopeCheckpoints...)
	c.RetainedOriginals = append([]StockMixedScopeRawV1(nil), c.RetainedOriginals...)
	for j, cp := range p.Intake.ScopeCheckpoints {
		if cp.Symbol != stockMixedSymbolsV1[j] || cp.ReleaseRef != p.Intake.Book.Head.ReleaseRef || cp.ReleaseEpoch != p.Intake.Book.Head.ReleaseEpoch || cp.Version != 3 || cp.Lane != NativeStockPlanLaneV1 || len(cp.CheckpointSigner) != ed25519.PublicKeySize {
			return zero, a, false
		}
		p.Intake.ScopeCheckpoints[j].CheckpointSigner = bytes.Clone(cp.CheckpointSigner)
		raw := c.RetainedOriginals[j]
		if len(raw.ReaderOriginal) < 1 || len(raw.ReaderOriginal) > 4<<20 || len(raw.CheckpointOriginal) < 1 || len(raw.CheckpointOriginal) > 8192 || len(raw.CheckpointSignature) != ed25519.SignatureSize {
			return zero, a, false
		}
		raw.ReaderOriginal, raw.CheckpointOriginal, raw.CheckpointSignature = bytes.Clone(raw.ReaderOriginal), bytes.Clone(raw.CheckpointOriginal), bytes.Clone(raw.CheckpointSignature)
		var original NativePlanCheckpointV1
		if !ownerModeDecodeV3(raw.CheckpointOriginal, &original, 8192) {
			return zero, a, false
		}
		// Prior signature+raw head must already verify at its own signed
		// observation. No assertion that it permits a new execution. Actual
		// original decision and all nine combined are verified after read.
		if _, e := VerifyNativePlanPrestateV1(cp, raw.ReaderOriginal, raw.CheckpointOriginal, raw.CheckpointSignature, original.ObservedUnix); e != nil {
			return zero, a, false
		}
		c.RetainedOriginals[j] = raw
	}
	c.ApprovalOriginal, c.ApprovalSignature = bytes.Clone(c.ApprovalOriginal), bytes.Clone(c.ApprovalSignature)
	c.Review = p
	if ownerModeDigestV3(c.ApprovalOriginal) != p.ApprovalSHA256 || !feeVerifyV1(p.Reviewer, StockMixedOriginalReviewDomainV1, c.ApprovalOriginal, c.ApprovalSignature) || !ownerModeDecodeV3(c.ApprovalOriginal, &a, 16384) ||
		a.Version != 1 || a.Kind != "STOCK_MIXED_V3_ORIGINAL_REVIEW_APPROVAL" || a.ReaderRole != StockMixedPublicationReaderRoleV1 || a.SignerRef != p.Reviewer.Ref ||
		a.ActionRef != p.Intake.ActionRef || !strings.HasPrefix(a.ActionRef, "mixed-") || a.ActionRef == "mixed-" || !strings.HasPrefix(a.EffectID, "mixed-effect-") || !ownerModeValidDigestV3(strings.TrimPrefix(a.EffectID, "mixed-effect-")) ||
		a.PlanSHA != p.Intake.PlanSHA256 || a.OriginalGrantEpoch != p.Intake.OriginalGrantEpoch || a.OriginalGrantEpoch < 1 || a.OriginalGrantSHA != p.Intake.OriginalGrantSHA256 || a.Destination != p.Intake.Destination || !ownerModeIDsV3(a.Destination) ||
		!stockMixedReviewHeadMatchesV1(a.CurrentHead, p.Current) || a.CurrentHead.ReleaseRef != p.Intake.Book.Head.ReleaseRef || a.CurrentHead.ReleaseEpoch != p.Intake.Book.Head.ReleaseEpoch || a.CurrentHead.Symbol != p.Intake.Book.Head.Symbol ||
		a.PreviousDispatch < 0 || a.PreviousDispatch >= 2048 || a.DispatchNo != a.PreviousDispatch+1 || a.CurrentHead.DispatchSequence < a.DispatchNo ||
		(a.PreviousDispatch == 0 && a.PreviousEventSHA != "") || (a.PreviousDispatch > 0 && !ownerModeValidDigestV3(a.PreviousEventSHA)) ||
		!ownerModeDigestsV3(a.ObservationSHA, a.PlanSHA, a.ComponentSHA, a.ReceiptSHA, a.EventSHA, a.MixedPublicationSHA, a.LockedPreflightSHA, a.ScopeAdvancesSHA, a.ExecutionProofRosterSHA, a.PoolMovementSHA, a.OriginalGrantSHA, a.PrefixSHA) ||
		a.ApprovedUntilUnix <= now || a.ApprovedUntilUnix > p.Current.ExpiresUnix || a.ApprovedUntilUnix > 999999999999 {
		return zero, StockMixedOriginalApprovalV1{}, false
	}
	return c, a, true
}

func stockMixedTransportProofSPKIsV1(p StockMixedOriginalReviewPinsV1) (map[string]bool, bool) {
	roles := []ed25519.PublicKey{p.Reviewer.Key, p.Current.CheckpointSigner, p.Intake.Book.CloseOwner.Key, p.Intake.Book.ProtectionAbsenceSigner.Key, p.Intake.Maker.Key, p.Intake.Plan.Key, p.Intake.OrdinaryPool.Key, p.Intake.Publication.Key}
	for _, cp := range p.Intake.ScopeCheckpoints {
		roles = append(roles, cp.CheckpointSigner)
	}
	set := map[string]bool{}
	for _, k := range roles {
		if len(k) != ed25519.PublicKeySize || bytes.Equal(k, make([]byte, ed25519.PublicKeySize)) {
			return nil, false
		}
		spki, e := x509.MarshalPKIXPublicKey(k)
		if e != nil {
			return nil, false
		}
		set[ownerModeDigestV3(spki)] = true
	}
	return set, true
}

// Optional peer of the concrete Backend NewStockMixedOriginalPrivateEndpointV1
// reader. Constructor runs no request or handshake and never mounts runtime.
func NewStockMixedOriginalClientV1(config StockMixedOriginalClientConfigV1) (*StockMixedOriginalClientV1, error) {
	c, a, owned := ownStockMixedOriginalTransportV1(config, time.Now().UTC().Unix())
	// Snapshot the same actual certificate/key/root inputs before validating
	// the reader leaf and installing them in the fixed TLS transport. No
	// mutable caller PEM can substitute a different installed principal.
	c.TLS.WriterCertPEM = bytes.Clone(c.TLS.WriterCertPEM)
	c.TLS.WriterKeyPEM = bytes.Clone(c.TLS.WriterKeyPEM)
	c.TLS.ServerCAPEM = bytes.Clone(c.TLS.ServerCAPEM)

	raw, ok := strings.CutPrefix(c.TLS.Origin, "https://")
	ap, e := netip.ParseAddrPort(raw)
	if !owned || !ok || e != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) ||
		c.TLS.ServerName != ap.Addr().String() || c.TLS.Symbol != a.CurrentHead.Symbol || c.TLS.Writer != a.CurrentHead.WriterID ||
		!validIdentityURI(c.NativeWriterURI) || c.NativeWriterURI == c.TLS.WriterURI || c.NativeWriterURI == c.TLS.WalletURI ||
		!ownerModeDigestsV3(c.ServerSPKISHA256, c.ReaderCertificateSHA256, c.ReaderSPKISHA256, c.NativeWriterCertificateSHA256, c.NativeWriterSPKISHA256) ||
		c.ReaderCertificateSHA256 == c.NativeWriterCertificateSHA256 || c.ReaderSPKISHA256 == c.NativeWriterSPKISHA256 || c.ServerSPKISHA256 == c.ReaderSPKISHA256 || c.ServerSPKISHA256 == c.NativeWriterSPKISHA256 {
		return nil, ErrAuthority
	}
	leaf, e := tls.X509KeyPair(c.TLS.WriterCertPEM, c.TLS.WriterKeyPEM)
	if e != nil || leaf.Leaf == nil || !exactIdentity(leaf.Leaf, c.TLS.WriterURI) || ownerModeDigestV3(leaf.Leaf.Raw) != c.ReaderCertificateSHA256 || ownerModeDigestV3(leaf.Leaf.RawSubjectPublicKeyInfo) != c.ReaderSPKISHA256 {
		return nil, ErrAuthority
	}
	proofKeys, ok := stockMixedTransportProofSPKIsV1(c.Review)
	if !ok || proofKeys[c.ReaderSPKISHA256] || proofKeys[c.NativeWriterSPKISHA256] || proofKeys[c.ServerSPKISHA256] {
		return nil, ErrAuthority
	}
	target, h, e := privateAuthorityTransportWithPin(c.TLS, StockMixedOriginalPrivatePathV1, c.ServerSPKISHA256)
	if e != nil {
		return nil, e
	}
	tr, ok := h.Transport.(*http.Transport)
	if !ok {
		return nil, ErrAuthority
	}
	prev := tr.TLSClientConfig.VerifyConnection
	readerCert, writerCert := c.ReaderCertificateSHA256, c.NativeWriterCertificateSHA256
	tr.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.Version != tls.VersionTLS13 || prev == nil || prev(cs) != nil || len(cs.PeerCertificates) == 0 {
			return ErrAuthority
		}
		leaf := cs.PeerCertificates[0]
		d := ownerModeDigestV3(leaf.Raw)
		if d == readerCert || d == writerCert || proofKeys[ownerModeDigestV3(leaf.RawSubjectPublicKeyInfo)] {
			return ErrAuthority
		}
		return nil
	}
	tr.ResponseHeaderTimeout = 13 * time.Second
	h.Timeout = 15 * time.Second
	return &StockMixedOriginalClientV1{target: target, http: h, pins: c.Review, approval: a, approvalOriginal: c.ApprovalOriginal, approvalSignature: c.ApprovalSignature, retained: c.RetainedOriginals}, nil
}
func (c *StockMixedOriginalClientV1) Close() {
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
func (c *StockMixedOriginalClientV1) readOriginal(ctx context.Context) ([]byte, error) {
	if c == nil || c.closed || c.http == nil || ctx == nil || ctx.Err() != nil || time.Now().UTC().Unix() >= c.approval.ApprovedUntilUnix {
		return nil, ErrAuthority
	}
	b, e := json.Marshal(StockMixedOriginalPrivateReadRequestV1{c.approval.CurrentHead.Symbol, c.approval.ActionRef, c.pins.ApprovalSHA256})
	if e != nil || len(b) > 1024 {
		return nil, ErrAuthority
	}
	bound, done := context.WithTimeout(ctx, 14*time.Second)
	defer done()
	req, e := http.NewRequestWithContext(bound, http.MethodPost, c.target, bytes.NewReader(b))
	if e != nil {
		return nil, ErrAuthority
	}
	req.GetBody = nil // no automatic replay, redirects, native writer token or auth.
	req.Header.Set("Content-Type", "application/json")
	res, e := c.http.Do(req)
	if e != nil {
		return nil, ErrUnknown
	}
	defer res.Body.Close()
	mt, params, me := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > StockMixedOriginalPrivateMaxResponseV1 {
		return nil, ErrUnknown
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, StockMixedOriginalPrivateMaxResponseV1+1))
	if e != nil || bound.Err() != nil || len(raw) == 0 || len(raw) > StockMixedOriginalPrivateMaxResponseV1 {
		return nil, ErrUnknown
	}
	// Preserve unchanged actual native bytes, including the exact separately
	// preconfigured approval/signature (not merely a returned chosen hash).
	var r stockMixedOriginalReadV1
	if !stockMixedReadExactV1(raw, &r) {
		return nil, ErrUnknown
	}
	approval, ok := stockMixedReadHashedV1(r.ReviewBytes, c.pins.ApprovalSHA256, 16384)
	sig, ok2 := ownerModeRecoveryB64V3(r.ReviewSignature, ed25519.SignatureSize)
	if !ok || !ok2 || !bytes.Equal(approval, c.approvalOriginal) || !bytes.Equal(sig, c.approvalSignature) {
		return nil, ErrUnknown
	}
	return bytes.Clone(raw), nil
}

// Read the exact fixed current/original peer twice and require byte stability.
// The only returned value is the independently verified read-only original;
// no raw unauthenticated response, ACK, grant or admission escapes.
func (c *StockMixedOriginalClientV1) ReadAndVerifyOriginal(ctx context.Context) (VerifiedStockMixedOriginalV1, error) {
	var zero VerifiedStockMixedOriginalV1
	if c == nil || ctx == nil || ctx.Err() != nil {
		return zero, ErrAuthority
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.http == nil {
		return zero, ErrAuthority
	}
	bound, done := context.WithTimeout(ctx, 30*time.Second)
	defer done()
	checked, end := context.WithDeadline(bound, time.Unix(c.approval.ApprovedUntilUnix, 0))
	defer end()
	first, e := c.readOriginal(checked)
	if e != nil {
		return zero, ErrUnknown
	}
	if _, e = VerifyStockMixedOriginalV1(c.pins, first, c.retained, time.Now().UTC().Unix()); e != nil || checked.Err() != nil {
		return zero, ErrUnknown
	}
	second, e := c.readOriginal(checked)
	if e != nil || checked.Err() != nil || !bytes.Equal(first, second) {
		return zero, ErrUnknown
	}
	v, e := VerifyStockMixedOriginalV1(c.pins, second, c.retained, time.Now().UTC().Unix())
	if e != nil || checked.Err() != nil {
		return zero, ErrUnknown
	}
	return v, nil
}
