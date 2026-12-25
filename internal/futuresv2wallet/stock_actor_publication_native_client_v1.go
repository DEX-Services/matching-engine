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
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Independently pre-admitted identities, matching the canonical backend
// one-purpose protected role. No raw publisher token is held in config.
type StockActorNativeTLSIdentityV1 struct{ Ref, URI, CertificateSHA256, SPKISHA256 string }
type StockActorNativeClientConfigV1 struct {
	TLS                        Config
	Pin                        StockActorPublicationAdmissionPinV1
	Producer, Importer, Writer StockActorNativeTLSIdentityV1
	ServerSPKISHA256           string
}

func (StockActorNativeClientConfigV1) String() string {
	return "private fixed stock actor native publication role"
}
func (c StockActorNativeClientConfigV1) GoString() string           { return c.String() }
func (StockActorNativeClientConfigV1) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type stockActorNativeClientV1 struct {
	pin       StockActorPublicationAdmissionPinV1
	target    string
	http      *http.Client
	tlsSPKIs  [4]string
	mu        sync.Mutex
	attempted bool
}
type StockActorNativeClaimClientV1 struct{ state *stockActorNativeClientV1 }
type StockActorNativeReceiptClientV1 struct{ state *stockActorNativeClientV1 }

func newStockActorNativeClientV1(c StockActorNativeClientConfigV1, purpose string) (*stockActorNativeClientV1, error) {
	p, ok := OwnStockActorPublicationAdmissionPinV1(c.Pin)
	a := p.Expected
	now := time.Now().UTC().Unix()
	path := StockActorPublicationClaimPathV1
	active := c.Producer
	if purpose == "RECEIPT" {
		path = StockActorPublicationReceiptImportPathV1
		active = c.Importer
	}
	if !ok || a.Purpose != purpose || now < a.IssuedUnix || now >= a.ExpiresUnix || c.Producer.Ref != a.ProducerRef || c.Importer.Ref != a.ReceiptVerifierRef || c.Writer.Ref != a.Head.WriterID || c.TLS.Writer != a.Head.WriterID || c.TLS.Symbol != a.Head.Symbol || c.TLS.WriterURI != active.URI || !ownerModeDigestsV3(c.ServerSPKISHA256) || len(c.TLS.ServerCAPEM) == 0 || len(c.TLS.ServerCAPEM) > 1<<20 || len(c.TLS.WriterCertPEM) == 0 || len(c.TLS.WriterCertPEM) > 128<<10 || len(c.TLS.WriterKeyPEM) == 0 || len(c.TLS.WriterKeyPEM) > 128<<10 {
		return nil, ErrAuthority
	}
	c.TLS.ServerCAPEM, c.TLS.WriterCertPEM, c.TLS.WriterKeyPEM = bytes.Clone(c.TLS.ServerCAPEM), bytes.Clone(c.TLS.WriterCertPEM), bytes.Clone(c.TLS.WriterKeyPEM)
	origin, ok := strings.CutPrefix(c.TLS.Origin, "https://")
	ap, e := netip.ParseAddrPort(origin)
	if !ok || e != nil || origin != ap.String() || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || c.TLS.ServerName != ap.Addr().String() {
		return nil, ErrAuthority
	}
	roles := []StockActorNativeTLSIdentityV1{c.Producer, c.Importer, c.Writer}
	for i, x := range roles {
		if !validIdentityURI(x.URI) || x.URI == c.TLS.WalletURI || !ownerModeDigestsV3(x.CertificateSHA256, x.SPKISHA256) || x.SPKISHA256 == c.ServerSPKISHA256 {
			return nil, ErrAuthority
		}
		for _, y := range roles[:i] {
			if x.Ref == y.Ref || x.URI == y.URI || x.CertificateSHA256 == y.CertificateSHA256 || x.SPKISHA256 == y.SPKISHA256 {
				return nil, ErrAuthority
			}
		}
	}
	for _, key := range []ed25519.PublicKey{p.AdmissionSigner.Key, p.ReceiptVerifier.Key, p.Review.CurrentCheckpointSigner.Key} {
		spki, e := x509.MarshalPKIXPublicKey(key)
		if e != nil {
			return nil, ErrAuthority
		}
		h := ownerModeDigestV3(spki)
		if h == c.ServerSPKISHA256 {
			return nil, ErrAuthority
		}
		for _, x := range roles {
			if h == x.SPKISHA256 {
				return nil, ErrAuthority
			}
		}
	}
	leaf, e := tls.X509KeyPair(c.TLS.WriterCertPEM, c.TLS.WriterKeyPEM)
	if e != nil || leaf.Leaf == nil || !exactIdentity(leaf.Leaf, active.URI) || ownerModeDigestV3(leaf.Leaf.Raw) != active.CertificateSHA256 || ownerModeDigestV3(leaf.Leaf.RawSubjectPublicKeyInfo) != active.SPKISHA256 {
		return nil, ErrAuthority
	}
	if k, ok := leaf.Leaf.PublicKey.(ed25519.PublicKey); ok && ownerModeDigestV3(k) == p.Review.ReadApprovalKeySHA256 {
		return nil, ErrAuthority
	}
	target, httpClient, e := privateAuthorityTransportWithPin(c.TLS, path, c.ServerSPKISHA256)
	if e != nil {
		return nil, e
	}
	tr, ok := httpClient.Transport.(*http.Transport)
	if !ok {
		return nil, ErrAuthority
	}
	prev := tr.TLSClientConfig.VerifyConnection
	tr.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		if prev == nil || prev(cs) != nil || len(cs.PeerCertificates) == 0 {
			return ErrAuthority
		}
		leaf := cs.PeerCertificates[0]
		for _, x := range roles {
			if ownerModeDigestV3(leaf.Raw) == x.CertificateSHA256 || ownerModeDigestV3(leaf.RawSubjectPublicKeyInfo) == x.SPKISHA256 {
				return ErrAuthority
			}
		}
		if k, ok := leaf.PublicKey.(ed25519.PublicKey); ok && ownerModeDigestV3(k) == p.Review.ReadApprovalKeySHA256 {
			return ErrAuthority
		}
		return nil
	}
	tr.ResponseHeaderTimeout = 21 * time.Second
	httpClient.Timeout = 23 * time.Second
	return &stockActorNativeClientV1{pin: p, target: target, http: httpClient, tlsSPKIs: [4]string{c.ServerSPKISHA256, c.Producer.SPKISHA256, c.Importer.SPKISHA256, c.Writer.SPKISHA256}}, nil
}
func NewStockActorNativeClaimClientV1(c StockActorNativeClientConfigV1) (*StockActorNativeClaimClientV1, error) {
	s, e := newStockActorNativeClientV1(c, "CLAIM")
	if e != nil {
		return nil, e
	}
	return &StockActorNativeClaimClientV1{s}, nil
}
func NewStockActorNativeReceiptClientV1(c StockActorNativeClientConfigV1) (*StockActorNativeReceiptClientV1, error) {
	s, e := newStockActorNativeClientV1(c, "RECEIPT")
	if e != nil {
		return nil, e
	}
	return &StockActorNativeReceiptClientV1{s}, nil
}
func (s *stockActorNativeClientV1) close() {
	if s != nil {
		s.mu.Lock()
		s.attempted = true
		s.mu.Unlock()
		if s.http != nil {
			s.http.CloseIdleConnections()
		}
	}
}
func (c *StockActorNativeClaimClientV1) Close() {
	if c != nil {
		c.state.close()
	}
}
func (c *StockActorNativeReceiptClientV1) Close() {
	if c != nil {
		c.state.close()
	}
}
func (s *stockActorNativeClientV1) matches(p StockActorPreparedClaimV1, now int64) bool {
	if s == nil || s.http == nil || !reflect.DeepEqual(s.pin, p.pin) || now < s.pin.Expected.IssuedUnix || now >= s.pin.Expected.ExpiresUnix {
		return false
	}
	a, ok := p.admission.Manifest()
	if !ok || a != s.pin.Expected {
		return false
	}
	for _, x := range p.proofSignerSPKI {
		for _, y := range s.tlsSPKIs {
			if x == y {
				return false
			}
		}
	}
	return true
}

// Exactly one native request under this configured role/client. Even an
// unknown transport outcome consumes the local request gate. A separate
// independently configured client can reconcile the same exact native
// approval only; native RECONCILE_ONLY never grants a broker permit.
func (s *stockActorNativeClientV1) post(ctx context.Context, body []byte, token string, horizon int64, limit int) ([]byte, error) {
	if s == nil || s.http == nil || ctx == nil || ctx.Err() != nil || len(body) == 0 || len(body) > StockActorPublicationRequestMaxV1 {
		return nil, ErrAuthority
	}
	a := s.pin.Expected
	if time.Now().UTC().Unix() >= horizon || horizon > a.ExpiresUnix || a.Purpose == "CLAIM" && (!leaseToken.MatchString(token) || ownerModeDigestV3([]byte(token)) != a.GrantSHA256) || a.Purpose == "RECEIPT" && token != "" {
		return nil, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 22*time.Second)
	defer stop()
	checked, end := context.WithDeadline(bound, time.Unix(horizon, 0))
	defer end()
	req, e := http.NewRequestWithContext(checked, http.MethodPost, s.target, bytes.NewReader(body))
	if e != nil {
		return nil, ErrAuthority
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	if a.Purpose == "CLAIM" {
		req.Header.Set(StockActorPublicationGrantEpochHeaderV1, strconv.FormatInt(a.GrantEpoch, 10))
		req.Header.Set(StockActorPublicationGrantTokenHeaderV1, token)
	}
	s.mu.Lock()
	if s.attempted || checked.Err() != nil || time.Now().UTC().Unix() >= horizon {
		s.mu.Unlock()
		return nil, ErrUnknown
	}
	s.attempted = true
	s.mu.Unlock()
	res, e := s.http.Do(req)
	if e != nil {
		return nil, ErrUnknown
	}
	defer res.Body.Close()
	mt, params, me := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > int64(limit) {
		return nil, ErrUnknown
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, int64(limit)+1))
	if e != nil || checked.Err() != nil || len(raw) == 0 || len(raw) > limit || time.Now().UTC().Unix() >= horizon {
		return nil, ErrUnknown
	}
	return bytes.Clone(raw), nil
}

type StockActorNativeClaimResultV1 struct {
	original StockActorNativeClaimOriginalV1
	fresh    *StockActorNativeFreshClaimV1
}

func (v StockActorNativeClaimResultV1) Original() (StockActorNativeClaimOriginalV1, bool) {
	_, ok := v.original.verifiedOriginal()
	return v.original, ok
}
func (v StockActorNativeClaimResultV1) FreshPermit() (*StockActorNativeFreshClaimV1, bool) {
	return v.fresh, v.fresh != nil
}
func (v StockActorNativeClaimOriginalV1) NativeOriginal() (raw []byte, observedUnix int64, ok bool) {
	if _, ok = v.verifiedOriginal(); !ok {
		return nil, 0, false
	}
	return bytes.Clone(v.original), v.observedUnix, true
}
func (c *StockActorNativeClaimClientV1) Claim(ctx context.Context, p StockActorPreparedClaimV1, publisherToken string) (StockActorNativeClaimResultV1, error) {
	var z StockActorNativeClaimResultV1
	if c == nil || c.state == nil || ctx == nil || ctx.Err() != nil {
		return z, ErrAuthority
	}
	s := c.state
	now := time.Now().UTC().Unix()
	if !s.matches(p, now) || s.pin.Expected.Purpose != "CLAIM" || !leaseToken.MatchString(publisherToken) || ownerModeDigestV3([]byte(publisherToken)) != s.pin.Expected.GrantSHA256 {
		return z, ErrAuthority
	}
	ad, e := VerifyStockActorPublicationAdmissionV1(s.pin, p.inputs, now)
	if e != nil {
		return z, e
	}
	body, e := json.Marshal(StockActorPublicationClaimRequestV1{s.pin.Expected.Head.Symbol, p.inputs})
	if e != nil || len(body) > StockActorPublicationRequestMaxV1 {
		return z, ErrAuthority
	}
	raw, e := s.post(ctx, body, publisherToken, s.pin.Expected.ExpiresUnix, StockActorPublicationClaimReplyMaxV1)
	now = time.Now().UTC().Unix()
	if e != nil || ctx.Err() != nil {
		return z, ErrUnknown
	}
	claim, e := DecodeStockActorPublicationClaimV1(raw, ad, now)
	if e != nil || ctx.Err() != nil || time.Now().UTC().Unix() >= s.pin.Expected.ExpiresUnix {
		return z, ErrUnknown
	}
	p.admission = ad
	original := StockActorNativeClaimOriginalV1{prepared: p, original: raw, observedUnix: now, authenticated: true}
	out := StockActorNativeClaimResultV1{original: original}
	if claim.Status == "CLAIMED" {
		out.fresh = &StockActorNativeFreshClaimV1{state: &stockActorNativeFreshClaimStateV1{original: original}}
	}
	return out, nil
}

// Current receipt admission must cover the exact old native claim and
// independently verified original/current semantic review. No renewal of
// an expired claim or broker send authority is created by this function.
type StockActorPreparedReceiptImportV1 struct {
	current  StockActorPreparedClaimV1
	original StockActorNativeClaimOriginalV1
	receipt  StockActorPublicationVerifiedReceiptV1
	inputs   StockActorPublicationReceiptInputsV1
}

func PrepareStockActorReceiptImportV1(pin StockActorPublicationAdmissionPinV1, in StockActorPublicationAdmissionInputsV1, preflightPin StockPublicationPreflightPinV1, preflightRaw []byte, original StockActorNativeClaimOriginalV1, receipt StockActorPublicationReceiptInputsV1, now int64) (StockActorPreparedReceiptImportV1, error) {
	var z StockActorPreparedReceiptImportV1
	if len(receipt.ReceiptOriginal) == 0 || len(receipt.ReceiptOriginal) > 8192 || len(receipt.ReceiptSignature) != 64 || len(receipt.ReadbackProofOriginal) == 0 || len(receipt.ReadbackProofOriginal) > StockActorPublicationReadbackProofMaxV1 {
		return z, ErrAuthority
	}
	receipt.ReceiptOriginal, receipt.ReceiptSignature, receipt.ReadbackProofOriginal = bytes.Clone(receipt.ReceiptOriginal), bytes.Clone(receipt.ReceiptSignature), bytes.Clone(receipt.ReadbackProofOriginal)
	c, ok := original.verifiedOriginal()
	old, g := original.prepared.admission.Manifest()
	if !ok || !g || old.Purpose != "CLAIM" || now < original.observedUnix {
		return z, ErrAuthority
	}
	p, e := prepareStockActorAdmissionV1(pin, in, preflightPin, preflightRaw, "RECEIPT", now)
	if e != nil {
		return z, e
	}
	a := p.pin.Expected
	if a.ClaimApprovalRef != c.PublicationApprovalRef || a.AttemptRef != c.AttemptRef || a.GrantEpoch != old.GrantEpoch || a.GrantSHA256 != old.GrantSHA256 || a.Destination != old.Destination || a.ProducerRef != old.ProducerRef || a.ReceiptVerifierRef != old.ReceiptVerifierRef || a.ReceiptVerifierKeySHA256 != old.ReceiptVerifierKeySHA256 || a.ClusterID != old.ClusterID || a.Topic != old.Topic || a.Partition != old.Partition || a.PreviousDispatch != old.PreviousDispatch || a.PreviousEventSHA256 != old.PreviousEventSHA256 || a.PreviousReceiptSHA256 != old.PreviousReceiptSHA256 || a.KeySHA256 != old.KeySHA256 || a.HeadersSHA256 != old.HeadersSHA256 || a.Head.ReleaseRef != old.Head.ReleaseRef || a.Head.ReleaseEpoch != old.Head.ReleaseEpoch || a.Head.Symbol != old.Head.Symbol || !stockAttemptSameSignerV1(p.pin.AdmissionSigner, original.prepared.pin.AdmissionSigner) || !stockAttemptSameSignerV1(p.pin.ReceiptVerifier, original.prepared.pin.ReceiptVerifier) {
		return z, ErrAuthority
	}
	key, headers, event, _, _, _, ok := p.admission.Originals()
	if !ok || !bytes.Equal(key, c.KeyOriginal) || !bytes.Equal(headers, c.HeadersOriginal) || !bytes.Equal(event, c.EventOriginal) {
		return z, ErrAuthority
	}
	vr, e := VerifyStockActorPublicationReceiptV1(p.pin, p.admission, receipt, now)
	m, good := vr.Manifest()
	if e != nil || !good || m.ObservedUnix < c.ClaimedUnix {
		return z, ErrAuthority
	}
	return StockActorPreparedReceiptImportV1{p, original, vr, receipt}, nil
}

// Only the actual fixed independent native importer result can populate
// an opaque ACK observation. Neither broker locator nor receipt alone can
// produce it. The canonical native transaction owns cursor advancement.
type StockActorNativeAckObservationV1 struct {
	ack StockActorPublicationAckV1
	raw []byte
}

func (v StockActorNativeAckObservationV1) Original() (StockActorPublicationAckV1, []byte, bool) {
	if len(v.raw) == 0 {
		return StockActorPublicationAckV1{}, nil, false
	}
	return v.ack, bytes.Clone(v.raw), true
}
func (c *StockActorNativeReceiptClientV1) ImportReceipt(ctx context.Context, p StockActorPreparedReceiptImportV1) (StockActorNativeAckObservationV1, error) {
	var z StockActorNativeAckObservationV1
	if c == nil || c.state == nil || ctx == nil || ctx.Err() != nil {
		return z, ErrAuthority
	}
	s := c.state
	now := time.Now().UTC().Unix()
	if !s.matches(p.current, now) || s.pin.Expected.Purpose != "RECEIPT" {
		return z, ErrAuthority
	}
	ad, e := VerifyStockActorPublicationAdmissionV1(s.pin, p.current.inputs, now)
	if e != nil {
		return z, e
	}
	vr, e := VerifyStockActorPublicationReceiptV1(s.pin, ad, p.inputs, now)
	m, ok := vr.Manifest()
	claim, good := p.original.verifiedOriginal()
	if e != nil || !ok || !good || m.ObservedUnix < claim.ClaimedUnix || m.AttemptRef != claim.AttemptRef || m.PublicationApprovalRef != claim.PublicationApprovalRef {
		return z, ErrAuthority
	}
	body, e := json.Marshal(StockActorPublicationReceiptImportRequestV1{s.pin.Expected.Head.Symbol, p.current.inputs, p.inputs})
	if e != nil || len(body) > StockActorPublicationRequestMaxV1 {
		return z, ErrAuthority
	}
	horizon := min(s.pin.Expected.ExpiresUnix, m.ExpiresUnix)
	raw, e := s.post(ctx, body, "", horizon, StockActorPublicationReceiptReplyMaxV1)
	now = time.Now().UTC().Unix()
	if e != nil || ctx.Err() != nil {
		return z, ErrUnknown
	}
	ack, e := DecodeStockActorPublicationAckV1(raw, ad, vr, now)
	if e != nil || ack.AckNativeTxID == claim.ClaimNativeTxID || ctx.Err() != nil || time.Now().UTC().Unix() >= horizon {
		return z, ErrUnknown
	}
	return StockActorNativeAckObservationV1{ack, raw}, nil
}
