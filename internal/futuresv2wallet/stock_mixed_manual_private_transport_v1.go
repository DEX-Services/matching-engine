package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Exact Backend private fixed-role ABI. Not mounted by the default matcher.
const StockMixedManualPrivatePathV1 = "/internal/v3/futures/atomic/mixed/execute"
const StockMixedManualPrivateMaxRequestV1 = 40 << 20
const StockMixedManualPrivateMaxResponseV1 = 16384

const StockMixedManualReceiptKindV1 = "STOCK_MIXED_V3_RECEIPT"
const StockMixedManualReceiptStatusCommittedV1 = "COMMITTED"

var stockMixedManualXIDPatternV1 = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)

var stockMixedReceiptExactKeysV1 = []string{
	"version", "kind", "status", "actionRef", "effectId", "tradeId",
	"planSha256", "componentSha256", "qtyRaw", "priceRaw", "decisionUnix", "nativeTxID",
}

// StockMixedManualPrivateExecuteRequestV1 mirrors the Backend wire request.
// It carries only immutable raw proof/approval bytes, never credentials or SQL.
type StockMixedManualPrivateExecuteRequestV1 struct {
	Version  int                   `json:"version"`
	Raw      StockMixedIntakeRawV1 `json:"raw"`
	Approval StockMixedSignedRawV1 `json:"approval"`
}

// StockMixedManualPrivateReceiptV1 mirrors the exact 12-field committed native
// receipt ABI (note capital ID in nativeTxID).
type StockMixedManualPrivateReceiptV1 struct {
	Version         int    `json:"version"`
	Kind            string `json:"kind"`
	Status          string `json:"status"`
	ActionRef       string `json:"actionRef"`
	EffectID        string `json:"effectId"`
	TradeID         string `json:"tradeId"`
	PlanSHA256      string `json:"planSha256"`
	ComponentSHA256 string `json:"componentSha256"`
	QtyRaw          int64  `json:"qtyRaw"`
	PriceRaw        int64  `json:"priceRaw"`
	DecisionUnix    int64  `json:"decisionUnix"`
	NativeTxID      string `json:"nativeTxID"`
}

// StockMixedManualClientConfigV1 holds externally admitted, separate protected
// transport pins for the fixed private execution endpoint.
type StockMixedManualClientConfigV1 struct {
	TLS                                                         Config
	Preadmission                                                StockMixedPreadmissionPinsV1
	ServerSPKISHA256, WriterCertificateSHA256, WriterSPKISHA256 string
	ReaderClientURI, ReaderCertificateSHA256, ReaderSPKISHA256  string
}

func (StockMixedManualClientConfigV1) String() string {
	return "private fixed stock mixed manual execution client configuration"
}
func (c StockMixedManualClientConfigV1) GoString() string           { return c.String() }
func (StockMixedManualClientConfigV1) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

// StockMixedManualClientV1 provides instance-local single-attempt protection
// for one fixed manual Stock Mixed execution. It does NOT claim durable
// cross-process or crash-restart idempotency.
type StockMixedManualClientV1 struct {
	mu                                     sync.Mutex
	closed                                 bool
	attempted                              bool
	dispatchStarted, attemptFinished       bool
	expected                               StockMixedPreadmissionNativeV1
	returnedReceiptSHA                     string
	attemptProofRoster, attemptPublication string
	origin, walletURI, writerURI           string
	attemptAction                          string
	attemptEffect                          string
	attemptTrade                           string
	attemptObservation                     string
	attemptPlan                            string
	attemptRelease                         string
	attemptEpoch                           int64
	attemptSymbol                          string
	attemptPriorDigests                    [9][3]string
	writerCertSHA256                       string
	writerSPKISHA256                       string
	readerClientURI                        string
	readerCertSHA256                       string
	readerSPKISHA256                       string
	serverSPKISHA256                       string
	target                                 string
	http                                   *http.Client
	pins                                   StockMixedPreadmissionPinsV1
	clock                                  func() int64
}

func (*StockMixedManualClientV1) String() string {
	return "private fixed stock mixed manual execution client"
}
func (c *StockMixedManualClientV1) GoString() string { return c.String() }

// NewStockMixedManualClientV1 constructs an optional, unmounted mTLS 1.3 client
// with a dedicated HTTP/1.1 non-keepalive transport to eliminate reused-connection
// automatic retries.
func NewStockMixedManualClientV1(config StockMixedManualClientConfigV1) (*StockMixedManualClientV1, error) {
	now := time.Now().UTC().Unix()
	p, ok := ownStockMixedCurrentPinsV1(config.Preadmission, now)
	if !ok {
		return nil, ErrAuthority
	}
	if !stockMixedManualBoundTLSV1(config.TLS) {
		return nil, ErrAuthority
	}
	config.TLS.WriterCertPEM = bytes.Clone(config.TLS.WriterCertPEM)
	config.TLS.WriterKeyPEM = bytes.Clone(config.TLS.WriterKeyPEM)
	config.TLS.ServerCAPEM = bytes.Clone(config.TLS.ServerCAPEM)

	raw, ok := strings.CutPrefix(config.TLS.Origin, "https://")
	ap, err := netip.ParseAddrPort(raw)
	if !ok || err != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 ||
		(!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) ||
		config.TLS.ServerName != ap.Addr().String() ||
		config.TLS.Symbol != p.Intake.Book.Head.Symbol ||
		config.TLS.Writer != p.Intake.Book.Head.WriterID ||
		!validIdentityURI(config.ReaderClientURI) ||
		config.ReaderClientURI == config.TLS.WriterURI ||
		config.ReaderClientURI == config.TLS.WalletURI ||
		!ownerModeDigestsV3(config.ServerSPKISHA256, config.WriterCertificateSHA256, config.WriterSPKISHA256, config.ReaderCertificateSHA256, config.ReaderSPKISHA256) ||
		config.WriterCertificateSHA256 == config.ReaderCertificateSHA256 ||
		config.WriterSPKISHA256 == config.ReaderSPKISHA256 ||
		config.ServerSPKISHA256 == config.WriterSPKISHA256 ||
		config.ServerSPKISHA256 == config.ReaderSPKISHA256 {
		return nil, ErrAuthority
	}
	leaf, err := tls.X509KeyPair(config.TLS.WriterCertPEM, config.TLS.WriterKeyPEM)
	if err != nil || leaf.Leaf == nil || !exactIdentity(leaf.Leaf, config.TLS.WriterURI) ||
		ownerModeDigestV3(leaf.Leaf.Raw) != config.WriterCertificateSHA256 ||
		ownerModeDigestV3(leaf.Leaf.RawSubjectPublicKeyInfo) != config.WriterSPKISHA256 {
		return nil, ErrAuthority
	}
	proofSPKIs, ok := stockMixedCurrentProofSPKIsV1(p)
	if !ok || proofSPKIs[config.WriterSPKISHA256] || proofSPKIs[config.ReaderSPKISHA256] || proofSPKIs[config.ServerSPKISHA256] {
		return nil, ErrAuthority
	}
	target, h, err := privateAuthorityTransportWithPin(config.TLS, StockMixedManualPrivatePathV1, config.ServerSPKISHA256)
	if err != nil {
		return nil, err
	}
	tr, ok := h.Transport.(*http.Transport)
	if !ok {
		return nil, ErrAuthority
	}
	prev := tr.TLSClientConfig.VerifyConnection
	writerCert, readerCert := config.WriterCertificateSHA256, config.ReaderCertificateSHA256
	tr.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.Version != tls.VersionTLS13 || prev == nil || prev(cs) != nil || len(cs.PeerCertificates) == 0 {
			return ErrAuthority
		}
		peer := cs.PeerCertificates[0]
		d := ownerModeDigestV3(peer.Raw)
		if d == writerCert || d == readerCert || proofSPKIs[ownerModeDigestV3(peer.RawSubjectPublicKeyInfo)] {
			return ErrAuthority
		}
		return nil
	}
	// Eliminate reused-connection retry path and enforce HTTP/1.1.
	tr.DisableKeepAlives = true
	tr.ForceAttemptHTTP2 = false
	tr.ResponseHeaderTimeout = 13 * time.Second
	h.Timeout = 15 * time.Second
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &StockMixedManualClientV1{
		origin: config.TLS.Origin, walletURI: config.TLS.WalletURI, writerURI: config.TLS.WriterURI,
		writerCertSHA256: config.WriterCertificateSHA256,
		writerSPKISHA256: config.WriterSPKISHA256,
		readerClientURI:  config.ReaderClientURI,
		readerCertSHA256: config.ReaderCertificateSHA256,
		readerSPKISHA256: config.ReaderSPKISHA256,
		serverSPKISHA256: config.ServerSPKISHA256,
		target:           target,
		http:             h,
		pins:             p,
		clock:            func() int64 { return time.Now().UTC().Unix() },
	}, nil
}

func (c *StockMixedManualClientV1) Close() {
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

func stockMixedManualHex64V1(s string) bool {
	if len(s) != 64 {
		return false
	}
	nonzero := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return false
		}
		if ch != '0' {
			nonzero = true
		}
	}
	return nonzero
}

func stockMixedManualValidXIDV1(xid string) bool {
	if !stockMixedManualXIDPatternV1.MatchString(xid) {
		return false
	}
	v, err := strconv.ParseUint(xid, 10, 64)
	return err == nil && v >= 3
}

const stockMixedManualRequestFramingV1 = 985

func stockMixedManualSignedBoundsV1(d StockMixedSignedRawV1, maxLen int) bool {
	return len(d.Original) >= 1 && len(d.Original) <= maxLen && len(d.Signature) == 64
}

// Bound the aggregate canonical byte framing before proof copying or marshaling.
func stockMixedManualRequestBoundsV1(raw StockMixedIntakeRawV1, approval StockMixedSignedRawV1) bool {
	if len(raw.Observation) < 1 || len(raw.Observation) > 16384 || len(raw.Inventory) < 1 || len(raw.Inventory) > 8192 || len(raw.Scopes) != 9 {
		return false
	}
	size := stockMixedManualRequestFramingV1 + base64.StdEncoding.EncodedLen(len(raw.Observation)) + base64.StdEncoding.EncodedLen(len(raw.Inventory))
	for i, doc := range []StockMixedSignedRawV1{raw.Close, raw.Absence, raw.Maker, raw.Pool, raw.Publication, raw.Plan, approval} {
		maxLen := 8192
		if i == 5 {
			maxLen = 16384
		}
		if !stockMixedManualSignedBoundsV1(doc, maxLen) {
			return false
		}
		size += base64.StdEncoding.EncodedLen(len(doc.Original)) + base64.StdEncoding.EncodedLen(len(doc.Signature))
	}
	for _, scope := range raw.Scopes {
		if len(scope.ReaderOriginal) < 1 || len(scope.ReaderOriginal) > 4<<20 || len(scope.CheckpointOriginal) < 1 || len(scope.CheckpointOriginal) > 8192 || len(scope.CheckpointSignature) != 64 {
			return false
		}
		size += base64.StdEncoding.EncodedLen(len(scope.ReaderOriginal)) + base64.StdEncoding.EncodedLen(len(scope.CheckpointOriginal)) + base64.StdEncoding.EncodedLen(len(scope.CheckpointSignature))
	}
	if size > StockMixedManualPrivateMaxRequestV1 {
		return false
	}
	return true
}

func stockMixedManualExactObjectV1(data []byte, required []string) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, false
	}
	allowed := make(map[string]bool, len(required))
	for _, k := range required {
		allowed[k] = true
	}
	out := make(map[string]json.RawMessage, len(required))
	for dec.More() {
		start := dec.InputOffset()
		kt, err := dec.Token()
		if err != nil {
			return nil, false
		}
		k, ok := kt.(string)
		if !ok || !allowed[k] {
			return nil, false
		}
		key := bytes.TrimSpace(data[start:dec.InputOffset()])
		if len(key) > 0 && key[0] == ',' {
			key = bytes.TrimSpace(key[1:])
		}
		if !bytes.Equal(key, []byte(strconv.Quote(k))) {
			return nil, false
		}
		if _, dup := out[k]; dup {
			return nil, false
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, false
		}
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) || len(bytes.TrimSpace(v)) == 0 {
			return nil, false
		}
		out[k] = v
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	if len(out) != len(required) {
		return nil, false
	}
	return out, true
}

// VerifyStockMixedManualPrivateReceiptV1 independently verifies raw committed
// receipt bytes order-independently against the exact 12-field native ABI
// (including nativeTxID >= 3), positive qty/price, nonzero lowercase digests,
// and now < approval.ExpiresUnix.
func VerifyStockMixedManualPrivateReceiptV1(raw []byte, expected StockMixedPreadmissionNativeV1, now int64) (StockMixedManualPrivateReceiptV1, bool) {
	if now <= 0 || len(raw) < 1 || len(raw) > StockMixedManualPrivateMaxResponseV1 {
		return StockMixedManualPrivateReceiptV1{}, false
	}
	fields, ok := stockMixedManualExactObjectV1(raw, stockMixedReceiptExactKeysV1)
	if !ok {
		return StockMixedManualPrivateReceiptV1{}, false
	}
	var r StockMixedManualPrivateReceiptV1
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return StockMixedManualPrivateReceiptV1{}, false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return StockMixedManualPrivateReceiptV1{}, false
	}
	// Native SQL JSONB key ordering and inter-field whitespace are
	// accepted, but each typed scalar and literal key remain canonical.
	canonical, e := json.Marshal(r)
	if e != nil {
		return StockMixedManualPrivateReceiptV1{}, false
	}
	wantFields, ok := stockMixedManualExactObjectV1(canonical, stockMixedReceiptExactKeysV1)
	if !ok {
		return StockMixedManualPrivateReceiptV1{}, false
	}
	for k, v := range fields {
		if !bytes.Equal(bytes.TrimSpace(v), wantFields[k]) {
			return StockMixedManualPrivateReceiptV1{}, false
		}
	}
	in, a := expected.Intake, expected.Approval
	var obs StockMixedBookObservationV1
	var plan StockMixedExecutionPlanV1
	var approval StockMixedPreadmissionApprovalV1
	if !ownerModeDecodeV3(in.ObservationOriginal, &obs, 16384) || !ownerModeDecodeV3(in.PlanOriginal, &plan, 16384) ||
		!ownerModeDecodeV3(expected.ApprovalRaw.Original, &approval, 8192) || approval != a || len(expected.ApprovalRaw.Signature) != 64 ||
		a.Version != 1 || a.Kind != StockMixedPreadmissionKindV1 || a.Role != StockMixedPreadmissionRoleV1 ||
		!ownerModeIDsV3(a.ApprovalRef, a.SignerRef, in.ActionRef, in.EffectID, in.TradeID) ||
		a.ActionRef != in.ActionRef || a.EffectID != in.EffectID || a.TradeID != in.TradeID || a.Head != in.Head ||
		a.ObservedUnix <= 0 || now < a.ObservedUnix || now >= a.ExpiresUnix || a.ExpiresUnix != in.ApprovedUntilUnix ||
		obs.Version != 1 || obs.Kind != StockMixedBookObservationKindV1 || obs.ActionRef != in.ActionRef || obs.EffectID != in.EffectID || obs.Head != in.Head ||
		obs.ObservedUnix <= 0 || a.ObservedUnix < obs.ObservedUnix || a.ExpiresUnix > obs.ExpiresUnix ||
		plan.Version != 1 || plan.Kind != StockMixedExecutionPlanKindV1 || plan.ActionRef != in.ActionRef || plan.EffectID != in.EffectID || plan.TradeID != in.TradeID || plan.Head != in.Head ||
		a.ObservedUnix < plan.ObservedUnix || a.ExpiresUnix > plan.ExpiresUnix ||
		len(in.ProofRosterOriginal) < 1 || len(in.ProofRosterOriginal) > 8192 ||
		a.ObservationSHA256 != ownerModeDigestV3(in.ObservationOriginal) || a.PlanSHA256 != ownerModeDigestV3(in.PlanOriginal) || a.ProofRosterSHA256 != ownerModeDigestV3(in.ProofRosterOriginal) {
		return StockMixedManualPrivateReceiptV1{}, false
	}
	planDigest := sha256.Sum256(in.PlanOriginal)
	planSHA := hex.EncodeToString(planDigest[:])
	if r.Version != 1 || r.Kind != StockMixedManualReceiptKindV1 || r.Status != StockMixedManualReceiptStatusCommittedV1 ||
		r.ActionRef != in.ActionRef || r.EffectID != in.EffectID || r.TradeID != in.TradeID || !stockMixedManualHex64V1(r.PlanSHA256) || r.PlanSHA256 != planSHA ||
		!stockMixedManualHex64V1(r.ComponentSHA256) || obs.QtyRaw <= 0 || obs.PriceRaw <= 0 || r.QtyRaw != obs.QtyRaw || r.PriceRaw != obs.PriceRaw ||
		!stockMixedManualValidXIDV1(r.NativeTxID) || r.DecisionUnix < a.ObservedUnix || r.DecisionUnix > now || r.DecisionUnix >= a.ExpiresUnix {
		return StockMixedManualPrivateReceiptV1{}, false
	}
	return r, true
}

// ExecutePrepared independently re-verifies preadmission against c.pins using
// exact prepared originals before consuming the single-attempt guard or sending.
// Never sets Idempotency-Key / X-Idempotency-Key / replayable GetBody.
func (c *StockMixedManualClientV1) ExecutePrepared(ctx context.Context, prepared StockMixedPreparedCurrentV1) (StockMixedManualPrivateReceiptV1, []byte, error) {
	var zero StockMixedManualPrivateReceiptV1
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil {
		return zero, nil, ErrAuthority
	}
	now := c.clock()
	if !stockMixedManualRequestBoundsV1(prepared.original, prepared.approval) {
		return zero, nil, ErrAuthority
	}
	raw, approval, ok := prepared.Originals(now)
	if !ok || !stockMixedManualRequestBoundsV1(raw, approval) {
		return zero, nil, ErrAuthority
	}
	// Independently re-verify preadmission against the client's own c.pins
	// BEFORE consuming the attempt or touching transport.
	reverified, err := VerifyStockMixedPreadmissionV1(c.pins, raw, approval, now)
	if err != nil {
		return zero, nil, ErrAuthority
	}
	expected, ok := reverified.NativeAdmission(now)
	if !ok || now >= expected.Approval.ExpiresUnix {
		return zero, nil, ErrAuthority
	}
	body, err := json.Marshal(StockMixedManualPrivateExecuteRequestV1{
		Version:  1,
		Raw:      raw,
		Approval: approval,
	})
	if err != nil || len(body) < 1 || len(body) > StockMixedManualPrivateMaxRequestV1 {
		return zero, nil, ErrAuthority
	}
	obsSum := sha256.Sum256(raw.Observation)
	planSum := sha256.Sum256(raw.Plan.Original)
	var priorDigests [9][3]string
	for i, r := range raw.Scopes {
		priorDigests[i] = stockMixedManualScopeDigestsV1(r)
	}
	c.mu.Lock()
	if c.closed || c.http == nil || c.attempted {
		c.mu.Unlock()
		return zero, nil, ErrAuthority
	}
	c.attempted = true
	c.attemptAction = expected.Intake.ActionRef
	c.attemptEffect = expected.Intake.EffectID
	c.attemptTrade = expected.Intake.TradeID
	c.attemptObservation = hex.EncodeToString(obsSum[:])
	c.attemptPlan = hex.EncodeToString(planSum[:])
	c.attemptRelease = expected.Intake.Head.ReleaseRef
	c.attemptEpoch = expected.Intake.Head.ReleaseEpoch
	c.attemptSymbol = expected.Intake.Head.Symbol
	c.attemptPriorDigests = priorDigests
	c.expected = expected
	c.attemptProofRoster = ownerModeDigestV3(expected.Intake.ProofRosterOriginal)
	c.attemptPublication = ownerModeDigestV3(raw.Publication.Original)
	target, client := c.target, c.http
	c.mu.Unlock()

	// Bound deadline by signed expiry and recheck clock/context immediately before send.
	bound, done := context.WithTimeout(ctx, 14*time.Second)
	defer done()
	checked, end := context.WithDeadline(bound, time.Unix(expected.Approval.ExpiresUnix, 0))
	defer end()
	if checked.Err() != nil || c.clock() >= expected.Approval.ExpiresUnix {
		return zero, nil, ErrAuthority
	}
	req, err := http.NewRequestWithContext(checked, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return zero, nil, ErrAuthority
	}
	req.GetBody = nil // strict no redirect, fallback, retry, or resend.
	req.Header.Set("Content-Type", "application/json")
	req.Header.Del("Idempotency-Key")
	req.Header.Del("X-Idempotency-Key")
	c.mu.Lock()
	if c.closed || checked.Err() != nil || c.clock() >= expected.Approval.ExpiresUnix {
		c.mu.Unlock()
		return zero, nil, ErrAuthority
	}
	c.dispatchStarted = true
	c.mu.Unlock()
	defer func() { c.mu.Lock(); c.attemptFinished = true; c.mu.Unlock() }()
	res, err := client.Do(req)
	if err != nil {
		return zero, nil, ErrUnknown
	}
	defer res.Body.Close()
	mt, params, me := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 ||
		len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 ||
		res.ContentLength > StockMixedManualPrivateMaxResponseV1 {
		return zero, nil, ErrUnknown
	}
	respRaw, err := io.ReadAll(io.LimitReader(res.Body, StockMixedManualPrivateMaxResponseV1+1))
	if err != nil || checked.Err() != nil || len(respRaw) < 1 || len(respRaw) > StockMixedManualPrivateMaxResponseV1 {
		return zero, nil, ErrUnknown
	}
	receipt, ok := VerifyStockMixedManualPrivateReceiptV1(respRaw, expected, c.clock())
	if !ok {
		return zero, nil, ErrUnknown
	}
	c.mu.Lock()
	c.returnedReceiptSHA = ownerModeDigestV3(respRaw)
	c.mu.Unlock()
	return receipt, bytes.Clone(respRaw), nil
}

// The separately configured read-only transport is deliberately opaque: an
// arbitrary existing reader pointer cannot prove which actual TLS identity was
// validated by its constructor. No trust parameter comes from the response.
type StockMixedManualRecoveryReaderV1 struct {
	reader                                                                                              *StockMixedOriginalClientV1
	origin, walletURI, writerURI, readerURI, writerCert, writerSPKI, readerCert, readerSPKI, serverSPKI string
}

func (*StockMixedManualRecoveryReaderV1) String() string {
	return "private separately authorized stock mixed recovery reader"
}
func (r *StockMixedManualRecoveryReaderV1) GoString() string           { return r.String() }
func (*StockMixedManualRecoveryReaderV1) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }
func (r *StockMixedManualRecoveryReaderV1) Close() {
	if r != nil && r.reader != nil {
		r.reader.Close()
	}
}
func stockMixedManualBoundTLSV1(c Config) bool {
	for _, b := range [][]byte{c.WriterCertPEM, c.WriterKeyPEM, c.ServerCAPEM} {
		if len(b) < 1 || len(b) > 1<<20 {
			return false
		}
	}
	return true
}
func NewStockMixedManualRecoveryReaderV1(cfg StockMixedOriginalClientConfigV1) (*StockMixedManualRecoveryReaderV1, error) {
	if !stockMixedManualBoundTLSV1(cfg.TLS) {
		return nil, ErrAuthority
	}
	cfg.TLS.WriterCertPEM = bytes.Clone(cfg.TLS.WriterCertPEM)
	cfg.TLS.WriterKeyPEM = bytes.Clone(cfg.TLS.WriterKeyPEM)
	cfg.TLS.ServerCAPEM = bytes.Clone(cfg.TLS.ServerCAPEM)
	r, e := NewStockMixedOriginalClientV1(cfg)
	if e != nil {
		return nil, e
	}
	return &StockMixedManualRecoveryReaderV1{reader: r, origin: cfg.TLS.Origin, walletURI: cfg.TLS.WalletURI, writerURI: cfg.NativeWriterURI, readerURI: cfg.TLS.WriterURI, writerCert: cfg.NativeWriterCertificateSHA256, writerSPKI: cfg.NativeWriterSPKISHA256, readerCert: cfg.ReaderCertificateSHA256, readerSPKI: cfg.ReaderSPKISHA256, serverSPKI: cfg.ServerSPKISHA256}, nil
}
func stockMixedManualScopeDigestsV1(r StockMixedScopeRawV1) [3]string {
	return [3]string{ownerModeDigestV3(r.ReaderOriginal), ownerModeDigestV3(r.CheckpointOriginal), ownerModeDigestV3(r.CheckpointSignature)}
}

// RecoverOriginal binds the separately admitted historian to the exact past
// dispatched operation and all historical proof bytes before any read. The
// independently signed current head may have advanced. Recovery is read-only;
// it never retries execution and a missing original never proves absence.
func (c *StockMixedManualClientV1) RecoverOriginal(ctx context.Context, bound *StockMixedManualRecoveryReaderV1) (VerifiedStockMixedOriginalV1, error) {
	var zero VerifiedStockMixedOriginalV1
	if c == nil || c.clock == nil || bound == nil || bound.reader == nil || ctx == nil || ctx.Err() != nil {
		return zero, ErrAuthority
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	r := bound.reader
	a := r.approval
	if c.closed || !c.dispatchStarted || !c.attemptFinished ||
		bound.origin != c.origin || bound.walletURI != c.walletURI || bound.writerURI != c.writerURI || bound.readerURI != c.readerClientURI ||
		bound.writerCert != c.writerCertSHA256 || bound.writerSPKI != c.writerSPKISHA256 || bound.readerCert != c.readerCertSHA256 || bound.readerSPKI != c.readerSPKISHA256 || bound.serverSPKI != c.serverSPKISHA256 ||
		a.ActionRef != c.attemptAction || a.EffectID != c.attemptEffect || a.ObservationSHA != c.attemptObservation || a.PlanSHA != c.attemptPlan || a.ExecutionProofRosterSHA != c.attemptProofRoster || a.MixedPublicationSHA != c.attemptPublication ||
		a.CurrentHead.ReleaseRef != c.attemptRelease || a.CurrentHead.ReleaseEpoch != c.attemptEpoch || a.CurrentHead.Symbol != c.attemptSymbol ||
		a.ReaderRole != StockMixedPublicationReaderRoleV1 || c.clock() >= a.ApprovedUntilUnix || !reflect.DeepEqual(r.pins.Intake, c.pins.Intake) || len(r.retained) != 9 ||
		stockMixedProofAliasV1(stockMixedProofIdentityForV1(c.pins.Approver), stockMixedProofIdentityForV1(r.pins.Reviewer)) ||
		stockMixedProofAliasV1(stockMixedProofIdentityForV1(c.pins.Approver), stockMixedProofIdentityV1{r.pins.Current.CheckpointSignerRef, ownerModeDigestV3(r.pins.Current.CheckpointSigner)}) ||
		(c.returnedReceiptSHA != "" && a.ReceiptSHA != c.returnedReceiptSHA) {
		return zero, ErrAuthority
	}
	for i, prior := range r.retained {
		if stockMixedManualScopeDigestsV1(prior) != c.attemptPriorDigests[i] {
			return zero, ErrAuthority
		}
	}
	result, e := r.ReadAndVerifyOriginal(ctx)
	if e != nil {
		return zero, e
	}
	b, ok := result.OriginalReceipt(c.clock())
	var receipt StockMixedManualPrivateReceiptV1
	if !ok || json.Unmarshal(b, &receipt) != nil || receipt.TradeID != c.attemptTrade {
		return zero, ErrUnknown
	}
	// The old execution proof is checked at the actual recovered native
	// receipt decision, not the now-current reader head or present time.
	if _, ok = VerifyStockMixedManualPrivateReceiptV1(b, c.expected, receipt.DecisionUnix); !ok {
		return zero, ErrUnknown
	}
	return result, nil
}
