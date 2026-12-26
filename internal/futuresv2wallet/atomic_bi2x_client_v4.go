package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Dedicated BI2X-only protected role. Never use the stock V3 client or
// stock collateral/lease. Actual independent custody of all distinct
// role pins and protected native source remain external prerequisites.
type AtomicBI2XV4ClientConfig struct {
	TLS                                                                                                     Config
	ServerSPKISHA256, ReleaseRef                                                                            string
	ReleaseEpoch                                                                                            int64
	CheckpointSignerRef, RecoverySignerRef, MarkSignerRef, ReaderIssuerRef, MarkHostRef, ReaderPolicySHA256 string
	CheckpointSigner, RecoverySigner, MarkSigner, ReaderIssuer                                              ed25519.PublicKey
}

func (AtomicBI2XV4ClientConfig) String() string {
	return "private dedicated BI2X V4 transport configuration"
}
func (p AtomicBI2XV4ClientConfig) GoString() string           { return p.String() }
func (AtomicBI2XV4ClientConfig) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type AtomicBI2XV4Client struct {
	base, writer, release                                                        string
	releaseEpoch                                                                 int64
	checkpointRef, recoveryRef, markRef, readerIssuerRef, markHost, readerPolicy string
	checkpointKey, recoveryKey, markKey, readerIssuerKey                         ed25519.PublicKey
	http                                                                         *http.Client
}

func (c *AtomicBI2XV4Client) MatchesBinding(symbol, writer, release string, epoch int64) bool {
	return c != nil && c.http != nil && symbol == bi2xAtomicSymbol && c.writer == writer && c.release == release && c.releaseEpoch == epoch
}

// MatchesZeroAttemptPins binds the local file's immutable historical
// authority to this actual dedicated protected client. Never a grant or
// network operation. The journal owner must also check the preparation,
// policy and owner roster independently at the actual dispatcher.
func (c *AtomicBI2XV4Client) MatchesZeroAttemptPins(p BI2XZeroAttemptPinsV4) bool {
	return c.MatchesBinding(p.Prestate.Symbol, p.Prestate.WriterID, p.Prestate.ReleaseRef, p.Prestate.ReleaseEpoch) &&
		p.Prestate.Version == 4 && p.Prestate.Lane == BI2XAtomicCustodyLaneV1 &&
		p.Prestate.CheckpointSignerRef == c.checkpointRef && bytes.Equal(p.Prestate.CheckpointSigner, c.checkpointKey) &&
		p.Recovery.Ref == c.recoveryRef && bytes.Equal(p.Recovery.Key, c.recoveryKey) &&
		p.Mark.Ref == c.markRef && bytes.Equal(p.Mark.Key, c.markKey) &&
		p.ReaderIssuer.Ref == c.readerIssuerRef && bytes.Equal(p.ReaderIssuer.Key, c.readerIssuerKey) &&
		p.MarkHostRef == c.markHost && p.ReaderPolicySHA256 == c.readerPolicy
}
func (c *AtomicBI2XV4Client) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func NewAtomicBI2XV4Client(p AtomicBI2XV4ClientConfig) (*AtomicBI2XV4Client, error) {
	return newAtomicBI2XV4ScopedClient(p, AtomicBI2XV4OpenPath)
}
func newAtomicBI2XV4ScopedClient(p AtomicBI2XV4ClientConfig, path string) (*AtomicBI2XV4Client, error) {
	if path != AtomicBI2XV4OpenPath && path != AtomicBI2XV4ExitPath {
		return nil, ErrAuthority
	}
	keys := []ed25519.PublicKey{p.CheckpointSigner, p.RecoverySigner, p.MarkSigner, p.ReaderIssuer}
	refs := []string{p.CheckpointSignerRef, p.RecoverySignerRef, p.MarkSignerRef, p.ReaderIssuerRef}
	for j := range keys {
		if len(keys[j]) != ed25519.PublicKeySize {
			return nil, ErrAuthority
		}
		keys[j] = bytes.Clone(keys[j])
	}
	seenRef, seenKey := map[string]bool{}, map[string]bool{}
	for j, k := range keys {
		if !ownerModeIDsV3(refs[j]) || bytes.Equal(k, make([]byte, ed25519.PublicKeySize)) || seenRef[refs[j]] || seenKey[string(k)] {
			return nil, ErrAuthority
		}
		seenRef[refs[j]] = true
		seenKey[string(k)] = true
	}
	raw, ok := strings.CutPrefix(p.TLS.Origin, "https://")
	ap, e := netip.ParseAddrPort(raw)
	if !ok || e != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || p.TLS.ServerName != ap.Addr().String() || p.TLS.Symbol != bi2xAtomicSymbol || !writerID.MatchString(p.TLS.Writer) || !ownerModeIDsV3(p.ReleaseRef, p.MarkHostRef) || p.ReleaseEpoch < 1 || !ownerModeDigestsV3(p.ServerSPKISHA256, p.ReaderPolicySHA256) {
		return nil, ErrAuthority
	}
	target, h, e := privateAuthorityTransportWithPin(p.TLS, path, p.ServerSPKISHA256)
	if e != nil {
		return nil, e
	}
	base, ok := strings.CutSuffix(target, path)
	if !ok {
		h.CloseIdleConnections()
		return nil, ErrAuthority
	}
	return &AtomicBI2XV4Client{base: base, writer: p.TLS.Writer, release: p.ReleaseRef, releaseEpoch: p.ReleaseEpoch, checkpointRef: refs[0], recoveryRef: refs[1], markRef: refs[2], readerIssuerRef: refs[3], markHost: p.MarkHostRef, readerPolicy: p.ReaderPolicySHA256, checkpointKey: keys[0], recoveryKey: keys[1], markKey: keys[2], readerIssuerKey: keys[3], http: h}, nil
}
func (c *AtomicBI2XV4Client) bound(l BI2XAtomicRecoveryLeaseV1) bool {
	return c != nil && c.http != nil && l.Matches(bi2xAtomicSymbol, c.writer, l.epoch)
}
func (c *AtomicBI2XV4Client) checkpoint(l BI2XAtomicRecoveryLeaseV1, raw, sig []byte, now int64) (AtomicBI2XV4TransportCheckpoint, BI2XAtomicRecoveryPinV1, error) {
	var cm AtomicBI2XV4TransportCheckpoint
	var zero BI2XAtomicRecoveryPinV1
	if !c.bound(l) || now < 1 || len(c.checkpointKey) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize || !ownerModeDecodeV3(raw, &cm, 8192) || !ed25519.Verify(c.checkpointKey, append([]byte(BI2XAtomicCheckpointDomainV1), raw...), sig) || cm.Version != 4 || cm.CustodyLane != BI2XAtomicCustodyLaneV1 || cm.ReleaseRef != c.release || cm.ReleaseEpoch != c.releaseEpoch || cm.Symbol != bi2xAtomicSymbol || cm.WriterID != c.writer || cm.WriterGeneration != l.epoch || !ownerModeIDsV3(cm.CheckpointRef) || cm.SourceSequence < 1 || cm.BookSequence < 1 || !ownerModeDigestsV3(cm.SourceSHA256, cm.BookSHA256) || cm.ObservedUnix < 1 || cm.ObservedUnix > now || cm.ExpiresUnix <= now || cm.ExpiresUnix <= cm.ObservedUnix {
		return cm, zero, ErrAuthority
	}
	pin := BI2XAtomicRecoveryPinV1{OwnerModeRecoveryPinV3: OwnerModeRecoveryPinV3{ReleaseRef: c.release, Symbol: bi2xAtomicSymbol, WriterID: c.writer, CurrentCheckpointRef: cm.CheckpointRef, ReleaseEpoch: c.releaseEpoch, WriterGeneration: l.epoch, CurrentSourceSequence: cm.SourceSequence, CurrentBookSequence: cm.BookSequence, CurrentSourceSHA256: cm.SourceSHA256, CurrentBookSHA256: cm.BookSHA256, LeaseSHA256: ownerModeDigestV3([]byte(l.token)), RecoverySignerRef: c.recoveryRef, CheckpointSignerRef: c.checkpointRef, CheckpointSignerSHA256: ownerModeDigestV3(c.checkpointKey), RecoverySigner: bytes.Clone(c.recoveryKey), ExpiresUnix: cm.ExpiresUnix}, OriginalMarkSignerRef: c.markRef, OriginalMarkHostRef: c.markHost, OriginalReaderPolicySHA256: c.readerPolicy, OriginalMarkSigner: bytes.Clone(c.markKey)}
	if !bi2xAtomicRecoveryPinValidV1(pin) {
		return cm, zero, ErrAuthority
	}
	return cm, pin, nil
}

// Exact already-verified original standing reader lease bytes: preserve its
// outer permitted whitespace exactly. No reread/reconstruction or private
// key. The actual native role verifies this signature and original lease
// digest against its independently admitted current mark row again.
type bi2xV4TransportReaderClaims struct {
	Version         int    `json:"version"`
	Role            string `json:"role"`
	HostRef         string `json:"hostRef"`
	ReleaseRef      string `json:"releaseRef"`
	PolicySHA256    string `json:"policySha256"`
	Generation      uint64 `json:"generation"`
	NotBeforeUnixMS int64  `json:"notBeforeUnixMs"`
	ExpiresUnixMS   int64  `json:"expiresUnixMs"`
	Status          string `json:"status"`
}
type bi2xV4TransportReaderEnvelope struct {
	Claims    []byte `json:"claims"`
	Signature []byte `json:"signature"`
}

func (c *AtomicBI2XV4Client) validOriginalReaderLease(raw []byte, m BI2XAtomicNativeMarkV1) bool {
	return verifyBI2XV4StandingReaderLeaseV1(raw, m, c.readerIssuerKey)
}
func verifyBI2XV4StandingReaderLeaseV1(raw []byte, m BI2XAtomicNativeMarkV1, key ed25519.PublicKey) bool {
	var env bi2xV4TransportReaderEnvelope
	var claims bi2xV4TransportReaderClaims
	if len(raw) == 0 || len(raw) > 8192 || !ownerModeDecodeV3(bytes.TrimSpace(raw), &env, 8192) || len(env.Signature) != ed25519.SignatureSize || !ownerModeDecodeV3(env.Claims, &claims, 8192) || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, append([]byte("BITDX_BI2X_STANDING_MARK_LEASE_V1\n"), env.Claims...), env.Signature) {
		return false
	}
	return claims.Version == 1 && claims.Role == "BI2X_MARK_READER" && claims.Status == "active" && claims.HostRef == m.HostRef && claims.ReleaseRef == m.ReleaseRef && claims.PolicySHA256 == m.ReaderPolicySHA256 && claims.Generation == m.ReaderLeaseGeneration && claims.NotBeforeUnixMS == m.ReaderLeaseStartMillis && claims.ExpiresUnixMS == m.ReaderLeaseEndMillis && claims.NotBeforeUnixMS <= m.ReadAtMillis && claims.ExpiresUnixMS > m.ReadAtMillis
}
func (c *AtomicBI2XV4Client) post(ctx context.Context, l BI2XAtomicRecoveryLeaseV1, path string, body []byte, reqMax, replyMax int) ([]byte, error) {
	return c.postScoped(ctx, l, path, body, reqMax, replyMax, false)
}
func (c *AtomicBI2XV4Client) postScoped(ctx context.Context, l BI2XAtomicRecoveryLeaseV1, path string, body []byte, reqMax, replyMax int, exit bool) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !c.bound(l) || len(body) == 0 || len(body) > reqMax {
		return nil, ErrAuthority
	}
	if exit {
		switch path {
		case AtomicBI2XV4ExitPath, AtomicBI2XV4ExitOriginalPath, AtomicBI2XV4ExitObservationPath:
		default:
			return nil, ErrAuthority
		}
	} else {
		switch path {
		case AtomicBI2XV4OpenPath, AtomicBI2XV4OpenOriginalPath, AtomicBI2XV4OpenObservationPath:
		default:
			return nil, ErrAuthority
		}
	}
	bounded, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	req, e := http.NewRequestWithContext(bounded, http.MethodPost, c.base+path, bytes.NewReader(body))
	if e != nil {
		return nil, ErrAuthority
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(WriterOwnerHeader, l.owner)
	req.Header.Set(WriterEpochHeader, strconv.FormatInt(l.epoch, 10))
	req.Header.Set(WriterTokenHeader, l.token)
	res, e := c.http.Do(req)
	if e != nil {
		return nil, ErrUnknown
	}
	defer res.Body.Close()
	mt, params, me := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > int64(replyMax) {
		return nil, ErrUnknown
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, int64(replyMax)+1))
	if e != nil || bounded.Err() != nil || len(raw) == 0 || len(raw) > replyMax || !json.Valid(raw) {
		return nil, ErrUnknown
	}
	return raw, nil
}

// Provisional original V4 output only. Unknown retains original outer plan
// identity; no automatic retry or replacement mark or Book mutation.
type AtomicBI2XV4SubmittedOriginal struct {
	planSHA string
	raw     []byte
}

func (v AtomicBI2XV4SubmittedOriginal) PlanSHA256() string { return v.planSHA }
func (v AtomicBI2XV4SubmittedOriginal) UnverifiedOriginal() ([]byte, bool) {
	if len(v.raw) == 0 {
		return nil, false
	}
	return bytes.Clone(v.raw), true
}
func (v AtomicBI2XV4SubmittedOriginal) matches(planSHA string, raw []byte) bool {
	return v.planSHA == planSHA && len(raw) > 0 && (len(v.raw) == 0 || bytes.Equal(v.raw, raw))
}

// The supplying engine must bind observation to its actual single protected
// standing reader's one-use capture. This structure/signature verification
// is not itself proof of observation provenance or native authorization.
type checkedBI2XV4OpenOriginal struct {
	body    []byte
	marked  BI2XAtomicPlanV1
	planSHA string
}

// CheckOpenOriginal validates the actual configured wallet checkpoint,
// independent mark and original reader-issuer envelope before an engine
// consumes its captured one-use observation. This is not a native permit,
// a signer, a network request or proof of a committed effect.
func (c *AtomicBI2XV4Client) CheckOpenOriginal(ctx context.Context, l BI2XAtomicRecoveryLeaseV1, r AtomicBI2XV4OpenRequest, observation BI2XStandingObservationV1) error {
	_, e := c.checkOpenOriginal(ctx, l, r, observation)
	return e
}
func (c *AtomicBI2XV4Client) checkOpenOriginal(ctx context.Context, l BI2XAtomicRecoveryLeaseV1, r AtomicBI2XV4OpenRequest, observation BI2XStandingObservationV1) (checkedBI2XV4OpenOriginal, error) {
	var zero checkedBI2XV4OpenOriginal
	if !c.bound(l) || ctx == nil || ctx.Err() != nil || r.Symbol != bi2xAtomicSymbol || len(r.Plan) == 0 || len(r.Plan) > ownerModeMaxPlanBytesV3 || len(r.OwnerSignature) != 64 || len(r.PolicySignature) != 64 || len(r.CheckpointManifest) == 0 || len(r.CheckpointManifest) > 8192 || len(r.CheckpointSignature) != 64 || len(r.ReaderLeaseBytes) == 0 || len(r.ReaderLeaseBytes) > 8192 || r.Makers == nil || len(r.Makers) > 64 {
		return zero, ErrAuthority
	}
	for _, m := range r.Makers {
		if len(m.Signature) != 64 || !ownerModeIDsV3(m.EffectID) {
			return zero, ErrAuthority
		}
	}
	body, e := json.Marshal(r)
	if e != nil || len(body) > 256<<10 {
		return zero, ErrAuthority
	}
	var q AtomicBI2XV4OpenRequest
	if !ownerModeDecodeV3(body, &q, 256<<10) {
		return zero, ErrAuthority
	}
	marked, e := DecodeBI2XAtomicPlanV1(q.Plan)
	p := marked.Plan
	now := time.Now()
	cm, _, ce := c.checkpoint(l, q.CheckpointManifest, q.CheckpointSignature, now.Unix())
	if e != nil || ce != nil || p.Intent.ReduceOnly || p.Intent.Symbol != bi2xAtomicSymbol || p.Intent.ReleaseRef != c.release || p.Intent.ReleaseEpoch != c.releaseEpoch || p.WriterID != c.writer || p.WriterGeneration != l.epoch || cm.ObservedUnix > p.ObservedUnix || cm.ExpiresUnix < p.ExpiresUnix || p.CheckpointRef != cm.CheckpointRef || p.CheckpointSequence != cm.SourceSequence || p.BookSequence != cm.BookSequence || p.SourceHeadSHA256 != cm.SourceSHA256 || p.BookHeadSHA256 != cm.BookSHA256 || len(q.Makers) != len(p.Fills) || VerifyBI2XAtomicMarkV1(marked, observation, c.markRef, c.markHost, c.readerPolicy, c.markKey, now) != nil || !c.validOriginalReaderLease(q.ReaderLeaseBytes, marked.Mark) {
		return zero, ErrAuthority
	}
	for j, m := range q.Makers {
		if m.EffectID != p.Fills[j].Effect.EffectID {
			return zero, ErrAuthority
		}
	}
	if ctx.Err() != nil {
		return zero, ErrAuthority
	}
	return checkedBI2XV4OpenOriginal{body, marked, ownerModeDigestV3(q.Plan)}, nil
}
func (c *AtomicBI2XV4Client) SubmitOpenOriginal(ctx context.Context, l BI2XAtomicRecoveryLeaseV1, r AtomicBI2XV4OpenRequest, observation BI2XStandingObservationV1) (AtomicBI2XV4SubmittedOriginal, error) {
	checked, e := c.checkOpenOriginal(ctx, l, r, observation)
	if e != nil {
		return AtomicBI2XV4SubmittedOriginal{}, e
	}
	body, marked := checked.body, checked.marked
	p := marked.Plan
	v := AtomicBI2XV4SubmittedOriginal{planSHA: checked.planSHA}

	expiry := time.Unix(p.ExpiresUnix, 0)
	markExpiry := time.UnixMilli(marked.Mark.ExpiresMillis)
	if markExpiry.Before(expiry) {
		expiry = markExpiry
	}
	bound, stop := context.WithDeadline(ctx, expiry)
	defer stop()
	raw, e := c.post(bound, l, AtomicBI2XV4OpenPath, body, 256<<10, 512<<10)
	if e != nil {
		return v, ErrUnknown
	}
	if _, e = DecodeBI2XAtomicOutcomeV1(raw, marked); e != nil {
		return v, ErrUnknown
	}
	v.raw = bytes.Clone(raw)
	return v, nil
}
func (c *AtomicBI2XV4Client) ReadOriginalBI2XOwnerMode(ctx context.Context, l BI2XAtomicRecoveryLeaseV1, digest string) ([]byte, error) {
	if !c.bound(l) || !ownerModeValidDigestV3(digest) {
		return nil, ErrAuthority
	}
	raw, e := json.Marshal(AtomicBI2XV4OriginalRequest{Symbol: bi2xAtomicSymbol, PlanSHA256: digest})
	if e != nil {
		return nil, ErrAuthority
	}
	return c.post(ctx, l, AtomicBI2XV4OpenOriginalPath, raw, 1024, 3<<20)
}

// Historical observation only: verify original signed mark under pinned
// original mark role, no fresh age/caller observation/lease reconstruction.
// Require separate current checkpoint and independently signed native read.
type AtomicBI2XV4ObservedOriginal struct {
	pin      BI2XAtomicRecoveryPinV1
	reply    AtomicBI2XV4SignedObservationReply
	planSHA  string
	original []byte
	expires  int64
}

func (v AtomicBI2XV4ObservedOriginal) Evidence() (BI2XAtomicRecoveryPinV1, AtomicBI2XV4SignedObservationReply, bool) {
	if len(v.original) == 0 || v.expires <= time.Now().Unix() || v.pin.ExpiresUnix <= time.Now().Unix() {
		return BI2XAtomicRecoveryPinV1{}, AtomicBI2XV4SignedObservationReply{}, false
	}
	p := v.pin
	p.RecoverySigner = bytes.Clone(p.RecoverySigner)
	p.OriginalMarkSigner = bytes.Clone(p.OriginalMarkSigner)
	return p, AtomicBI2XV4SignedObservationReply{Reader: bytes.Clone(v.reply.Reader), Manifest: bytes.Clone(v.reply.Manifest), Signature: bytes.Clone(v.reply.Signature)}, true
}
func (v AtomicBI2XV4ObservedOriginal) Original() ([]byte, bool) {
	if len(v.original) == 0 || v.expires <= time.Now().Unix() || v.pin.ExpiresUnix <= time.Now().Unix() {
		return nil, false
	}
	return bytes.Clone(v.original), true
}
func (v AtomicBI2XV4ObservedOriginal) MatchesSubmitted(s AtomicBI2XV4SubmittedOriginal) bool {
	return len(v.original) > 0 && s.matches(v.planSHA, v.original)
}
func (c *AtomicBI2XV4Client) ObserveOpen(ctx context.Context, l BI2XAtomicRecoveryLeaseV1, r AtomicBI2XV4ObservationRequest) (AtomicBI2XV4ObservedOriginal, error) {
	var zero AtomicBI2XV4ObservedOriginal
	if !c.bound(l) || ctx == nil || ctx.Err() != nil || r.Symbol != bi2xAtomicSymbol || len(r.Plan) == 0 || len(r.Plan) > ownerModeMaxPlanBytesV3 || len(r.CurrentCheckpointManifest) == 0 || len(r.CurrentCheckpointManifest) > 8192 || len(r.CurrentCheckpointSignature) != 64 {
		return zero, ErrAuthority
	}
	body, e := json.Marshal(r)
	if e != nil || len(body) > 256<<10 {
		return zero, ErrAuthority
	}
	var q AtomicBI2XV4ObservationRequest
	if !ownerModeDecodeV3(body, &q, 256<<10) {
		return zero, ErrAuthority
	}
	_, pin, e := c.checkpoint(l, q.CurrentCheckpointManifest, q.CurrentCheckpointSignature, time.Now().Unix())
	if e != nil {
		return zero, e
	}
	p, e := DecodeBI2XAtomicPlanV1(q.Plan)
	if e != nil || p.Plan.Intent.ReduceOnly || p.Plan.Intent.Symbol != bi2xAtomicSymbol || p.Plan.Intent.ReleaseRef != c.release || p.Plan.Intent.ReleaseEpoch != c.releaseEpoch {
		return zero, ErrAuthority
	}
	bound, stop := context.WithDeadline(ctx, time.Unix(pin.ExpiresUnix, 0))
	defer stop()
	raw, e := c.post(bound, l, AtomicBI2XV4OpenObservationPath, body, 256<<10, 5<<20)
	if e != nil {
		return zero, ErrUnknown
	}
	var reply AtomicBI2XV4SignedObservationReply
	if !ownerModeDecodeV3(raw, &reply, 5<<20) {
		return zero, ErrUnknown
	}
	v, e := VerifyBI2XAtomicRecoveryV1(pin, q.Plan, reply.Reader, reply.Manifest, reply.Signature, time.Now().Unix())
	if e != nil {
		return zero, ErrUnknown
	}
	original, ok := v.OriginalOutcome()
	expires, good := v.ObservationExpiresUnix()
	if !ok || !good || bound.Err() != nil || expires <= time.Now().Unix() || pin.ExpiresUnix <= time.Now().Unix() {
		return zero, ErrUnknown
	}
	return AtomicBI2XV4ObservedOriginal{pin: pin, reply: reply, planSHA: ownerModeDigestV3(q.Plan), original: original, expires: expires}, nil
}
