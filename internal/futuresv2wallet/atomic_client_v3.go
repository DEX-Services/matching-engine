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

// This is the dedicated private stock V3 authority endpoint, never the
// legacy settlement client or public gateway. Independent protected
// provisioning must establish the real role and key custody. No ambient
// environment, root discovery or live registration is enabled here.
type AtomicV3ClientConfig struct {
	Journal                                *StockAttemptJournalV1
	TLS                                    Config
	ServerSPKISHA256, ReleaseRef           string
	ReleaseEpoch                           int64
	CheckpointSignerRef, RecoverySignerRef string
	CheckpointSigner, RecoverySigner       ed25519.PublicKey
}

func (AtomicV3ClientConfig) String() string {
	return "private dedicated V3 authority transport configuration"
}
func (p AtomicV3ClientConfig) GoString() string           { return p.String() }
func (AtomicV3ClientConfig) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type AtomicV3Client struct {
	journal                       *StockAttemptJournalV1
	base, symbol, writer, release string
	releaseEpoch                  int64
	checkpointRef, recoveryRef    string
	checkpointKey, recoveryKey    ed25519.PublicKey
	http                          *http.Client
}

func (c *AtomicV3Client) MatchesBinding(symbol, writer, release string, epoch int64) bool {
	return c != nil && c.http != nil && c.symbol == symbol && c.writer == writer && c.release == release && c.releaseEpoch == epoch
}
func (c *AtomicV3Client) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func NewAtomicV3Client(p AtomicV3ClientConfig) (*AtomicV3Client, error) {
	if p.Journal != nil && !p.Journal.Matches(NativeStockPlanLaneV1, p.ReleaseRef, p.TLS.Symbol, p.ReleaseEpoch) {
		return nil, ErrAuthority
	}
	// Snapshot bounded signer bytes before testing their identity. Caller must
	// not mutate during capture; the retained client owns the validated copy.
	if len(p.CheckpointSigner) != ed25519.PublicKeySize || len(p.RecoverySigner) != ed25519.PublicKeySize {
		return nil, ErrAuthority
	}
	p.CheckpointSigner = bytes.Clone(p.CheckpointSigner)
	p.RecoverySigner = bytes.Clone(p.RecoverySigner)
	// Dedicated listener is exact private IPv4 with explicit port, never
	// public DNS or generic legacy transport discovery. The peer certificate
	// must carry the independently pinned IP SAN and private URI as before.
	raw, ok := strings.CutPrefix(p.TLS.Origin, "https://")
	ap, err := netip.ParseAddrPort(raw)
	if !ok || err != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || p.TLS.ServerName != ap.Addr().String() {
		return nil, ErrAuthority
	}
	if !ownerModeStockV3(p.TLS.Symbol) || !writerID.MatchString(p.TLS.Writer) || !ownerModeIDsV3(p.ReleaseRef, p.CheckpointSignerRef, p.RecoverySignerRef) || p.ReleaseEpoch < 1 || !ownerModeValidDigestV3(p.ServerSPKISHA256) || p.CheckpointSignerRef == p.RecoverySignerRef || bytes.Equal(p.CheckpointSigner, make([]byte, ed25519.PublicKeySize)) || bytes.Equal(p.RecoverySigner, make([]byte, ed25519.PublicKeySize)) || bytes.Equal(p.CheckpointSigner, p.RecoverySigner) {
		return nil, ErrAuthority
	}

	target, h, e := privateAuthorityTransportWithPin(p.TLS, AtomicV3OpenPath, p.ServerSPKISHA256)
	if e != nil {
		return nil, e
	}
	base, ok := strings.CutSuffix(target, AtomicV3OpenPath)
	if !ok {
		h.CloseIdleConnections()
		return nil, ErrAuthority
	}
	return &AtomicV3Client{journal: p.Journal, base: base, symbol: p.TLS.Symbol, writer: p.TLS.Writer, release: p.ReleaseRef, releaseEpoch: p.ReleaseEpoch, checkpointRef: p.CheckpointSignerRef, recoveryRef: p.RecoverySignerRef, checkpointKey: p.CheckpointSigner, recoveryKey: p.RecoverySigner, http: h}, nil
}

// Exact ordered backend checkpoint manifest, signed independently under
// BITDX_FUTURES_V3_CHECKPOINT_V1 followed by LF. It is not the original
// outcome's independent recovery signature.
type AtomicV3TransportCheckpoint struct {
	Version          int    `json:"version"`
	CheckpointRef    string `json:"checkpointRef"`
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	Symbol           string `json:"symbol"`
	WriterID         string `json:"writerId"`
	WriterGeneration int64  `json:"writerGeneration"`
	SourceSequence   int64  `json:"sourceSequence"`
	BookSequence     int64  `json:"bookSequence"`
	SourceSHA256     string `json:"sourceSha256"`
	BookSHA256       string `json:"bookSha256"`
	ObservedUnix     int64  `json:"observedUnix"`
	ExpiresUnix      int64  `json:"expiresUnix"`
}

const atomicV3CheckpointDomain = "BITDX_FUTURES_V3_CHECKPOINT_V1\n"

func (c *AtomicV3Client) bound(l Lease) bool {
	return c != nil && c.http != nil && ownerModeStockV3(c.symbol) && l.Matches(c.symbol, c.writer, l.epoch)
}
func (c *AtomicV3Client) checkpoint(l Lease, raw, sig []byte, now int64) (AtomicV3TransportCheckpoint, OwnerModeRecoveryPinV3, error) {
	var cm AtomicV3TransportCheckpoint
	var zero OwnerModeRecoveryPinV3
	if !c.bound(l) || now < 1 || len(c.checkpointKey) != ed25519.PublicKeySize || len(c.recoveryKey) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize || !ownerModeDecodeV3(raw, &cm, 8192) || !ed25519.Verify(c.checkpointKey, append([]byte(atomicV3CheckpointDomain), raw...), sig) || cm.Version != 3 || cm.ReleaseRef != c.release || cm.ReleaseEpoch != c.releaseEpoch || cm.Symbol != c.symbol || cm.WriterID != c.writer || cm.WriterGeneration != l.epoch || !ownerModeIDsV3(cm.CheckpointRef) || cm.SourceSequence < 1 || cm.BookSequence < 1 || !ownerModeDigestsV3(cm.SourceSHA256, cm.BookSHA256) || cm.ObservedUnix < 1 || cm.ObservedUnix > now || cm.ExpiresUnix <= now || cm.ExpiresUnix <= cm.ObservedUnix {
		return cm, zero, ErrAuthority
	}
	pin := OwnerModeRecoveryPinV3{ReleaseRef: c.release, Symbol: c.symbol, WriterID: c.writer, CurrentCheckpointRef: cm.CheckpointRef, ReleaseEpoch: c.releaseEpoch, WriterGeneration: l.epoch, CurrentSourceSequence: cm.SourceSequence, CurrentBookSequence: cm.BookSequence, CurrentSourceSHA256: cm.SourceSHA256, CurrentBookSHA256: cm.BookSHA256, LeaseSHA256: ownerModeDigestV3([]byte(l.token)), RecoverySignerRef: c.recoveryRef, CheckpointSignerRef: c.checkpointRef, CheckpointSignerSHA256: ownerModeDigestV3(c.checkpointKey), RecoverySigner: bytes.Clone(c.recoveryKey), ExpiresUnix: cm.ExpiresUnix}
	if !ownerModeRecoveryPinValidV3(pin) {
		return cm, zero, ErrAuthority
	}
	return cm, pin, nil
}

// Fixed internal path only: one nonredirected request, exact JSON byte limit,
// no generic URL/proxy, retries, idempotency auto-replay, or secret output.
// Any post-dispatch non-success remains unknown, including HTTP rejection.
func (c *AtomicV3Client) post(ctx context.Context, l Lease, path string, body []byte, reqMax, replyMax int) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !c.bound(l) || len(body) == 0 || len(body) > reqMax {
		return nil, ErrAuthority
	}
	switch path {
	case AtomicV3OpenPath, AtomicV3ExitPath, AtomicV3OpenOriginalPath, AtomicV3ExitOriginalPath, AtomicV3OpenObservationPath, AtomicV3ExitObservationPath:
	default:
		return nil, ErrAuthority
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

// Native original reply is retained exactly but NOT an authorized current
// outcome. An unknown return retains the canonical plan SHA for reconciliation.
// Never turn this into a Book change or a retry authorization.
type AtomicV3SubmittedOriginal struct {
	planSHA, kind string
	raw           []byte
}

func (v AtomicV3SubmittedOriginal) PlanSHA256() string { return v.planSHA }
func (v AtomicV3SubmittedOriginal) UnverifiedOriginal() ([]byte, bool) {
	if len(v.raw) == 0 {
		return nil, false
	}
	return bytes.Clone(v.raw), true
}
func (v AtomicV3SubmittedOriginal) MatchesObservedOriginal(planSHA, kind string, raw []byte) bool {
	return v.planSHA == planSHA && v.kind == kind && len(raw) > 0 && (len(v.raw) == 0 || bytes.Equal(v.raw, raw))
}
func (c *AtomicV3Client) SubmitOpenOriginal(ctx context.Context, l Lease, r AtomicV3OpenRequest) (AtomicV3SubmittedOriginal, error) {
	if c == nil || c.journal == nil {
		return AtomicV3SubmittedOriginal{}, ErrAuthority
	}
	if len(r.Plan) == 0 || len(r.Plan) > 1<<20 {
		return AtomicV3SubmittedOriginal{}, ErrAuthority
	}
	defer c.journal.DiscardPermit(ownerModeDigestV3(r.Plan))

	return c.submitOpenOriginalWire(ctx, l, r, func(plan, body []byte) bool {
		return c.journal.consume("V3_OPEN", plan, body, ownerModeDigestV3([]byte(l.token)), OwnerFeeSignerPinV1{Ref: c.checkpointRef, Key: c.checkpointKey}, OwnerFeeSignerPinV1{Ref: c.recoveryRef, Key: c.recoveryKey}, OwnerFeeSignerPinV1{})
	})
}

// Private transport fixture seam: the exported path always supplies its
// actual durable one-use permit. No alternate exported submission route.
func (c *AtomicV3Client) submitOpenOriginalWire(ctx context.Context, l Lease, r AtomicV3OpenRequest, consume func([]byte, []byte) bool) (AtomicV3SubmittedOriginal, error) {
	var zero AtomicV3SubmittedOriginal
	if !c.bound(l) || ctx == nil || ctx.Err() != nil || r.Symbol != c.symbol || len(r.Plan) == 0 || len(r.Plan) > ownerModeMaxPlanBytesV3 || len(r.OwnerSignature) != 64 || len(r.PolicySignature) != 64 || len(r.CheckpointManifest) == 0 || len(r.CheckpointManifest) > 8192 || len(r.CheckpointSignature) != 64 || r.Makers == nil || len(r.Makers) > 64 {
		return zero, ErrAuthority
	}
	// Capture bounded exact caller-owned proof bytes; caller must not mutate concurrently.
	for _, m := range r.Makers {
		if len(m.Signature) != 64 || !ownerModeIDsV3(m.EffectID) {
			return zero, ErrAuthority
		}
	}
	body, e := json.Marshal(r)
	if e != nil || len(body) > 256<<10 {
		return zero, ErrAuthority
	}
	var q AtomicV3OpenRequest
	if !ownerModeDecodeV3(body, &q, 256<<10) {
		return zero, ErrAuthority
	}
	p, e := DecodeOwnerModePlanV3(q.Plan)
	now := time.Now().Unix()
	cm, _, ce := c.checkpoint(l, q.CheckpointManifest, q.CheckpointSignature, now)
	if e != nil || ce != nil || p.Intent.ReduceOnly || p.Intent.Symbol != c.symbol || p.Intent.ReleaseRef != c.release || p.Intent.ReleaseEpoch != c.releaseEpoch || p.WriterID != c.writer || p.WriterGeneration != l.epoch || p.ObservedUnix > now || p.ExpiresUnix <= now || cm.ObservedUnix > p.ObservedUnix || cm.ExpiresUnix < p.ExpiresUnix || p.CheckpointRef != cm.CheckpointRef || p.CheckpointSequence != cm.SourceSequence || p.BookSequence != cm.BookSequence || p.SourceHeadSHA256 != cm.SourceSHA256 || p.BookHeadSHA256 != cm.BookSHA256 || len(q.Makers) != len(p.Fills) {
		return zero, ErrAuthority
	}
	for j, m := range q.Makers {
		if m.EffectID != p.Fills[j].Effect.EffectID {
			return zero, ErrAuthority
		}
	}
	if consume == nil || !consume(q.Plan, body) {
		return zero, ErrUnknown
	}
	v := AtomicV3SubmittedOriginal{planSHA: ownerModeDigestV3(q.Plan), kind: "OPEN"}
	bounded, stop := context.WithDeadline(ctx, time.Unix(p.ExpiresUnix, 0))
	defer stop()
	raw, e := c.post(bounded, l, AtomicV3OpenPath, body, 256<<10, 512<<10)
	if e != nil {
		return v, ErrUnknown
	}
	if _, e = DecodeOwnerModeOutcomeV3(raw, p); e != nil {
		return v, ErrUnknown
	}
	v.raw = bytes.Clone(raw)
	return v, nil
}
func (c *AtomicV3Client) SubmitExitOriginal(ctx context.Context, l Lease, r AtomicV3ExitRequest) (AtomicV3SubmittedOriginal, error) {
	if c == nil || c.journal == nil {
		return AtomicV3SubmittedOriginal{}, ErrAuthority
	}
	if len(r.Plan) == 0 || len(r.Plan) > 1<<20 {
		return AtomicV3SubmittedOriginal{}, ErrAuthority
	}
	defer c.journal.DiscardPermit(ownerModeDigestV3(r.Plan))

	return c.submitExitOriginalWire(ctx, l, r, func(plan, body []byte) bool {
		return c.journal.consume("V3_EXIT", plan, body, ownerModeDigestV3([]byte(l.token)), OwnerFeeSignerPinV1{Ref: c.checkpointRef, Key: c.checkpointKey}, OwnerFeeSignerPinV1{Ref: c.recoveryRef, Key: c.recoveryKey}, OwnerFeeSignerPinV1{})
	})
}

// Private transport fixture seam: the exported path always supplies its
// actual durable one-use permit. No alternate exported submission route.
func (c *AtomicV3Client) submitExitOriginalWire(ctx context.Context, l Lease, r AtomicV3ExitRequest, consume func([]byte, []byte) bool) (AtomicV3SubmittedOriginal, error) {
	var zero AtomicV3SubmittedOriginal
	if !c.bound(l) || ctx == nil || ctx.Err() != nil || r.Symbol != c.symbol || len(r.Plan) == 0 || len(r.Plan) > 16384 || len(r.FirstSignature) != 64 || len(r.PolicySignature) != 64 || len(r.CheckpointManifest) == 0 || len(r.CheckpointManifest) > 8192 || len(r.CheckpointSignature) != 64 || len(r.SecondSignature) > 64 || len(r.ClearingSignature) > 64 || len(r.MatchSignature) > 64 {
		return zero, ErrAuthority
	}
	body, e := json.Marshal(r)
	if e != nil || len(body) > 48<<10 {
		return zero, ErrAuthority
	}
	var q AtomicV3ExitRequest
	if !ownerModeDecodeV3(body, &q, 48<<10) {
		return zero, ErrAuthority
	}
	p, e := DecodeAtomicV3ExitPlan(q.Plan)
	now := time.Now().Unix()
	cm, _, ce := c.checkpoint(l, q.CheckpointManifest, q.CheckpointSignature, now)
	if e != nil || ce != nil || p.Symbol != c.symbol || p.ReleaseRef != c.release || p.ReleaseEpoch != c.releaseEpoch || p.WriterID != c.writer || p.WriterGeneration != l.epoch || p.ObservedUnix > now || p.ExpiresUnix <= now || cm.ObservedUnix > p.ObservedUnix || cm.ExpiresUnix < p.ExpiresUnix || p.CheckpointRef != cm.CheckpointRef || p.SourceSequence != cm.SourceSequence || p.BookSequence != cm.BookSequence || p.SourceSHA256 != cm.SourceSHA256 || p.BookSHA256 != cm.BookSHA256 {
		return zero, ErrAuthority
	}
	if p.Kind == "CANCEL" {
		if q.SecondSignature != nil || q.ClearingSignature != nil || q.MatchSignature != nil {
			return zero, ErrAuthority
		}
	} else if len(q.SecondSignature) != 64 || len(q.ClearingSignature) != 64 || len(q.MatchSignature) != 64 {
		return zero, ErrAuthority
	}
	if consume == nil || !consume(q.Plan, body) {
		return zero, ErrUnknown
	}
	v := AtomicV3SubmittedOriginal{planSHA: ownerModeDigestV3(q.Plan), kind: "EXIT"}
	bounded, stop := context.WithDeadline(ctx, time.Unix(p.ExpiresUnix, 0))
	defer stop()
	raw, e := c.post(bounded, l, AtomicV3ExitPath, body, 48<<10, 8192)
	if e != nil {
		return v, ErrUnknown
	}
	if _, e = DecodeAtomicV3ExitReceipt(raw, q.Plan); e != nil {
		return v, ErrUnknown
	}
	v.raw = bytes.Clone(raw)
	return v, nil
}

// These original native reads are intentionally unsigned transport data.
// The caller's existing fixed recovery verifier and independent current
// signature are mandatory before any original replay or current Book.
func (c *AtomicV3Client) readOriginal(ctx context.Context, l Lease, digest, path string) ([]byte, error) {
	if !c.bound(l) || !ownerModeValidDigestV3(digest) {
		return nil, ErrAuthority
	}
	raw, e := json.Marshal(AtomicV3OriginalRequest{Symbol: c.symbol, PlanSHA256: digest})
	if e != nil {
		return nil, ErrAuthority
	}
	return c.post(ctx, l, path, raw, 1024, 3<<20)
}
func (c *AtomicV3Client) ReadOriginalOwnerMode(ctx context.Context, l Lease, digest string) ([]byte, error) {
	return c.readOriginal(ctx, l, digest, AtomicV3OpenOriginalPath)
}
func (c *AtomicV3Client) ReadOriginalOwnerExit(ctx context.Context, l Lease, digest string) ([]byte, error) {
	return c.readOriginal(ctx, l, digest, AtomicV3ExitOriginalPath)
}

// Opaque independently verified original observation. No returned signature
// or reader may become a pin; the expected current checkpoint/key are fixed.
type AtomicV3ObservedOriginal struct {
	pin           OwnerModeRecoveryPinV3
	reply         AtomicV3SignedObservationReply
	planSHA, kind string
	original      []byte
	expires       int64
}

func (v AtomicV3ObservedOriginal) Evidence() (OwnerModeRecoveryPinV3, AtomicV3SignedObservationReply, bool) {
	if len(v.original) == 0 || v.expires <= time.Now().Unix() || v.pin.ExpiresUnix <= time.Now().Unix() {
		return OwnerModeRecoveryPinV3{}, AtomicV3SignedObservationReply{}, false
	}
	p := v.pin
	p.RecoverySigner = bytes.Clone(p.RecoverySigner)
	return p, AtomicV3SignedObservationReply{Reader: bytes.Clone(v.reply.Reader), Manifest: bytes.Clone(v.reply.Manifest), Signature: bytes.Clone(v.reply.Signature)}, true
}
func (v AtomicV3ObservedOriginal) Original() ([]byte, bool) {
	if len(v.original) == 0 || v.expires <= time.Now().Unix() || v.pin.ExpiresUnix <= time.Now().Unix() {
		return nil, false
	}
	return bytes.Clone(v.original), true
}
func (v AtomicV3ObservedOriginal) MatchesSubmitted(s AtomicV3SubmittedOriginal) bool {
	return len(v.original) > 0 && s.MatchesObservedOriginal(v.planSHA, v.kind, v.original)
}
func (c *AtomicV3Client) observe(ctx context.Context, l Lease, r AtomicV3ObservationRequest, exit bool) (AtomicV3ObservedOriginal, error) {
	var zero AtomicV3ObservedOriginal
	max, path, kind := 256<<10, AtomicV3OpenObservationPath, "OPEN"
	planMax := ownerModeMaxPlanBytesV3
	if exit {
		max, path, kind = 48<<10, AtomicV3ExitObservationPath, "EXIT"
		planMax = 16384
	}
	if !c.bound(l) || ctx == nil || ctx.Err() != nil || r.Symbol != c.symbol || len(r.Plan) == 0 || len(r.Plan) > planMax || len(r.CurrentCheckpointManifest) == 0 || len(r.CurrentCheckpointManifest) > 8192 || len(r.CurrentCheckpointSignature) != 64 {
		return zero, ErrAuthority
	}
	body, e := json.Marshal(r)
	if e != nil || len(body) > max {
		return zero, ErrAuthority
	}
	var q AtomicV3ObservationRequest
	if !ownerModeDecodeV3(body, &q, max) {
		return zero, ErrAuthority
	}
	_, pin, e := c.checkpoint(l, q.CurrentCheckpointManifest, q.CurrentCheckpointSignature, time.Now().Unix())
	if e != nil {
		return zero, e
	}
	if exit {
		p, e := DecodeAtomicV3ExitPlan(q.Plan)
		if e != nil || p.Symbol != c.symbol || p.ReleaseRef != c.release || p.ReleaseEpoch != c.releaseEpoch {
			return zero, ErrAuthority
		}
	} else {
		p, e := DecodeOwnerModePlanV3(q.Plan)
		if e != nil || p.Intent.ReduceOnly || p.Intent.Symbol != c.symbol || p.Intent.ReleaseRef != c.release || p.Intent.ReleaseEpoch != c.releaseEpoch {
			return zero, ErrAuthority
		}
	}
	bounded, stop := context.WithDeadline(ctx, time.Unix(pin.ExpiresUnix, 0))
	defer stop()
	raw, e := c.post(bounded, l, path, body, max, 5<<20)
	if e != nil {
		return zero, ErrUnknown
	}
	var reply AtomicV3SignedObservationReply
	if !ownerModeDecodeV3(raw, &reply, 5<<20) {
		return zero, ErrUnknown
	}
	now := time.Now().Unix()
	var original []byte
	var expires int64
	var ok, good bool
	if exit {
		v, e := VerifyAtomicV3ExitRecovery(pin, q.Plan, reply.Reader, reply.Manifest, reply.Signature, now)
		if e != nil {
			return zero, ErrUnknown
		}
		original, ok = v.OriginalReceipt()
		expires, good = v.ObservationExpiresUnix()
	} else {
		v, e := VerifyOwnerModeRecoveryV3(pin, q.Plan, reply.Reader, reply.Manifest, reply.Signature, now)
		if e != nil {
			return zero, ErrUnknown
		}
		original, ok = v.OriginalOutcome()
		expires, good = v.ObservationExpiresUnix()
	}
	if !ok || !good || bounded.Err() != nil || expires <= time.Now().Unix() || pin.ExpiresUnix <= time.Now().Unix() {
		return zero, ErrUnknown
	}
	return AtomicV3ObservedOriginal{pin: pin, reply: reply, planSHA: ownerModeDigestV3(q.Plan), kind: kind, original: original, expires: expires}, nil
}
func (c *AtomicV3Client) ObserveOpen(ctx context.Context, l Lease, r AtomicV3ObservationRequest) (AtomicV3ObservedOriginal, error) {
	return c.observe(ctx, l, r, false)
}
func (c *AtomicV3Client) ObserveExit(ctx context.Context, l Lease, r AtomicV3ObservationRequest) (AtomicV3ObservedOriginal, error) {
	return c.observe(ctx, l, r, true)
}
