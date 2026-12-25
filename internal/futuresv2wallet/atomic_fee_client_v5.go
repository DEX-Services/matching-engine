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

// This explicit client requires the separately configured cumulative fee
// role and equivalent backend source. No legacy client or implicit fallback.
// Independently protected provisioning must supply actual TLS and signer
// identities, original execution lease commitment, and current native role.
type AtomicFeeV5CumulativeClientConfig struct {
	Journal                                                            *StockAttemptJournalV1
	TLS                                                                Config
	ServerSPKISHA256, ReleaseRef                                       string
	ReleaseEpoch                                                       int64
	CheckpointSignerRef, RecoverySignerRef, OriginalRecipientSignerRef string
	CheckpointSigner, RecoverySigner, OriginalRecipientSigner          ed25519.PublicKey
	OriginalLeaseSHA256                                                string
}

func (AtomicFeeV5CumulativeClientConfig) String() string {
	return "private dedicated cumulative fee V5 transport configuration"
}
func (p AtomicFeeV5CumulativeClientConfig) GoString() string           { return p.String() }
func (AtomicFeeV5CumulativeClientConfig) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type AtomicFeeV5CumulativeClient struct {
	journal                                                    *StockAttemptJournalV1
	base, symbol, writer, release                              string
	releaseEpoch                                               int64
	checkpointRef, recoveryRef, recipientRef, originalLeaseSHA string
	checkpointKey, recoveryKey, recipientKey                   ed25519.PublicKey
	http                                                       *http.Client
}

func NewAtomicFeeV5CumulativeClient(p AtomicFeeV5CumulativeClientConfig) (*AtomicFeeV5CumulativeClient, error) {
	if p.Journal != nil && !p.Journal.Matches(OwnerFeeLaneV1, p.ReleaseRef, p.TLS.Symbol, p.ReleaseEpoch) {
		return nil, ErrAuthority
	}
	keys := []ed25519.PublicKey{p.CheckpointSigner, p.RecoverySigner, p.OriginalRecipientSigner}
	refs := []string{p.CheckpointSignerRef, p.RecoverySignerRef, p.OriginalRecipientSignerRef}
	seenRef, seenKey := map[string]bool{}, map[string]bool{}
	for j := range keys {
		if len(keys[j]) != 32 {
			return nil, ErrAuthority
		}
		keys[j] = bytes.Clone(keys[j])
		if !ownerModeIDsV3(refs[j]) || bytes.Equal(keys[j], make([]byte, 32)) || seenRef[refs[j]] || seenKey[string(keys[j])] {
			return nil, ErrAuthority
		}
		seenRef[refs[j]] = true
		seenKey[string(keys[j])] = true
	}
	raw, ok := strings.CutPrefix(p.TLS.Origin, "https://")
	ap, e := netip.ParseAddrPort(raw)
	if !ok || e != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || p.TLS.ServerName != ap.Addr().String() || !ownerModeStockV3(p.TLS.Symbol) || !writerID.MatchString(p.TLS.Writer) || !ownerModeIDsV3(p.ReleaseRef) || p.ReleaseEpoch < 1 || !ownerModeDigestsV3(p.ServerSPKISHA256, p.OriginalLeaseSHA256) {
		return nil, ErrAuthority
	}
	target, h, e := privateAuthorityTransportWithPin(p.TLS, AtomicFeeV5CurrentOpenPath, p.ServerSPKISHA256)
	if e != nil {
		return nil, e
	}
	base, ok := strings.CutSuffix(target, AtomicFeeV5CurrentOpenPath)
	if !ok {
		h.CloseIdleConnections()
		return nil, ErrAuthority
	}
	return &AtomicFeeV5CumulativeClient{journal: p.Journal, base: base, symbol: p.TLS.Symbol, writer: p.TLS.Writer, release: p.ReleaseRef, releaseEpoch: p.ReleaseEpoch, checkpointRef: refs[0], recoveryRef: refs[1], recipientRef: refs[2], originalLeaseSHA: p.OriginalLeaseSHA256, checkpointKey: keys[0], recoveryKey: keys[1], recipientKey: keys[2], http: h}, nil
}
func (c *AtomicFeeV5CumulativeClient) MatchesBinding(symbol, writer, release string, epoch int64) bool {
	return c != nil && c.http != nil && c.symbol == symbol && c.writer == writer && c.release == release && c.releaseEpoch == epoch
}
func (c *AtomicFeeV5CumulativeClient) MatchesFreshAdmissionPins(p NativePlanPrestatePinV1, recipient OwnerFeeSignerPinV1) bool {
	return c != nil && p.Version == 5 && p.Lane == OwnerFeeLaneV1 && c.MatchesBinding(p.Symbol, p.WriterID, p.ReleaseRef, p.ReleaseEpoch) && p.LeaseSHA256 == c.originalLeaseSHA && p.CheckpointSignerRef == c.checkpointRef && bytes.Equal(p.CheckpointSigner, c.checkpointKey) && recipient.Ref == c.recipientRef && bytes.Equal(recipient.Key, c.recipientKey)
}

// Distinct keys alone never establish independent actual custody, but an
// explicitly reused final or preparation key cannot stand in for recovery.
func (c *AtomicFeeV5CumulativeClient) RecoveryDistinctFrom(approval OwnerFeeSignerPinV1) bool {
	return c != nil && len(approval.Key) == 32 && ownerModeIDsV3(approval.Ref) && approval.Ref != c.recoveryRef && !bytes.Equal(approval.Key, c.recoveryKey)
}
func (c *AtomicFeeV5CumulativeClient) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *AtomicFeeV5CumulativeClient) bound(l OwnerFeeRecoveryLeaseV5) bool {
	return c != nil && c.http != nil && ownerModeStockV3(c.symbol) && l.Matches(c.symbol, c.writer, l.epoch)
}
func (c *AtomicFeeV5CumulativeClient) checkpoint(l OwnerFeeRecoveryLeaseV5, raw, sig []byte, now int64) (OwnerFeeCheckpointManifestV5, OwnerFeeCurrentRecipientRecoveryPinV5, error) {
	var cm OwnerFeeCheckpointManifestV5
	var z OwnerFeeCurrentRecipientRecoveryPinV5
	if !c.bound(l) || now < 1 || len(raw) == 0 || len(raw) > 8192 || len(sig) != 64 || len(c.checkpointKey) != 32 || !ownerModeDecodeV3(raw, &cm, 8192) || !ed25519.Verify(c.checkpointKey, append([]byte(OwnerFeeCheckpointDomainV5), raw...), sig) || cm.Version != 5 || cm.Lane != OwnerFeeLaneV1 || cm.ReleaseRef != c.release || cm.ReleaseEpoch != c.releaseEpoch || cm.Symbol != c.symbol || cm.WriterID != c.writer || cm.WriterGeneration != l.epoch || !ownerModeIDsV3(cm.CheckpointRef) || cm.SourceSequence < 1 || cm.BookSequence < 1 || !ownerModeDigestsV3(cm.SourceSHA256, cm.BookSHA256) || cm.ObservedUnix < 1 || cm.ObservedUnix > now || cm.ExpiresUnix <= now || cm.ExpiresUnix <= cm.ObservedUnix || cm.ExpiresUnix > 999999999999 {
		return cm, z, ErrAuthority
	}
	p := OwnerFeeCurrentRecipientRecoveryPinV5{OwnerFeeRecoveryPinV5: OwnerFeeRecoveryPinV5{OwnerModeRecoveryPinV3: OwnerModeRecoveryPinV3{ReleaseRef: c.release, Symbol: c.symbol, WriterID: c.writer, CurrentCheckpointRef: cm.CheckpointRef, ReleaseEpoch: c.releaseEpoch, WriterGeneration: l.epoch, CurrentSourceSequence: cm.SourceSequence, CurrentBookSequence: cm.BookSequence, CurrentSourceSHA256: cm.SourceSHA256, CurrentBookSHA256: cm.BookSHA256, LeaseSHA256: ownerModeDigestV3([]byte(l.token)), RecoverySignerRef: c.recoveryRef, CheckpointSignerRef: c.checkpointRef, CheckpointSignerSHA256: ownerModeDigestV3(c.checkpointKey), RecoverySigner: bytes.Clone(c.recoveryKey), ExpiresUnix: cm.ExpiresUnix}, Lane: OwnerFeeLaneV1}, OriginalRecipientSigner: OwnerFeeSignerPinV1{Ref: c.recipientRef, Key: bytes.Clone(c.recipientKey)}, OriginalLeaseSHA256: c.originalLeaseSHA}
	if !ownerModeRecoveryPinValidV3(p.OwnerModeRecoveryPinV3) {
		return cm, z, ErrAuthority
	}
	return cm, p, nil
}
func (c *AtomicFeeV5CumulativeClient) post(ctx context.Context, l OwnerFeeRecoveryLeaseV5, path string, body []byte, reqMax, replyMax int) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !c.bound(l) || len(body) == 0 || len(body) > reqMax {
		return nil, ErrAuthority
	}
	switch path {
	case AtomicFeeV5CurrentOpenPath, AtomicFeeV5OpenOriginalPath, AtomicFeeV5OpenObservationPath:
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

// Bound before cloning all original admission bytes. Caller must not mutate
// during capture. Inner/maker proof identity and actual signed recipient
// proof are independently verified again by the dedicated native ingress.
func OwnAtomicFeeV5CurrentOpenRequest(r AtomicFeeV5CurrentOpenRequest) (AtomicFeeV5CurrentOpenRequest, error) {
	var z AtomicFeeV5CurrentOpenRequest
	if len(r.Symbol) > 64 || len(r.Plan) == 0 || len(r.Plan) > 1<<20 || len(r.InnerOwnerSignature) != 64 || len(r.InnerPolicySignature) != 64 || len(r.CheckpointManifest) == 0 || len(r.CheckpointManifest) > 8192 || len(r.CheckpointSignature) != 64 || len(r.OuterOwnerSignature) != 64 || len(r.OuterPolicySignature) != 64 || len(r.TakerTermsSignature) != 64 || r.InnerMakers == nil || r.FeeMakers == nil || len(r.InnerMakers) > 64 || len(r.FeeMakers) != len(r.InnerMakers) || len(r.CurrentRecipientProof) == 0 || len(r.CurrentRecipientProof) > 262144 || len(r.CurrentRecipientSignature) != 64 {
		return z, ErrAuthority
	}
	for j, x := range r.InnerMakers {
		y := r.FeeMakers[j]
		if !ownerModeIDsV3(x.EffectID) || x.EffectID != y.EffectID || len(x.Signature) != 64 || len(y.TermsSignature) != 64 || len(y.ConsentSignature) != 64 {
			return z, ErrAuthority
		}
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > 2<<20 || !ownerModeDecodeV3(raw, &z, 2<<20) {
		return AtomicFeeV5CurrentOpenRequest{}, ErrAuthority
	}
	return z, nil
}
func feeCumulativePlanV5(raw []byte) (OwnerFeePlanV1, OwnerModePlanV3, error) {
	p, e := decodeOwnerFeePlanRecipientModeV1(raw, true)
	if e != nil {
		return p, OwnerModePlanV3{}, e
	}
	i, e := DecodeOwnerModePlanV3(p.InnerPlan)
	if e != nil || i.Intent.ReduceOnly {
		return p, OwnerModePlanV3{}, ErrAuthority
	}
	return p, i, nil
}

type AtomicFeeV5SubmittedOriginal struct {
	planSHA string
	raw     []byte
}

func (v AtomicFeeV5SubmittedOriginal) PlanSHA256() string { return v.planSHA }
func (v AtomicFeeV5SubmittedOriginal) UnverifiedOriginal() ([]byte, bool) {
	if len(v.raw) == 0 {
		return nil, false
	}
	return bytes.Clone(v.raw), true
}
func (v AtomicFeeV5SubmittedOriginal) matches(planSHA string, raw []byte) bool {
	return v.planSHA == planSHA && len(raw) > 0 && (len(v.raw) == 0 || bytes.Equal(v.raw, raw))
}
func (c *AtomicFeeV5CumulativeClient) SubmitOpenOriginal(ctx context.Context, l OwnerFeeRecoveryLeaseV5, r AtomicFeeV5CurrentOpenRequest) (AtomicFeeV5SubmittedOriginal, error) {
	if c == nil || c.journal == nil {
		return AtomicFeeV5SubmittedOriginal{}, ErrAuthority
	}
	if len(r.Plan) == 0 || len(r.Plan) > 1<<20 {
		return AtomicFeeV5SubmittedOriginal{}, ErrAuthority
	}
	defer c.journal.DiscardPermit(ownerModeDigestV3(r.Plan))

	return c.submitOpenOriginalWire(ctx, l, r, func(plan, body []byte) bool {
		return c.journal.consume("V5_OPEN", plan, body, ownerModeDigestV3([]byte(l.token)), OwnerFeeSignerPinV1{Ref: c.checkpointRef, Key: c.checkpointKey}, OwnerFeeSignerPinV1{Ref: c.recoveryRef, Key: c.recoveryKey}, OwnerFeeSignerPinV1{Ref: c.recipientRef, Key: c.recipientKey})
	})
}

// Private transport fixture seam: the exported path always supplies its
// actual durable one-use permit. No alternate exported submission route.
func (c *AtomicFeeV5CumulativeClient) submitOpenOriginalWire(ctx context.Context, l OwnerFeeRecoveryLeaseV5, r AtomicFeeV5CurrentOpenRequest, consume func([]byte, []byte) bool) (AtomicFeeV5SubmittedOriginal, error) {
	var z AtomicFeeV5SubmittedOriginal
	if !c.bound(l) || ctx == nil || ctx.Err() != nil || r.Symbol != c.symbol || !l.MatchesCommitment(c.originalLeaseSHA) {
		return z, ErrAuthority
	}
	q, e := OwnAtomicFeeV5CurrentOpenRequest(r)
	if e != nil {
		return z, e
	}
	_, p, e := feeCumulativePlanV5(q.Plan)
	now := time.Now().Unix()
	cm, _, ce := c.checkpoint(l, q.CheckpointManifest, q.CheckpointSignature, now)
	if e != nil || ce != nil || p.Intent.Symbol != c.symbol || p.Intent.ReleaseRef != c.release || p.Intent.ReleaseEpoch != c.releaseEpoch || p.WriterID != c.writer || p.WriterGeneration != l.epoch || p.ObservedUnix > now || p.ExpiresUnix <= now || cm.ObservedUnix > p.ObservedUnix || cm.ExpiresUnix < p.ExpiresUnix || p.CheckpointRef != cm.CheckpointRef || p.CheckpointSequence != cm.SourceSequence || p.BookSequence != cm.BookSequence || p.SourceHeadSHA256 != cm.SourceSHA256 || p.BookHeadSHA256 != cm.BookSHA256 || len(q.InnerMakers) != len(p.Fills) {
		return z, ErrAuthority
	}
	for j, x := range p.Fills {
		if q.InnerMakers[j].EffectID != x.Effect.EffectID || q.FeeMakers[j].EffectID != x.Effect.EffectID {
			return z, ErrAuthority
		}
	}
	verified, e := VerifyOwnerFeeCurrentRecipientProofV1(q.Plan, q.CurrentRecipientProof, q.CurrentRecipientSignature, OwnerFeeSignerPinV1{Ref: c.recipientRef, Key: c.recipientKey}, c.originalLeaseSHA, now)
	if e != nil {
		return z, ErrAuthority
	}
	if _, e = verified.DecodeCheckpoint(q.CheckpointManifest); e != nil {
		return z, ErrAuthority
	}
	body, e := json.Marshal(q)
	if e != nil || len(body) > 2<<20 {
		return z, ErrAuthority
	}
	if consume == nil || !consume(q.Plan, body) {
		return z, ErrUnknown
	}
	v := AtomicFeeV5SubmittedOriginal{planSHA: ownerModeDigestV3(q.Plan)}
	bounded, stop := context.WithDeadline(ctx, time.Unix(min(p.ExpiresUnix, verified.ExpiryUnix()), 0))
	defer stop()
	raw, e := c.post(bounded, l, AtomicFeeV5CurrentOpenPath, body, 2<<20, 2<<20)
	if e != nil {
		return v, ErrUnknown
	}
	if _, e = verified.DecodeOutcome(raw); e != nil || bounded.Err() != nil {
		return v, ErrUnknown
	}
	v.raw = bytes.Clone(raw)
	return v, nil
}
func (c *AtomicFeeV5CumulativeClient) ReadOriginalOwnerFee(ctx context.Context, l OwnerFeeRecoveryLeaseV5, digest string) ([]byte, error) {
	if !c.bound(l) || !ownerModeValidDigestV3(digest) {
		return nil, ErrAuthority
	}
	b, e := json.Marshal(AtomicFeeV5OriginalRequest{Symbol: c.symbol, PlanSHA256: digest})
	if e != nil {
		return nil, ErrAuthority
	}
	return c.post(ctx, l, AtomicFeeV5OpenOriginalPath, b, 1024, 10<<20)
}

type AtomicFeeV5ObservedOriginal struct {
	pin      OwnerFeeCurrentRecipientRecoveryPinV5
	reply    AtomicFeeV5SignedObservationReply
	planSHA  string
	original []byte
	expires  int64
}

func (v AtomicFeeV5ObservedOriginal) Evidence() (OwnerFeeCurrentRecipientRecoveryPinV5, AtomicFeeV5SignedObservationReply, bool) {
	if len(v.original) == 0 || v.expires <= time.Now().Unix() || v.pin.ExpiresUnix <= time.Now().Unix() {
		return OwnerFeeCurrentRecipientRecoveryPinV5{}, AtomicFeeV5SignedObservationReply{}, false
	}
	p := v.pin
	p.RecoverySigner = bytes.Clone(p.RecoverySigner)
	p.OriginalRecipientSigner.Key = bytes.Clone(p.OriginalRecipientSigner.Key)
	return p, AtomicFeeV5SignedObservationReply{Reader: bytes.Clone(v.reply.Reader), Manifest: bytes.Clone(v.reply.Manifest), Signature: bytes.Clone(v.reply.Signature)}, true
}
func (v AtomicFeeV5ObservedOriginal) MatchesOriginalPlan(digest string) bool {
	return ownerModeValidDigestV3(digest) && digest == v.planSHA && len(v.original) > 0 && v.expires > time.Now().Unix() && v.pin.ExpiresUnix > time.Now().Unix()
}
func (v AtomicFeeV5ObservedOriginal) MatchesSubmitted(q AtomicFeeV5SubmittedOriginal) bool {
	return len(v.original) > 0 && v.expires > time.Now().Unix() && v.pin.ExpiresUnix > time.Now().Unix() && q.matches(v.planSHA, v.original)
}
func (c *AtomicFeeV5CumulativeClient) ObserveOpenOriginal(ctx context.Context, l OwnerFeeRecoveryLeaseV5, r AtomicFeeV5ObservationRequest) (AtomicFeeV5ObservedOriginal, error) {
	var z AtomicFeeV5ObservedOriginal
	if !c.bound(l) || ctx == nil || ctx.Err() != nil || r.Symbol != c.symbol || len(r.Plan) == 0 || len(r.Plan) > 1<<20 || len(r.CurrentCheckpointManifest) == 0 || len(r.CurrentCheckpointManifest) > 8192 || len(r.CurrentCheckpointSignature) != 64 {
		return z, ErrAuthority
	}
	body, e := json.Marshal(r)
	var q AtomicFeeV5ObservationRequest
	if e != nil || len(body) > 16<<20 || !ownerModeDecodeV3(body, &q, 16<<20) {
		return z, ErrAuthority
	}
	_, pin, e := c.checkpoint(l, q.CurrentCheckpointManifest, q.CurrentCheckpointSignature, time.Now().Unix())
	if e != nil {
		return z, e
	}
	_, p, e := feeCumulativePlanV5(q.Plan)
	if e != nil || p.Intent.Symbol != c.symbol || p.Intent.ReleaseRef != c.release || p.Intent.ReleaseEpoch != c.releaseEpoch {
		return z, ErrAuthority
	}
	bounded, stop := context.WithDeadline(ctx, time.Unix(pin.ExpiresUnix, 0))
	defer stop()
	raw, e := c.post(bounded, l, AtomicFeeV5OpenObservationPath, body, 16<<20, 16<<20)
	if e != nil {
		return z, ErrUnknown
	}
	var reply AtomicFeeV5SignedObservationReply
	if !ownerModeDecodeV3(raw, &reply, 16<<20) {
		return z, ErrUnknown
	}
	v, e := VerifyOwnerFeeCurrentRecipientCumulativeRecoveryV5(pin, q.Plan, reply.Reader, reply.Manifest, reply.Signature, time.Now().Unix())
	if e != nil {
		return z, ErrUnknown
	}
	orig, ok := v.OriginalOutcome()
	expires, good := v.ObservationExpiresUnix()
	if !ok || !good || bounded.Err() != nil || expires <= time.Now().Unix() || pin.ExpiresUnix <= time.Now().Unix() {
		return z, ErrUnknown
	}
	return AtomicFeeV5ObservedOriginal{pin, reply, ownerModeDigestV3(q.Plan), orig, expires}, nil
}
