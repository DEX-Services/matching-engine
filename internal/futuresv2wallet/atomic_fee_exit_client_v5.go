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

// This explicit client requires the separately configured fee exit
// role and equivalent backend source. Cancel-only has no recipient authority. No legacy client or implicit fallback.
// Independently protected provisioning must supply actual TLS and signer
// identities, original execution lease commitment, and current native role.
type AtomicFeeV5ExitClientConfig struct {
	Journal                                                            *StockAttemptJournalV1
	TLS                                                                Config
	ServerSPKISHA256, ReleaseRef                                       string
	ReleaseEpoch                                                       int64
	CheckpointSignerRef, RecoverySignerRef, OriginalRecipientSignerRef string
	CheckpointSigner, RecoverySigner, OriginalRecipientSigner          ed25519.PublicKey
	OriginalLeaseSHA256                                                string
	CloseEnabled                                                       bool
}

func (AtomicFeeV5ExitClientConfig) String() string {
	return "private dedicated fee V5 exit transport configuration"
}
func (p AtomicFeeV5ExitClientConfig) GoString() string           { return p.String() }
func (AtomicFeeV5ExitClientConfig) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type AtomicFeeV5ExitClient struct {
	journal                                                    *StockAttemptJournalV1
	base, symbol, writer, release                              string
	releaseEpoch                                               int64
	checkpointRef, recoveryRef, recipientRef, originalLeaseSHA string
	checkpointKey, recoveryKey, recipientKey                   ed25519.PublicKey
	closeEnabled                                               bool
	http                                                       *http.Client
}

func NewAtomicFeeV5ExitClient(p AtomicFeeV5ExitClientConfig) (*AtomicFeeV5ExitClient, error) {
	if p.Journal != nil && !p.Journal.Matches(OwnerFeeLaneV1, p.ReleaseRef, p.TLS.Symbol, p.ReleaseEpoch) {
		return nil, ErrAuthority
	}
	keys := []ed25519.PublicKey{p.CheckpointSigner, p.RecoverySigner}
	refs := []string{p.CheckpointSignerRef, p.RecoverySignerRef}
	if p.CloseEnabled {
		if !ownerModeValidDigestV3(p.OriginalLeaseSHA256) {
			return nil, ErrAuthority
		}
		keys = append(keys, p.OriginalRecipientSigner)
		refs = append(refs, p.OriginalRecipientSignerRef)
	} else if p.OriginalLeaseSHA256 != "" || p.OriginalRecipientSignerRef != "" || len(p.OriginalRecipientSigner) != 0 {
		return nil, ErrAuthority
	}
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
	if !ok || e != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || p.TLS.ServerName != ap.Addr().String() || !ownerModeStockV3(p.TLS.Symbol) || !writerID.MatchString(p.TLS.Writer) || !ownerModeIDsV3(p.ReleaseRef) || p.ReleaseEpoch < 1 || !ownerModeValidDigestV3(p.ServerSPKISHA256) {
		return nil, ErrAuthority
	}
	target, h, e := privateAuthorityTransportWithPin(p.TLS, AtomicFeeV5ExitPath, p.ServerSPKISHA256)
	if e != nil {
		return nil, e
	}
	base, ok := strings.CutSuffix(target, AtomicFeeV5ExitPath)
	if !ok {
		h.CloseIdleConnections()
		return nil, ErrAuthority
	}
	c := &AtomicFeeV5ExitClient{journal: p.Journal, base: base, symbol: p.TLS.Symbol, writer: p.TLS.Writer, release: p.ReleaseRef, releaseEpoch: p.ReleaseEpoch, checkpointRef: refs[0], recoveryRef: refs[1], checkpointKey: keys[0], recoveryKey: keys[1], closeEnabled: p.CloseEnabled, http: h}
	if p.CloseEnabled {
		c.recipientRef, c.recipientKey, c.originalLeaseSHA = refs[2], keys[2], p.OriginalLeaseSHA256
	}
	return c, nil
}
func (c *AtomicFeeV5ExitClient) MatchesBinding(symbol, writer, release string, epoch int64) bool {
	return c != nil && c.http != nil && c.symbol == symbol && c.writer == writer && c.release == release && c.releaseEpoch == epoch
}
func (c *AtomicFeeV5ExitClient) MatchesFreshExitPins(p NativePlanPrestatePinV1, recipient OwnerFeeSignerPinV1, close bool) bool {
	if c == nil || p.Version != 5 || p.Lane != OwnerFeeLaneV1 || !c.MatchesBinding(p.Symbol, p.WriterID, p.ReleaseRef, p.ReleaseEpoch) || p.CheckpointSignerRef != c.checkpointRef || !bytes.Equal(p.CheckpointSigner, c.checkpointKey) || close != c.closeEnabled {
		return false
	}
	if close {
		return p.LeaseSHA256 == c.originalLeaseSHA && recipient.Ref == c.recipientRef && bytes.Equal(recipient.Key, c.recipientKey)
	}
	return recipient.Ref == "" && len(recipient.Key) == 0
}
func (c *AtomicFeeV5ExitClient) RecoveryDistinctFrom(approval OwnerFeeSignerPinV1) bool {
	return c != nil && len(approval.Key) == 32 && ownerModeIDsV3(approval.Ref) && approval.Ref != c.recoveryRef && !bytes.Equal(approval.Key, c.recoveryKey) && (!c.closeEnabled || approval.Ref != c.recipientRef && !bytes.Equal(approval.Key, c.recipientKey))
}
func (c *AtomicFeeV5ExitClient) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *AtomicFeeV5ExitClient) bound(l OwnerFeeRecoveryLeaseV5) bool {
	return c != nil && c.http != nil && ownerModeStockV3(c.symbol) && l.Matches(c.symbol, c.writer, l.epoch)
}
func (c *AtomicFeeV5ExitClient) kindAllowed(k string) bool {
	return k == "CANCEL" || c != nil && c.closeEnabled && (k == "WHOLE_PAIRED_CLOSE" || k == "PARTIAL_PAIRED_CLOSE")
}
func (c *AtomicFeeV5ExitClient) checkpoint(l OwnerFeeRecoveryLeaseV5, raw, sig []byte, kind string, now int64) (OwnerFeeCheckpointManifestV5, OwnerFeeExitRecoveryPinV5, error) {
	var cm OwnerFeeCheckpointManifestV5
	var z OwnerFeeExitRecoveryPinV5
	if !c.bound(l) || !c.kindAllowed(kind) || now < 1 || len(raw) == 0 || len(raw) > 8192 || len(sig) != 64 || len(c.checkpointKey) != 32 || !ownerModeDecodeV3(raw, &cm, 8192) || !ed25519.Verify(c.checkpointKey, append([]byte(OwnerFeeCheckpointDomainV5), raw...), sig) || cm.Version != 5 || cm.Lane != OwnerFeeLaneV1 || cm.ReleaseRef != c.release || cm.ReleaseEpoch != c.releaseEpoch || cm.Symbol != c.symbol || cm.WriterID != c.writer || cm.WriterGeneration != l.epoch || !ownerModeIDsV3(cm.CheckpointRef) || cm.SourceSequence < 1 || cm.BookSequence < 1 || !ownerModeDigestsV3(cm.SourceSHA256, cm.BookSHA256) || cm.ObservedUnix < 1 || cm.ObservedUnix > now || cm.ExpiresUnix <= now || cm.ExpiresUnix <= cm.ObservedUnix || cm.ExpiresUnix > 999999999999 {
		return cm, z, ErrAuthority
	}
	p := OwnerFeeExitRecoveryPinV5{OwnerFeeRecoveryPinV5: OwnerFeeRecoveryPinV5{OwnerModeRecoveryPinV3: OwnerModeRecoveryPinV3{ReleaseRef: c.release, Symbol: c.symbol, WriterID: c.writer, CurrentCheckpointRef: cm.CheckpointRef, ReleaseEpoch: c.releaseEpoch, WriterGeneration: l.epoch, CurrentSourceSequence: cm.SourceSequence, CurrentBookSequence: cm.BookSequence, CurrentSourceSHA256: cm.SourceSHA256, CurrentBookSHA256: cm.BookSHA256, LeaseSHA256: ownerModeDigestV3([]byte(l.token)), RecoverySignerRef: c.recoveryRef, CheckpointSignerRef: c.checkpointRef, CheckpointSignerSHA256: ownerModeDigestV3(c.checkpointKey), RecoverySigner: bytes.Clone(c.recoveryKey), ExpiresUnix: cm.ExpiresUnix}, Lane: OwnerFeeLaneV1}}
	if kind != "CANCEL" {
		p.OriginalRecipientSigner = OwnerFeeSignerPinV1{Ref: c.recipientRef, Key: bytes.Clone(c.recipientKey)}
		p.OriginalLeaseSHA256 = c.originalLeaseSHA
	}
	if !ownerModeRecoveryPinValidV3(p.OwnerModeRecoveryPinV3) || !validFeeExitRecipientPinV5(p, kind == "CANCEL") {
		return cm, z, ErrAuthority
	}
	return cm, p, nil
}
func (c *AtomicFeeV5ExitClient) post(ctx context.Context, l OwnerFeeRecoveryLeaseV5, path string, body []byte, reqMax, replyMax int) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !c.bound(l) || len(body) == 0 || len(body) > reqMax {
		return nil, ErrAuthority
	}
	switch path {
	case AtomicFeeV5ExitPath, AtomicFeeV5ExitOriginalPath, AtomicFeeV5ExitObservationPath:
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

func OwnAtomicFeeV5ExitRequest(r AtomicFeeV5ExitRequest) (AtomicFeeV5ExitRequest, error) {
	var z AtomicFeeV5ExitRequest
	if len(r.Symbol) > 64 || len(r.Plan) == 0 || len(r.Plan) > 65536 || len(r.InnerFirstSignature) != 64 || len(r.InnerPolicySignature) != 64 || len(r.OuterFirstSignature) != 64 || len(r.OuterPolicySignature) != 64 || len(r.CheckpointManifest) == 0 || len(r.CheckpointManifest) > 8192 || len(r.CheckpointSignature) != 64 || len(r.CurrentRecipientProof) > 262144 {
		return z, ErrAuthority
	}
	for _, b := range feeExitExtraSignaturesV5(r) {
		if b != nil && len(b) != 64 {
			return z, ErrAuthority
		}
	}
	b, e := json.Marshal(r)
	if e != nil || len(b) > 512<<10 || !ownerModeDecodeV3(b, &z, 512<<10) {
		return AtomicFeeV5ExitRequest{}, ErrAuthority
	}
	p, e := DecodeOwnerFeeExitPlanV1(z.Plan)
	if e != nil {
		return AtomicFeeV5ExitRequest{}, ErrAuthority
	}
	i, e := DecodeAtomicV3ExitPlan(p.InnerExitPlan)
	if e != nil {
		return AtomicFeeV5ExitRequest{}, ErrAuthority
	}
	for _, b := range feeExitExtraSignaturesV5(z) {
		if i.Kind == "CANCEL" && b != nil || i.Kind != "CANCEL" && len(b) != 64 {
			return AtomicFeeV5ExitRequest{}, ErrAuthority
		}
	}
	if i.Kind == "CANCEL" && z.CurrentRecipientProof != nil || i.Kind != "CANCEL" && len(z.CurrentRecipientProof) == 0 {
		return AtomicFeeV5ExitRequest{}, ErrAuthority
	}
	return z, nil
}
func feeExitExtraSignaturesV5(r AtomicFeeV5ExitRequest) [][]byte {
	return [][]byte{r.InnerSecondSignature, r.InnerClearingSignature, r.InnerMatchSignature, r.OuterSecondSignature, r.OuterClearingSignature, r.OuterMatchSignature, r.FirstTermsSignature, r.SecondTermsSignature, r.CurrentRecipientSignature}
}

type AtomicFeeV5ExitSubmittedOriginal struct {
	planSHA string
	raw     []byte
}

func (v AtomicFeeV5ExitSubmittedOriginal) PlanSHA256() string { return v.planSHA }
func (v AtomicFeeV5ExitSubmittedOriginal) UnverifiedOriginal() ([]byte, bool) {
	if len(v.raw) == 0 {
		return nil, false
	}
	return bytes.Clone(v.raw), true
}
func (c *AtomicFeeV5ExitClient) SubmitExitOriginal(ctx context.Context, l OwnerFeeRecoveryLeaseV5, r AtomicFeeV5ExitRequest) (AtomicFeeV5ExitSubmittedOriginal, error) {
	if c == nil || c.journal == nil {
		return AtomicFeeV5ExitSubmittedOriginal{}, ErrAuthority
	}
	if len(r.Plan) == 0 || len(r.Plan) > 1<<20 {
		return AtomicFeeV5ExitSubmittedOriginal{}, ErrAuthority
	}
	defer c.journal.DiscardPermit(ownerModeDigestV3(r.Plan))
	rec := OwnerFeeSignerPinV1{}
	if len(r.CurrentRecipientProof) > 0 {
		rec = OwnerFeeSignerPinV1{Ref: c.recipientRef, Key: c.recipientKey}
	}
	return c.submitExitOriginalWire(ctx, l, r, func(plan, body []byte) bool {
		return c.journal.consume("V5_EXIT", plan, body, ownerModeDigestV3([]byte(l.token)), OwnerFeeSignerPinV1{Ref: c.checkpointRef, Key: c.checkpointKey}, OwnerFeeSignerPinV1{Ref: c.recoveryRef, Key: c.recoveryKey}, rec)
	})
}

// Private transport fixture seam: the exported path always supplies its
// actual durable one-use permit. No alternate exported submission route.
func (c *AtomicFeeV5ExitClient) submitExitOriginalWire(ctx context.Context, l OwnerFeeRecoveryLeaseV5, r AtomicFeeV5ExitRequest, consume func([]byte, []byte) bool) (AtomicFeeV5ExitSubmittedOriginal, error) {
	var z AtomicFeeV5ExitSubmittedOriginal
	if !c.bound(l) || ctx == nil || ctx.Err() != nil || r.Symbol != c.symbol {
		return z, ErrAuthority
	}
	q, e := OwnAtomicFeeV5ExitRequest(r)
	if e != nil {
		return z, e
	}
	p, e := DecodeOwnerFeeExitPlanV1(q.Plan)
	if e != nil {
		return z, ErrAuthority
	}
	i, e := DecodeAtomicV3ExitPlan(p.InnerExitPlan)
	now := time.Now().Unix()
	if e != nil || !c.kindAllowed(i.Kind) || i.ReleaseRef != c.release || i.ReleaseEpoch != c.releaseEpoch || i.Symbol != c.symbol || i.WriterID != c.writer || i.WriterGeneration != l.epoch || i.ObservedUnix > now || i.ExpiresUnix <= now {
		return z, ErrAuthority
	}
	cm, _, e := c.checkpoint(l, q.CheckpointManifest, q.CheckpointSignature, i.Kind, now)
	if e != nil || cm.CheckpointRef != i.CheckpointRef || cm.SourceSequence != i.SourceSequence || cm.BookSequence != i.BookSequence || cm.SourceSHA256 != i.SourceSHA256 || cm.BookSHA256 != i.BookSHA256 || cm.ObservedUnix > i.ObservedUnix || cm.ExpiresUnix < i.ExpiresUnix {
		return z, ErrAuthority
	}
	var current *VerifiedOwnerFeeExitRecipientsV1
	expiry := i.ExpiresUnix
	if i.Kind != "CANCEL" {
		if !l.MatchesCommitment(c.originalLeaseSHA) {
			return z, ErrAuthority
		}
		v, e := VerifyOwnerFeeExitCurrentRecipientsV1(q.Plan, q.CurrentRecipientProof, q.CurrentRecipientSignature, OwnerFeeSignerPinV1{Ref: c.recipientRef, Key: c.recipientKey}, c.originalLeaseSHA, now)
		if e != nil {
			return z, ErrAuthority
		}
		current = &v
		expiry = min(expiry, v.ExpiryUnix())
	}
	body, e := json.Marshal(q)
	if e != nil || len(body) > 512<<10 {
		return z, ErrAuthority
	}
	if consume == nil || !consume(q.Plan, body) {
		return z, ErrUnknown
	}
	v := AtomicFeeV5ExitSubmittedOriginal{planSHA: ownerModeDigestV3(q.Plan)}
	bounded, stop := context.WithDeadline(ctx, time.Unix(expiry, 0))
	defer stop()
	raw, e := c.post(bounded, l, AtomicFeeV5ExitPath, body, 512<<10, 131072)
	if e != nil {
		return v, ErrUnknown
	}
	if _, e = DecodeOwnerFeeExitReceiptV1(raw, q.Plan, current); e != nil || bounded.Err() != nil {
		return v, ErrUnknown
	}
	v.raw = bytes.Clone(raw)
	return v, nil
}
func (c *AtomicFeeV5ExitClient) ReadOriginalOwnerFeeExit(ctx context.Context, l OwnerFeeRecoveryLeaseV5, digest string) ([]byte, error) {
	if !c.bound(l) || !ownerModeValidDigestV3(digest) {
		return nil, ErrAuthority
	}
	b, e := json.Marshal(AtomicFeeV5ExitOriginalRequest{Symbol: c.symbol, PlanSHA256: digest})
	if e != nil {
		return nil, ErrAuthority
	}
	raw, e := c.post(ctx, l, AtomicFeeV5ExitOriginalPath, b, 1024, OwnerFeeExitRecoveryReadMaxV5)
	if e != nil {
		return nil, e
	}
	var q ownerFeeExitRecoveryReadV5
	if !ownerModeReadObjectV3(raw, &q, "version", "lane", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "actionRef", "effectId", "kind", "outerPlanSha256", "innerPlanSha256", "receiptSha256", "receiptBytes", "conservationSha256", "conservationBytes", "preSourceSequence", "preBookSequence", "preSourceSha256", "preBookSha256", "postSourceSequence", "postBookSequence", "postSourceSha256", "postBookSha256", "postSourceBytes", "postBookBytes", "currentSourceSequence", "currentBookSequence", "currentSourceSha256", "currentBookSha256") || q.Version != 5 || q.Lane != OwnerFeeLaneV1 || q.ReleaseRef != c.release || q.ReleaseEpoch != c.releaseEpoch || q.Symbol != c.symbol || q.WriterID != c.writer || q.WriterGeneration != l.epoch || q.OuterPlanSHA256 != digest || !c.kindAllowed(q.Kind) {
		return nil, ErrUnknown
	}
	return raw, nil
}

type AtomicFeeV5ExitObservedOriginal struct {
	pin      OwnerFeeExitRecoveryPinV5
	reply    AtomicFeeV5SignedExitObservationReply
	planSHA  string
	original []byte
	expires  int64
}

func (v AtomicFeeV5ExitObservedOriginal) Evidence() (OwnerFeeExitRecoveryPinV5, AtomicFeeV5SignedExitObservationReply, bool) {
	if len(v.original) == 0 || v.expires <= time.Now().Unix() || v.pin.ExpiresUnix <= time.Now().Unix() {
		return OwnerFeeExitRecoveryPinV5{}, AtomicFeeV5SignedExitObservationReply{}, false
	}
	p := v.pin
	p.RecoverySigner = bytes.Clone(p.RecoverySigner)
	p.OriginalRecipientSigner.Key = bytes.Clone(p.OriginalRecipientSigner.Key)
	return p, AtomicFeeV5SignedExitObservationReply{Reader: bytes.Clone(v.reply.Reader), Manifest: bytes.Clone(v.reply.Manifest), Signature: bytes.Clone(v.reply.Signature)}, true
}
func (v AtomicFeeV5ExitObservedOriginal) MatchesOriginalPlan(digest string) bool {
	return ownerModeValidDigestV3(digest) && digest == v.planSHA && len(v.original) > 0 && v.expires > time.Now().Unix() && v.pin.ExpiresUnix > time.Now().Unix()
}
func (v AtomicFeeV5ExitObservedOriginal) MatchesSubmitted(s AtomicFeeV5ExitSubmittedOriginal) bool {
	return v.MatchesOriginalPlan(s.planSHA) && (len(s.raw) == 0 || bytes.Equal(s.raw, v.original))
}
func (c *AtomicFeeV5ExitClient) ObserveExitOriginal(ctx context.Context, l OwnerFeeRecoveryLeaseV5, r AtomicFeeV5ExitObservationRequest) (AtomicFeeV5ExitObservedOriginal, error) {
	var z AtomicFeeV5ExitObservedOriginal
	if !c.bound(l) || ctx == nil || ctx.Err() != nil || r.Symbol != c.symbol || len(r.Plan) == 0 || len(r.Plan) > 65536 || len(r.CurrentCheckpointManifest) == 0 || len(r.CurrentCheckpointManifest) > 8192 || len(r.CurrentCheckpointSignature) != 64 {
		return z, ErrAuthority
	}
	body, e := json.Marshal(r)
	var q AtomicFeeV5ExitObservationRequest
	if e != nil || len(body) > 512<<10 || !ownerModeDecodeV3(body, &q, 512<<10) {
		return z, ErrAuthority
	}
	p, e := DecodeOwnerFeeExitPlanV1(q.Plan)
	if e != nil {
		return z, ErrAuthority
	}
	i, e := DecodeAtomicV3ExitPlan(p.InnerExitPlan)
	if e != nil || i.Symbol != c.symbol || i.ReleaseRef != c.release || i.ReleaseEpoch != c.releaseEpoch || !c.kindAllowed(i.Kind) {
		return z, ErrAuthority
	}
	_, pin, e := c.checkpoint(l, q.CurrentCheckpointManifest, q.CurrentCheckpointSignature, i.Kind, time.Now().Unix())
	if e != nil {
		return z, e
	}
	bounded, stop := context.WithDeadline(ctx, time.Unix(pin.ExpiresUnix, 0))
	defer stop()
	raw, e := c.post(bounded, l, AtomicFeeV5ExitObservationPath, body, 512<<10, 8<<20)
	if e != nil {
		return z, ErrUnknown
	}
	var reply AtomicFeeV5SignedExitObservationReply
	if !ownerModeDecodeV3(raw, &reply, 8<<20) {
		return z, ErrUnknown
	}
	v, e := VerifyOwnerFeeExitRecoveryV5(pin, q.Plan, reply.Reader, reply.Manifest, reply.Signature, time.Now().Unix())
	if e != nil {
		return z, ErrUnknown
	}
	orig, ok := v.OriginalReceipt()
	exp, good := v.ObservationExpiresUnix()
	if !ok || !good || bounded.Err() != nil || exp <= time.Now().Unix() || pin.ExpiresUnix <= time.Now().Unix() {
		return z, ErrUnknown
	}
	return AtomicFeeV5ExitObservedOriginal{pin, reply, ownerModeDigestV3(q.Plan), orig, exp}, nil
}
