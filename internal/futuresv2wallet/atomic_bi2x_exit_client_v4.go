package futuresv2wallet

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

// Separate configured protected BI2X exit peer role. The shared TLS core
// is private; this client exposes no opening or stock dispatch. Deployment
// must independently provision and pin the actual dedicated exit peer URI,
// trust material, recovery role, current checkpoint and standing reader.
type AtomicBI2XV4ExitClientConfig AtomicBI2XV4ClientConfig

func (AtomicBI2XV4ExitClientConfig) String() string {
	return "private dedicated BI2X V4 exit transport configuration"
}
func (p AtomicBI2XV4ExitClientConfig) GoString() string           { return p.String() }
func (AtomicBI2XV4ExitClientConfig) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type AtomicBI2XV4ExitClient struct{ core *AtomicBI2XV4Client }

func NewAtomicBI2XV4ExitClient(p AtomicBI2XV4ExitClientConfig) (*AtomicBI2XV4ExitClient, error) {
	c, e := newAtomicBI2XV4ScopedClient(AtomicBI2XV4ClientConfig(p), AtomicBI2XV4ExitPath)
	if e != nil {
		return nil, e
	}
	return &AtomicBI2XV4ExitClient{c}, nil
}
func (c *AtomicBI2XV4ExitClient) MatchesBinding(symbol, writer, release string, epoch int64) bool {
	return c != nil && c.core.MatchesBinding(symbol, writer, release, epoch)
}
func (c *AtomicBI2XV4ExitClient) Close() {
	if c != nil && c.core != nil {
		c.core.Close()
	}
}
func (c *AtomicBI2XV4ExitClient) bound(l BI2XAtomicRecoveryLeaseV1) bool {
	return c != nil && c.core.bound(l)
}

// Provisional exact original only; an attempted dispatch must reconcile by
// original bytes and current independently signed read, never retry/release.
type AtomicBI2XV4ExitSubmittedOriginal struct {
	planSHA string
	raw     []byte
}

func (v AtomicBI2XV4ExitSubmittedOriginal) PlanSHA256() string { return v.planSHA }
func (v AtomicBI2XV4ExitSubmittedOriginal) UnverifiedOriginal() ([]byte, bool) {
	if len(v.raw) == 0 {
		return nil, false
	}
	return bytes.Clone(v.raw), true
}
func (v AtomicBI2XV4ExitSubmittedOriginal) matches(planSHA string, raw []byte) bool {
	return v.planSHA != "" && v.planSHA == planSHA && (len(v.raw) == 0 || bytes.Equal(v.raw, raw))
}
func (c *AtomicBI2XV4ExitClient) SubmitExitOriginal(ctx context.Context, l BI2XAtomicRecoveryLeaseV1, r AtomicBI2XV4ExitRequest, observation *BI2XStandingObservationV1) (AtomicBI2XV4ExitSubmittedOriginal, error) {
	var zero AtomicBI2XV4ExitSubmittedOriginal
	if !c.bound(l) || ctx == nil || ctx.Err() != nil || r.Symbol != bi2xAtomicSymbol || len(r.Plan) == 0 || len(r.Plan) > bi2xExitMaxPlanV1 || len(r.FirstSignature) != 64 || len(r.PolicySignature) != 64 || len(r.CheckpointManifest) == 0 || len(r.CheckpointManifest) > 8192 || len(r.CheckpointSignature) != 64 || len(r.ReaderLeaseBytes) > 8192 {
		return zero, ErrAuthority
	}
	for _, sig := range [][]byte{r.SecondSignature, r.ClearingSignature, r.MatchSignature} {
		if len(sig) != 0 && len(sig) != 64 {
			return zero, ErrAuthority
		}
	}
	body, e := json.Marshal(r)
	if e != nil || len(body) > 256<<10 {
		return zero, ErrAuthority
	}
	var q AtomicBI2XV4ExitRequest
	if !ownerModeDecodeV3(body, &q, 256<<10) {
		return zero, ErrAuthority
	}
	marked, e := DecodeBI2XAtomicExitPlanV1(q.Plan)
	if e != nil {
		return zero, ErrAuthority
	}
	p := marked.Plan
	now := time.Now().UTC()
	cm, _, ce := c.core.checkpoint(l, q.CheckpointManifest, q.CheckpointSignature, now.Unix())
	if ce != nil || p.Symbol != bi2xAtomicSymbol || p.ReleaseRef != c.core.release || p.ReleaseEpoch != c.core.releaseEpoch || p.WriterID != c.core.writer || p.WriterGeneration != l.epoch || p.ObservedUnix > now.Unix() || p.ExpiresUnix <= now.Unix() || cm.ObservedUnix > p.ObservedUnix || cm.ExpiresUnix < p.ExpiresUnix || p.CheckpointRef != cm.CheckpointRef || p.SourceSequence != cm.SourceSequence || p.BookSequence != cm.BookSequence || p.SourceSHA256 != cm.SourceSHA256 || p.BookSHA256 != cm.BookSHA256 {
		return zero, ErrAuthority
	}
	expiry := time.Unix(p.ExpiresUnix, 0)
	if p.Kind == "CANCEL" {
		// Exact typed no-mark safety cancellation. Even an otherwise genuine
		// current mark or reader lease is not an input to this action.
		if observation != nil || q.ReaderLeaseBytes != nil || len(q.SecondSignature) != 0 || len(q.ClearingSignature) != 0 || len(q.MatchSignature) != 0 {
			return zero, ErrAuthority
		}
	} else {
		if observation == nil || marked.Mark == nil || len(q.ReaderLeaseBytes) == 0 || len(q.SecondSignature) != 64 || len(q.ClearingSignature) != 64 || len(q.MatchSignature) != 64 || VerifyBI2XAtomicExitMarkV1(marked, *observation, c.core.markRef, c.core.markHost, c.core.readerPolicy, c.core.markKey, now) != nil || !c.core.validOriginalReaderLease(q.ReaderLeaseBytes, *marked.Mark) {
			return zero, ErrAuthority
		}
		expiry = minTimeBI2XExitV4(expiry, time.UnixMilli(marked.Mark.ExpiresMillis))
	}
	v := AtomicBI2XV4ExitSubmittedOriginal{planSHA: ownerModeDigestV3(q.Plan)}
	bound, stop := context.WithDeadline(ctx, expiry)
	defer stop()
	raw, e := c.core.postScoped(bound, l, AtomicBI2XV4ExitPath, body, 256<<10, 8192, true)
	if e != nil {
		return v, ErrUnknown
	}
	if _, e := DecodeBI2XAtomicExitReceiptV1(raw, q.Plan); e != nil {
		return v, ErrUnknown
	}
	v.raw = bytes.Clone(raw)
	return v, nil
}
func minTimeBI2XExitV4(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
func (c *AtomicBI2XV4ExitClient) ReadOriginalBI2XOwnerExit(ctx context.Context, l BI2XAtomicRecoveryLeaseV1, digest string) ([]byte, error) {
	if !c.bound(l) || !ownerModeValidDigestV3(digest) {
		return nil, ErrAuthority
	}
	raw, e := json.Marshal(AtomicBI2XV4ExitOriginalRequest{Symbol: bi2xAtomicSymbol, PlanSHA256: digest})
	if e != nil {
		return nil, ErrAuthority
	}
	return c.core.postScoped(ctx, l, AtomicBI2XV4ExitOriginalPath, raw, 1024, 3<<20, true)
}

type AtomicBI2XV4ObservedExitOriginal struct {
	pin      BI2XAtomicRecoveryPinV1
	reply    AtomicBI2XV4SignedExitObservationReply
	planSHA  string
	original []byte
	expires  int64
}

func (v AtomicBI2XV4ObservedExitOriginal) Evidence() (BI2XAtomicRecoveryPinV1, AtomicBI2XV4SignedExitObservationReply, bool) {
	if len(v.original) == 0 || v.expires <= time.Now().Unix() || v.pin.ExpiresUnix <= time.Now().Unix() {
		return BI2XAtomicRecoveryPinV1{}, AtomicBI2XV4SignedExitObservationReply{}, false
	}
	p := v.pin
	p.RecoverySigner = bytes.Clone(p.RecoverySigner)
	p.OriginalMarkSigner = bytes.Clone(p.OriginalMarkSigner)
	return p, AtomicBI2XV4SignedExitObservationReply{Reader: bytes.Clone(v.reply.Reader), Manifest: bytes.Clone(v.reply.Manifest), Signature: bytes.Clone(v.reply.Signature)}, true
}
func (v AtomicBI2XV4ObservedExitOriginal) Original() ([]byte, bool) {
	if len(v.original) == 0 || v.expires <= time.Now().Unix() || v.pin.ExpiresUnix <= time.Now().Unix() {
		return nil, false
	}
	return bytes.Clone(v.original), true
}
func (v AtomicBI2XV4ObservedExitOriginal) MatchesSubmitted(s AtomicBI2XV4ExitSubmittedOriginal) bool {
	return len(v.original) > 0 && s.matches(v.planSHA, v.original)
}
func (c *AtomicBI2XV4ExitClient) ObserveExit(ctx context.Context, l BI2XAtomicRecoveryLeaseV1, r AtomicBI2XV4ExitObservationRequest) (AtomicBI2XV4ObservedExitOriginal, error) {
	var zero AtomicBI2XV4ObservedExitOriginal
	if !c.bound(l) || ctx == nil || ctx.Err() != nil || r.Symbol != bi2xAtomicSymbol || len(r.Plan) == 0 || len(r.Plan) > bi2xExitMaxPlanV1 || len(r.CurrentCheckpointManifest) == 0 || len(r.CurrentCheckpointManifest) > 8192 || len(r.CurrentCheckpointSignature) != 64 {
		return zero, ErrAuthority
	}
	body, e := json.Marshal(r)
	if e != nil || len(body) > 256<<10 {
		return zero, ErrAuthority
	}
	var q AtomicBI2XV4ExitObservationRequest
	if !ownerModeDecodeV3(body, &q, 256<<10) {
		return zero, ErrAuthority
	}
	_, pin, e := c.core.checkpoint(l, q.CurrentCheckpointManifest, q.CurrentCheckpointSignature, time.Now().Unix())
	if e != nil {
		return zero, e
	}
	p, e := DecodeBI2XAtomicExitPlanV1(q.Plan)
	if e != nil || p.Plan.Symbol != bi2xAtomicSymbol || p.Plan.ReleaseRef != c.core.release || p.Plan.ReleaseEpoch != c.core.releaseEpoch {
		return zero, ErrAuthority
	}
	bound, stop := context.WithDeadline(ctx, time.Unix(pin.ExpiresUnix, 0))
	defer stop()
	raw, e := c.core.postScoped(bound, l, AtomicBI2XV4ExitObservationPath, body, 256<<10, 5<<20, true)
	if e != nil {
		return zero, ErrUnknown
	}
	var reply AtomicBI2XV4SignedExitObservationReply
	if !ownerModeDecodeV3(raw, &reply, 5<<20) {
		return zero, ErrUnknown
	}
	v, e := VerifyBI2XAtomicExitRecoveryV1(pin, q.Plan, reply.Reader, reply.Manifest, reply.Signature, time.Now().Unix())
	if e != nil {
		return zero, ErrUnknown
	}
	original, ok := v.OriginalReceipt()
	expires, good := v.ObservationExpiresUnix()
	if !ok || !good || bound.Err() != nil || expires <= time.Now().Unix() || pin.ExpiresUnix <= time.Now().Unix() {
		return zero, ErrUnknown
	}
	return AtomicBI2XV4ObservedExitOriginal{pin, reply, ownerModeDigestV3(q.Plan), original, expires}, nil
}
