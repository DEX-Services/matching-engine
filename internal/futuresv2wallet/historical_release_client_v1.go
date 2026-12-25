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

// Exactly one protected original order/action and independently approved
// release-only scope. No generic lookup, current trading lease, or live
// mounting. ExecuteEnabled is an external protected role property, not a
// locally issued grant. Recovery-only configuration cannot send a cancel.
type HistoricalReleaseClientConfigV1 struct {
	TLS                                         Config
	ServerSPKISHA256                            string
	Original                                    HistoricalReleasePinV1
	OrderID, ActionRef, CurrentAuthorityRef     string
	CurrentLatestExpiryUnix                     int64
	CurrentRelease, CurrentCheckpoint, Recovery HistoricalReleaseSignerPinV1
	ExecuteEnabled                              bool
}

func (HistoricalReleaseClientConfigV1) String() string {
	return "private historical release-only transport configuration"
}
func (p HistoricalReleaseClientConfigV1) GoString() string           { return p.String() }
func (HistoricalReleaseClientConfigV1) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type HistoricalReleaseClientV1 struct {
	base, writer                                string
	original                                    HistoricalReleasePinV1
	order, action, authority                    string
	horizon                                     int64
	currentRelease, currentCheckpoint, recovery HistoricalReleaseSignerPinV1
	execute, cumulativeFee                      bool
	http                                        *http.Client
}

func NewHistoricalReleaseClientV1(p HistoricalReleaseClientConfigV1) (*HistoricalReleaseClientV1, error) {
	return newHistoricalReleaseClientModeV1(p, false)
}

// Explicitly configured cumulative fee historical release only; the server
// must independently select the identical cumulative recovery verifier.
func NewHistoricalReleaseFeeCumulativeClientV1(p HistoricalReleaseClientConfigV1) (*HistoricalReleaseClientV1, error) {
	return newHistoricalReleaseClientModeV1(p, true)
}
func newHistoricalReleaseClientModeV1(p HistoricalReleaseClientConfigV1, cumulative bool) (*HistoricalReleaseClientV1, error) {
	o := p.Original
	now := time.Now().Unix()
	if !ownerModeIDsV3(o.ReleaseRef, o.OwnerID, o.AuthorityRef, o.CheckpointRef, p.OrderID, p.ActionRef, p.CurrentAuthorityRef) || !writerID.MatchString(o.WriterID) || !writerID.MatchString(p.TLS.Writer) || o.ReleaseEpoch < 1 || o.WriterGeneration < 1 || o.LatestExpiryUnix < 1 || p.CurrentLatestExpiryUnix <= now || !ownerModeDigestsV3(o.AuthoritySHA256, o.LeaseSHA256, p.ServerSPKISHA256) || p.TLS.Symbol != o.Symbol {
		return nil, ErrAuthority
	}
	if !(o.Lane == BI2XAtomicCustodyLaneV1 && o.Symbol == bi2xAtomicSymbol || (o.Lane == NativeStockPlanLaneV1 || o.Lane == OwnerFeeLaneV1) && ownerModeStockV3(o.Symbol)) || cumulative && o.Lane != OwnerFeeLaneV1 {
		return nil, ErrAuthority
	}
	refs := []string{o.OwnerSignerRef, o.ReleaseSignerRef, o.CheckpointSignerRef, p.CurrentRelease.Ref, p.CurrentCheckpoint.Ref, p.Recovery.Ref}
	keys := []ed25519.PublicKey{o.Owner, o.Release, o.Checkpoint, p.CurrentRelease.Key, p.CurrentCheckpoint.Key, p.Recovery.Key}
	for j := range refs {
		if !ownerModeIDsV3(refs[j]) || len(keys[j]) != 32 {
			return nil, ErrAuthority
		}
		keys[j] = bytes.Clone(keys[j])
		if bytes.Equal(keys[j], make([]byte, 32)) {
			return nil, ErrAuthority
		}
	}
	overlap := func(a, b int) bool { return refs[a] == refs[b] || bytes.Equal(keys[a], keys[b]) }
	same := func(a, b int) bool { return refs[a] == refs[b] && bytes.Equal(keys[a], keys[b]) }
	for j := 0; j < 3; j++ {
		for k := 0; k < j; k++ {
			if overlap(j, k) {
				return nil, ErrAuthority
			}
		}
		if overlap(j, 5) || overlap(j, 3) && (j != 1 || !same(j, 3)) || overlap(j, 4) && (j != 2 || !same(j, 4)) {
			return nil, ErrAuthority
		}
	}
	if overlap(3, 4) || overlap(3, 5) || overlap(4, 5) {
		return nil, ErrAuthority
	}
	if p.ExecuteEnabled && (o.AuthorityRef != p.CurrentAuthorityRef || o.WriterID != p.TLS.Writer || o.LatestExpiryUnix <= now || o.LatestExpiryUnix > p.CurrentLatestExpiryUnix || !same(1, 3) || !same(2, 4)) {
		return nil, ErrAuthority
	}
	raw, ok := strings.CutPrefix(p.TLS.Origin, "https://")
	ap, e := netip.ParseAddrPort(raw)
	if !ok || e != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || p.TLS.ServerName != ap.Addr().String() {
		return nil, ErrAuthority
	}
	target, h, e := privateAuthorityTransportWithPin(p.TLS, HistoricalReleaseCancelPathV1, p.ServerSPKISHA256)
	if e != nil {
		return nil, e
	}
	base, ok := strings.CutSuffix(target, HistoricalReleaseCancelPathV1)
	if !ok {
		h.CloseIdleConnections()
		return nil, ErrAuthority
	}
	o.Owner, o.Release, o.Checkpoint = keys[0], keys[1], keys[2]
	return &HistoricalReleaseClientV1{base: base, writer: p.TLS.Writer, original: o, order: p.OrderID, action: p.ActionRef, authority: p.CurrentAuthorityRef, horizon: p.CurrentLatestExpiryUnix, currentRelease: HistoricalReleaseSignerPinV1{refs[3], keys[3]}, currentCheckpoint: HistoricalReleaseSignerPinV1{refs[4], keys[4]}, recovery: HistoricalReleaseSignerPinV1{refs[5], keys[5]}, execute: p.ExecuteEnabled, cumulativeFee: cumulative, http: h}, nil
}
func (c *HistoricalReleaseClientV1) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *HistoricalReleaseClientV1) bound(l HistoricalReleaseLeaseV1) bool {
	return c != nil && c.http != nil && time.Now().Unix() < c.horizon && l.Matches(c.original.Lane, c.original.ReleaseRef, c.original.Symbol, c.authority, c.writer, c.original.ReleaseEpoch, l.generation)
}
func (c *HistoricalReleaseClientV1) exactPlan(raw []byte) (HistoricalReleasePlanV1, error) {
	var z HistoricalReleasePlanV1
	if c == nil || len(raw) == 0 || len(raw) > 16384 {
		return z, ErrAuthority
	}
	p, e := DecodeHistoricalReleasePlanV1(raw)
	o := c.original
	if e != nil || p.Lane != o.Lane || p.ReleaseRef != o.ReleaseRef || p.ReleaseEpoch != o.ReleaseEpoch || p.Symbol != o.Symbol || p.OwnerID != o.OwnerID || p.OrderID != c.order || p.ActionRef != c.action || p.ReleaseAuthorityRef != o.AuthorityRef || p.ReleaseAuthoritySHA256 != o.AuthoritySHA256 || p.CancelWriterID != o.WriterID || p.CancelWriterGeneration != o.WriterGeneration || p.CancelLeaseSHA256 != o.LeaseSHA256 || p.CheckpointRef != o.CheckpointRef || p.ExpiresUnix > o.LatestExpiryUnix {
		return z, ErrAuthority
	}
	return p, nil
}
func (c *HistoricalReleaseClientV1) proofRequest(q HistoricalReleaseCancelRequestV1) (HistoricalReleasePlanV1, HistoricalReleaseProofV1, error) {
	var proof HistoricalReleaseProofV1
	if c == nil || q.Symbol != c.original.Symbol || len(q.OwnerSignature) != 64 || len(q.ReleaseSignature) != 64 || len(q.CheckpointSignature) != 64 {
		return HistoricalReleasePlanV1{}, proof, ErrAuthority
	}
	p, e := c.exactPlan(q.Plan)
	if e != nil {
		return p, proof, e
	}
	return p, HistoricalReleaseProofV1{OwnerSignature: bytes.Clone(q.OwnerSignature), ReleaseSignature: bytes.Clone(q.ReleaseSignature), CheckpointSignature: bytes.Clone(q.CheckpointSignature)}, nil
}
func (c *HistoricalReleaseClientV1) post(ctx context.Context, l HistoricalReleaseLeaseV1, path string, body []byte, reqMax, replyMax int) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !c.bound(l) || len(body) == 0 || len(body) > reqMax {
		return nil, ErrAuthority
	}
	switch path {
	case HistoricalReleaseCancelPathV1, HistoricalReleaseOriginalPathV1, HistoricalReleaseObservationPathV1:
	default:
		return nil, ErrAuthority
	}
	bounded, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	horizon, done := context.WithDeadline(bounded, time.Unix(c.horizon, 0))
	defer done()
	req, e := http.NewRequestWithContext(horizon, http.MethodPost, c.base+path, bytes.NewReader(body))
	if e != nil {
		return nil, ErrAuthority
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(WriterOwnerHeader, l.writer)
	req.Header.Set(WriterEpochHeader, strconv.FormatInt(l.generation, 10))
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
	if e != nil || horizon.Err() != nil || len(raw) == 0 || len(raw) > replyMax || !json.Valid(raw) {
		return nil, ErrUnknown
	}
	return raw, nil
}
func OwnHistoricalReleaseCancelRequestV1(r HistoricalReleaseCancelRequestV1) (HistoricalReleaseCancelRequestV1, error) {
	var q HistoricalReleaseCancelRequestV1
	if len(r.Symbol) > 64 || len(r.Plan) == 0 || len(r.Plan) > 16384 || len(r.OwnerSignature) != 64 || len(r.ReleaseSignature) != 64 || len(r.CheckpointSignature) != 64 {
		return q, ErrAuthority
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > 128<<10 || !ownerModeDecodeV3(raw, &q, 128<<10) {
		return HistoricalReleaseCancelRequestV1{}, ErrAuthority
	}
	return q, nil
}
func (c *HistoricalReleaseClientV1) CheckOriginalRequest(r HistoricalReleaseCancelRequestV1, historical bool) (HistoricalReleasePlanV1, error) {
	q, e := OwnHistoricalReleaseCancelRequestV1(r)
	if e != nil {
		return HistoricalReleasePlanV1{}, e
	}
	p, proof, e := c.proofRequest(q)
	if e != nil {
		return p, e
	}
	now := time.Now().Unix()
	if p.ObservedUnix > now {
		return HistoricalReleasePlanV1{}, ErrAuthority
	}
	if historical {
		now = p.ObservedUnix
	}
	return VerifyHistoricalReleasePlanV1(q.Plan, proof, c.original, now)
}
func (c *HistoricalReleaseClientV1) MatchesCurrentLease(l HistoricalReleaseLeaseV1) bool {
	return c.bound(l)
}
func (c *HistoricalReleaseClientV1) CanExecute(l HistoricalReleaseLeaseV1) bool {
	return c.bound(l) && c.execute && l.generation == c.original.WriterGeneration && l.MatchesCommitment(c.original.LeaseSHA256) && c.writer == c.original.WriterID && c.authority == c.original.AuthorityRef
}

type HistoricalReleaseSubmittedOriginalV1 struct {
	planSHA string
	raw     []byte
}

func (v HistoricalReleaseSubmittedOriginalV1) PlanSHA256() string { return v.planSHA }
func (v HistoricalReleaseSubmittedOriginalV1) UnverifiedOriginal() ([]byte, bool) {
	if len(v.raw) == 0 {
		return nil, false
	}
	return bytes.Clone(v.raw), true
}
func (c *HistoricalReleaseClientV1) SubmitCancelOriginal(ctx context.Context, l HistoricalReleaseLeaseV1, r HistoricalReleaseCancelRequestV1) (HistoricalReleaseSubmittedOriginalV1, error) {
	var z HistoricalReleaseSubmittedOriginalV1
	if !c.CanExecute(l) || ctx == nil || ctx.Err() != nil {
		return z, ErrAuthority
	}
	q, e := OwnHistoricalReleaseCancelRequestV1(r)
	if e != nil {
		return z, e
	}
	p, e := c.CheckOriginalRequest(q, false)
	if e != nil {
		return z, ErrAuthority
	}
	b, e := json.Marshal(q)
	if e != nil || len(b) > 128<<10 {
		return z, ErrAuthority
	}
	v := HistoricalReleaseSubmittedOriginalV1{planSHA: ownerModeDigestV3(q.Plan)}
	bounded, stop := context.WithDeadline(ctx, time.Unix(min(p.ExpiresUnix, c.horizon), 0))
	defer stop()
	raw, e := c.post(bounded, l, HistoricalReleaseCancelPathV1, b, 128<<10, 8192)
	if e != nil {
		return v, ErrUnknown
	}
	if _, e = VerifyHistoricalReleaseReceiptV1(q.Plan, raw); e != nil || bounded.Err() != nil {
		return v, ErrUnknown
	}
	v.raw = bytes.Clone(raw)
	return v, nil
}

// Native original route accepts the entire fixed original canonical plan,
// not a generic digest lookup. This reader seals the plan once and allows
// the existing independent recovery seam to re-read only its exact digest.
type HistoricalReleaseBoundReaderV1 struct {
	client *HistoricalReleaseClientV1
	plan   []byte
	digest string
}

func (c *HistoricalReleaseClientV1) BindOriginalReader(plan []byte) (*HistoricalReleaseBoundReaderV1, error) {
	if len(plan) == 0 || len(plan) > 16384 {
		return nil, ErrAuthority
	}
	plan = bytes.Clone(plan)
	if _, e := c.exactPlan(plan); e != nil {
		return nil, e
	}
	return &HistoricalReleaseBoundReaderV1{c, plan, ownerModeDigestV3(plan)}, nil
}
func (r *HistoricalReleaseBoundReaderV1) ReadOriginalHistoricalRelease(ctx context.Context, l HistoricalReleaseLeaseV1, digest string) ([]byte, error) {
	if r == nil || r.client == nil || digest != r.digest || !r.client.bound(l) {
		return nil, ErrAuthority
	}
	body, e := json.Marshal(HistoricalReleaseOriginalRequestV1{Symbol: r.client.original.Symbol, Plan: r.plan})
	if e != nil || len(body) > 32<<10 {
		return nil, ErrAuthority
	}
	return r.client.post(ctx, l, HistoricalReleaseOriginalPathV1, body, 32<<10, 4<<20)
}
func (c *HistoricalReleaseClientV1) currentPin(l HistoricalReleaseLeaseV1, r HistoricalReleaseObservationRequestV1, now int64) (HistoricalReleaseRecoveryPinV1, error) {
	var z HistoricalReleaseRecoveryPinV1
	if !c.bound(l) {
		return z, ErrAuthority
	}
	cp := HistoricalReleaseCurrentCheckpointPinV1{Lane: c.original.Lane, ReleaseRef: c.original.ReleaseRef, Symbol: c.original.Symbol, AuthorityRef: c.authority, CancelWriterID: c.writer, CancelLeaseSHA256: ownerModeDigestV3([]byte(l.token)), ReleaseEpoch: c.original.ReleaseEpoch, CancelWriterGeneration: l.generation, LatestExpiryUnix: c.horizon, Release: c.currentRelease, Checkpoint: c.currentCheckpoint}
	q, e := VerifyHistoricalReleaseCurrentCheckpointV1(r.CurrentCheckpoint, r.CurrentReleaseSignature, r.CurrentCheckpointSignature, cp, now)
	if e != nil {
		return z, e
	}
	return HistoricalReleaseRecoveryPinV1{Lane: q.Lane, ReleaseRef: q.ReleaseRef, Symbol: q.Symbol, OwnerID: c.original.OwnerID, OrderID: c.order, ActionRef: c.action, ReleaseEpoch: q.ReleaseEpoch, AuthorityRef: q.AuthorityRef, CancelWriterID: q.CancelWriterID, CancelLeaseSHA256: q.CancelLeaseSHA256, CurrentCheckpointRef: q.CurrentCheckpointRef, CancelWriterGeneration: q.CancelWriterGeneration, CurrentSourceSequence: q.CurrentSourceSequence, CurrentBookSequence: q.CurrentBookSequence, CurrentSourceSHA256: q.CurrentSourceSHA256, CurrentBookSHA256: q.CurrentBookSHA256, RecoverySignerRef: c.recovery.Ref, CurrentCheckpointSignerRef: c.currentCheckpoint.Ref, CurrentCheckpointSignerSHA256: ownerModeDigestV3(c.currentCheckpoint.Key), CurrentReleaseSignerRef: c.currentRelease.Ref, CurrentReleaseSignerSHA256: ownerModeDigestV3(c.currentRelease.Key), RecoverySigner: bytes.Clone(c.recovery.Key), ExpiresUnix: q.ExpiresUnix}, nil
}

type HistoricalReleaseObservedOriginalV1 struct {
	pin         HistoricalReleaseRecoveryPinV1
	originalPin HistoricalReleasePinV1
	proof       HistoricalReleaseProofV1
	reply       HistoricalReleaseSignedObservationReplyV1
	planSHA     string
	original    []byte
	expires     int64
	cumulative  bool
}

func (v HistoricalReleaseObservedOriginalV1) Evidence() (HistoricalReleaseRecoveryPinV1, HistoricalReleasePinV1, HistoricalReleaseProofV1, HistoricalReleaseSignedObservationReplyV1, bool) {
	if len(v.original) == 0 || v.expires <= time.Now().Unix() || v.pin.ExpiresUnix <= time.Now().Unix() {
		return HistoricalReleaseRecoveryPinV1{}, HistoricalReleasePinV1{}, HistoricalReleaseProofV1{}, HistoricalReleaseSignedObservationReplyV1{}, false
	}
	p, o, q := v.pin, v.originalPin, v.proof
	p.RecoverySigner = bytes.Clone(p.RecoverySigner)
	o.Owner, o.Release, o.Checkpoint = bytes.Clone(o.Owner), bytes.Clone(o.Release), bytes.Clone(o.Checkpoint)
	q.OwnerSignature, q.ReleaseSignature, q.CheckpointSignature = bytes.Clone(q.OwnerSignature), bytes.Clone(q.ReleaseSignature), bytes.Clone(q.CheckpointSignature)
	return p, o, q, HistoricalReleaseSignedObservationReplyV1{Reader: bytes.Clone(v.reply.Reader), Manifest: bytes.Clone(v.reply.Manifest), Signature: bytes.Clone(v.reply.Signature)}, true
}
func (v HistoricalReleaseObservedOriginalV1) MatchesOriginalPlan(digest string) bool {
	return ownerModeValidDigestV3(digest) && digest == v.planSHA && len(v.original) > 0 && v.expires > time.Now().Unix() && v.pin.ExpiresUnix > time.Now().Unix()
}
func (v HistoricalReleaseObservedOriginalV1) MatchesSubmitted(s HistoricalReleaseSubmittedOriginalV1) bool {
	return v.MatchesOriginalPlan(s.planSHA) && (len(s.raw) == 0 || bytes.Equal(s.raw, v.original))
}
func (v HistoricalReleaseObservedOriginalV1) CumulativeFeeSource() bool {
	return v.cumulative && v.MatchesOriginalPlan(v.planSHA)
}
func (c *HistoricalReleaseClientV1) ObserveOriginal(ctx context.Context, l HistoricalReleaseLeaseV1, r HistoricalReleaseObservationRequestV1) (HistoricalReleaseObservedOriginalV1, error) {
	var z HistoricalReleaseObservedOriginalV1
	if !c.bound(l) || ctx == nil || ctx.Err() != nil || len(r.CurrentCheckpoint) == 0 || len(r.CurrentCheckpoint) > 8192 || len(r.CurrentCheckpointSignature) != 64 || len(r.CurrentReleaseSignature) != 64 {
		return z, ErrAuthority
	}
	q, e := OwnHistoricalReleaseCancelRequestV1(r.HistoricalReleaseCancelRequestV1)
	if e != nil {
		return z, e
	}
	r.HistoricalReleaseCancelRequestV1 = q
	r.CurrentCheckpoint, r.CurrentCheckpointSignature, r.CurrentReleaseSignature = bytes.Clone(r.CurrentCheckpoint), bytes.Clone(r.CurrentCheckpointSignature), bytes.Clone(r.CurrentReleaseSignature)
	p, proof, e := c.proofRequest(q)
	if e != nil || p.ObservedUnix > time.Now().Unix() {
		return z, ErrAuthority
	}
	if _, e = VerifyHistoricalReleasePlanV1(q.Plan, proof, c.original, p.ObservedUnix); e != nil {
		return z, ErrAuthority
	}
	pin, e := c.currentPin(l, r, time.Now().Unix())
	if e != nil {
		return z, e
	}
	body, e := json.Marshal(r)
	if e != nil || len(body) > 128<<10 {
		return z, ErrAuthority
	}
	bounded, stop := context.WithDeadline(ctx, time.Unix(pin.ExpiresUnix, 0))
	defer stop()
	raw, e := c.post(bounded, l, HistoricalReleaseObservationPathV1, body, 128<<10, 6<<20)
	if e != nil {
		return z, ErrUnknown
	}
	var reply HistoricalReleaseSignedObservationReplyV1
	if !ownerModeDecodeV3(raw, &reply, 6<<20) {
		return z, ErrUnknown
	}
	var v HistoricalReleaseVerifiedRecoveryV1
	if c.cumulativeFee {
		v, e = VerifyHistoricalReleaseFeeCumulativeRecoveryV1(pin, c.original, proof, q.Plan, reply.Reader, reply.Manifest, reply.Signature, time.Now().Unix())
	} else {
		v, e = VerifyHistoricalReleaseRecoveryV1(pin, c.original, proof, q.Plan, reply.Reader, reply.Manifest, reply.Signature, time.Now().Unix())
	}
	if e != nil {
		return z, ErrUnknown
	}
	orig, ok := v.OriginalReceipt()
	exp, good := v.ObservationExpiresUnix()
	if !ok || !good || bounded.Err() != nil || exp <= time.Now().Unix() || pin.ExpiresUnix <= time.Now().Unix() {
		return z, ErrUnknown
	}
	return HistoricalReleaseObservedOriginalV1{pin, c.original, proof, reply, ownerModeDigestV3(q.Plan), orig, exp, c.cumulativeFee}, nil
}
