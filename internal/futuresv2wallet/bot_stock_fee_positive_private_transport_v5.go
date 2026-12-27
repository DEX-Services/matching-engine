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
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
)

const StockFeeBotPositivePrivatePathV5 = "/internal/v5/futures/fee/bot/positive"
const StockFeeBotPositivePrivateRequestMaxV5 = 32 << 20
const StockFeeBotPositivePrivateResponseMaxV5 = 2 << 20

type StockFeeBotPositivePrivateRequestV5 struct {
	Version                       int    `json:"version"`
	DispatchOriginal              []byte `json:"dispatchOriginal"`
	GrantOriginal                 []byte `json:"grantOriginal"`
	GrantSignature                []byte `json:"grantSignature"`
	BindingOriginal               []byte `json:"bindingOriginal"`
	BindingSignature              []byte `json:"bindingSignature"`
	RegistryCurrentOriginal       []byte `json:"registryCurrentOriginal"`
	PreadmissionApprovalOriginal  []byte `json:"preadmissionApprovalOriginal"`
	PreadmissionApprovalSignature []byte `json:"preadmissionApprovalSignature"`
	EffectOriginals               []byte `json:"effectOriginals"`
	PublicationApprovalOriginal   []byte `json:"publicationApprovalOriginal"`
	PublicationApprovalSignature  []byte `json:"publicationApprovalSignature"`
}
type StockFeeBotPositivePrivatePreadmissionReceiptV5 struct {
	Version                 int    `json:"version"`
	Kind                    string `json:"kind"`
	PlanRef                 string `json:"planRef"`
	ApprovalSHA256          string `json:"approvalSha256"`
	EnrollmentSHA256        string `json:"laneEnrollmentSha256"`
	DurableChildClaimSHA256 string `json:"durableChildClaimSha256"`
	EffectsSHA256           string `json:"effectsSha256"`
	DispatchSHA256          string `json:"dispatchSha256"`
	ExpiresUnix             int64  `json:"expiresUnix"`
	NativeTxID              string `json:"nativeTxId"`
	Executed                bool   `json:"executed"`
}
type StockFeeBotPositivePrivatePublicationReceiptV5 struct {
	Version            int    `json:"version"`
	Kind               string `json:"kind"`
	PlanRef            string `json:"planRef"`
	PreadmissionSHA256 string `json:"preadmissionSha256"`
	PublicationSHA256  string `json:"publicationApprovalSha256"`
	ActiveGrantSHA256  string `json:"activeGrantSha256"`
	Destination        string `json:"destination"`
	GrantEpoch         int64  `json:"grantEpoch"`
	PriorDispatch      int64  `json:"priorDispatch"`
	ExpiresUnix        int64  `json:"expiresUnix"`
	NativeTxID         string `json:"nativeTxId"`
	Published          bool   `json:"published"`
}
type StockFeeBotPositivePrivateResponseV5 struct {
	Version          int                                             `json:"version"`
	Kind             string                                          `json:"kind"`
	RequestSHA256    string                                          `json:"requestSha256"`
	Preadmission     StockFeeBotPositivePrivatePreadmissionReceiptV5 `json:"preadmission"`
	Publication      StockFeeBotPositivePrivatePublicationReceiptV5  `json:"publication"`
	TerminalOriginal []byte                                          `json:"terminalOriginal"`
}

type StockFeeBotPositivePrivatePinsV5 struct {
	Binding                 StockFeeBotOpenBindingPinsV5
	Registry                StockFeeBotCurrentRegistryPinsV5
	Preadmission            StockFeeBotPreadmissionPinsV5
	PreadmissionCommitments StockFeeBotPreadmissionCommitmentsV5
	Publication             StockFeeBotPublicationApprovalPinsV5
	PreadmissionSHA256      string
}
type VerifiedStockFeeBotPositivePrivateRequestV5 struct {
	request             StockFeeBotPositivePrivateRequestV5
	raw                 []byte
	scope               StockFeeBotOpenScopeV5
	binding             StockFeeBotOpenBindingEvidenceV5
	plan                OwnerFeePlanV1
	preadmit            StockFeeBotPreadmissionApprovalV5
	publication         StockFeeBotPublicationApprovalV5
	pubPins             StockFeeBotPublicationApprovalPinsV5
	approvalSHA, pubSHA string
	checked, expires    int64
}

func stockFeeBotPositivePrivateRequestBoundV5(r StockFeeBotPositivePrivateRequestV5) bool {
	return r.Version == 5 && len(r.DispatchOriginal) > 0 && len(r.DispatchOriginal) <= 2<<20 && len(r.RegistryCurrentOriginal) > 0 && len(r.RegistryCurrentOriginal) <= 20<<20 && len(r.GrantOriginal) > 0 && len(r.GrantOriginal) <= 16384 && len(r.GrantSignature) == 64 && len(r.BindingOriginal) > 0 && len(r.BindingOriginal) <= 16384 && len(r.BindingSignature) == 64 && len(r.PreadmissionApprovalOriginal) > 0 && len(r.PreadmissionApprovalOriginal) <= 16384 && len(r.PreadmissionApprovalSignature) == 64 && len(r.EffectOriginals) > 0 && len(r.EffectOriginals) <= 384<<10 && len(r.PublicationApprovalOriginal) > 0 && len(r.PublicationApprovalOriginal) <= 8192 && len(r.PublicationApprovalSignature) == 64
}
func EncodeStockFeeBotPositivePrivateRequestV5(r StockFeeBotPositivePrivateRequestV5) ([]byte, error) {
	if !stockFeeBotPositivePrivateRequestBoundV5(r) {
		return nil, ErrOwnerModeInvalidV3
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > StockFeeBotPositivePrivateRequestMaxV5 {
		return nil, ErrOwnerModeInvalidV3
	}
	return raw, nil
}
func DecodeStockFeeBotPositivePrivateRequestV5(raw []byte) (StockFeeBotPositivePrivateRequestV5, error) {
	var z StockFeeBotPositivePrivateRequestV5
	var r StockFeeBotPositivePrivateRequestV5
	if !ownerModeDecodeV3(raw, &r, StockFeeBotPositivePrivateRequestMaxV5) || !stockFeeBotPositivePrivateRequestBoundV5(r) {
		return z, ErrOwnerModeInvalidV3
	}
	return r, nil
}
func stockFeeBotPrivateSameSignerV5(a, b OwnerFeeSignerPinV1) bool {
	return a.Ref == b.Ref && bytes.Equal(a.Key, b.Key)
}

func stockFeeBotPositivePrivateRolesV5(p StockFeeBotPositivePrivatePinsV5) bool {
	e, r := p.Registry.Enrollment, p.Registry.Registry
	if len(e.Makers) == 0 || len(e.Makers) > 64 || len(p.Publication.OtherSigners) == 0 || len(p.Publication.OtherSigners) > 96 ||
		!stockFeeBotPrivateSameSignerV5(p.Binding.Grant, e.Grant) || !stockFeeBotPrivateSameSignerV5(p.Binding.Binding, e.Binding) ||
		!stockFeeBotPrivateSameSignerV5(p.Publication.Signer, e.Publication) {
		return false
	}
	s := p.Registry.Scope
	refs := map[string]bool{s.Root.OwnerID: true, s.WorkerID: true, s.Head.WriterID: true, StockFeeBotNativeExecutorRoleV5: true,
		StockFeeBotOriginalReaderRoleV5: true, StockFeeBotPublicationRoleV5: true, StockFeeBotPublicationApprovalWriterRoleV5: true,
		StockFeeBotPreadmissionWriterRoleV5: true, "bitdx_futures_v2_wallet_authority": true, "bitdx_futures_v3_fee_publication_caller": true,
		"bitdx_futures_v3_fee_atomic_executor": true, "bitdx_futures_v3_fee_exit_executor": true, "bitdx_futures_v2_atomic_bot_executor": true}
	// The publication proof signer is the one in the preadmission authority
	// roster, not the separate database principal which records that proof.
	keys := map[string]bool{}
	for _, x := range []OwnerFeeSignerPinV1{e.Enrollment, e.Grant, e.Binding, e.RegistryReader, e.Owner, e.Policy, e.CurrentRecipient, e.Checkpoint, e.Publication, r.Inception, r.Physical, r.Child, r.Claim} {
		if !feeSignerPinGoodV1(x) || refs[x.Ref] || keys[string(x.Key)] {
			return false
		}
		refs[x.Ref], keys[string(x.Key)] = true, true
	}
	makerKeys := map[string]string{}
	for _, x := range e.Makers {
		if !feeSignerPinGoodV1(x) || refs[x.Ref] || keys[string(x.Key)] {
			return false
		}
		if k, ok := makerKeys[x.Ref]; ok && k != string(x.Key) {
			return false
		}
		makerKeys[x.Ref] = string(x.Key)
	}
	for ref, key := range makerKeys {
		if keys[key] {
			return false
		}
		refs[ref], keys[key] = true, true
	}
	for _, ref := range []string{e.EnrollmentRef, e.StockReleaseApprovalRef, e.FeeScopeApprovalRef, p.Binding.GrantApprovalRef,
		p.Binding.BindingApprovalRef, s.RegistryReaderApprovalRef, r.InceptionApprovalRef, r.PhysicalApprovalRef, r.ChildApprovalRef, r.ClaimApprovalRef} {
		refs[ref] = true
	}
	a := p.Preadmission
	return feeSignerPinGoodV1(a.Signer) && !refs[a.Signer.Ref] && !keys[string(a.Signer.Key)] &&
		ownerModeIDsV3(a.ApprovalRef) && a.ApprovalRef != a.Signer.Ref && !refs[a.ApprovalRef]
}

// OwnStockFeeBotPositivePrivatePinsV5 makes the fixed private source roster
// independent of any caller-owned key slices. Live verification still checks
// all originally signed facts at the current decision.
func OwnStockFeeBotPositivePrivatePinsV5(p StockFeeBotPositivePrivatePinsV5) (StockFeeBotPositivePrivatePinsV5, bool) {
	if !p.Registry.Scope.valid() || p.Binding.Scope != p.Registry.Scope || p.PreadmissionCommitments.Scope != p.Registry.Scope ||
		!ownerModeValidDigestV3(p.PreadmissionSHA256) || !stockFeeBotPositivePrivateRolesV5(p) {
		return StockFeeBotPositivePrivatePinsV5{}, false
	}
	e, r := &p.Registry.Enrollment, &p.Registry.Registry
	for _, pin := range []*OwnerFeeSignerPinV1{&p.Binding.Grant, &p.Binding.Binding, &e.Enrollment, &e.Grant, &e.Binding, &e.RegistryReader,
		&e.Owner, &e.Policy, &e.CurrentRecipient, &e.Checkpoint, &e.Publication, &r.Inception, &r.Physical, &r.Child, &r.Claim,
		&p.Preadmission.Signer, &p.Publication.Signer} {
		pin.Key = bytes.Clone(pin.Key)
	}
	e.Makers = append([]OwnerFeeSignerPinV1(nil), e.Makers...)
	p.Publication.OtherSigners = append([]OwnerFeeSignerPinV1(nil), p.Publication.OtherSigners...)
	for i := range e.Makers {
		e.Makers[i].Key = bytes.Clone(e.Makers[i].Key)
	}
	for i := range p.Publication.OtherSigners {
		p.Publication.OtherSigners[i].Key = bytes.Clone(p.Publication.OtherSigners[i].Key)
	}
	return p, true
}

func stockFeeBotPositivePrivateEconomicsV5(q AtomicFeeV5CurrentOpenRequest, outer OwnerFeePlanV1, en StockFeeBotEnrollmentPinsV5, recipient VerifiedOwnerFeeCurrentRecipientsV1, h ConditionalProtectionHeadV1, now int64) (OwnerFeeCheckpointManifestV5, bool) {
	z := OwnerFeeCheckpointManifestV5{}
	i, err := DecodeOwnerModePlanV3(outer.InnerPlan)
	if err != nil || len(i.Fills) == 0 || len(i.Fills) > 64 || len(en.Makers) != len(i.Fills) || len(q.InnerMakers) != len(i.Fills) || len(q.FeeMakers) != len(i.Fills) ||
		now < i.ObservedUnix || now >= i.ExpiresUnix || i.MatchableQtyRaw <= 0 || i.RefusalReason != "" ||
		!feeVerifyV1(en.Owner, "BITDX_FUTURES_V3_OWNER_PLAN_V1\n", outer.InnerPlan, q.InnerOwnerSignature) ||
		!feeVerifyV1(en.Policy, "BITDX_FUTURES_V3_POLICY_PLAN_V1\n", outer.InnerPlan, q.InnerPolicySignature) ||
		!feeVerifyV1(en.Checkpoint, OwnerFeeCheckpointDomainV5, q.CheckpointManifest, q.CheckpointSignature) {
		return z, false
	}
	owners := map[string]OwnerFeeSignerPinV1{i.Intent.OwnerID: en.Owner}
	roleOwners := map[string]string{en.Owner.Ref: i.Intent.OwnerID}
	for j, f := range i.Fills {
		m := en.Makers[j]
		c := q.InnerMakers[j]
		if f.MakerOwnerID == i.Intent.OwnerID || c.EffectID != f.Effect.EffectID ||
			!feeVerifyV1(m, "BITDX_FUTURES_V3_MAKER_PLAN_V1\n"+c.EffectID+"\n"+f.MakerOwnerID+"\n", outer.InnerPlan, c.Signature) {
			return z, false
		}
		if k, ok := owners[f.MakerOwnerID]; ok && !stockFeeBotPrivateSameSignerV5(k, m) {
			return z, false
		}
		if ownerID, ok := roleOwners[m.Ref]; ok && ownerID != f.MakerOwnerID {
			return z, false
		}
		owners[f.MakerOwnerID], roleOwners[m.Ref] = m, f.MakerOwnerID
	}
	if !recipient.VerifyPlanProof(OwnerFeePlanProofV1{OwnerSignature: q.OuterOwnerSignature, PolicySignature: q.OuterPolicySignature, TakerTermsSignature: q.TakerTermsSignature, Makers: q.FeeMakers}, en.Policy, en.Checkpoint, owners, now) {
		return z, false
	}
	cp, e := recipient.DecodeCheckpoint(q.CheckpointManifest)
	if e != nil || cp.CheckpointRef != h.CheckpointRef || cp.ReleaseRef != h.ReleaseRef || cp.ReleaseEpoch != h.ReleaseEpoch || cp.Symbol != h.Symbol ||
		cp.WriterID != h.WriterID || cp.WriterGeneration != h.WriterGeneration || cp.SourceSequence != h.SourceSequence || cp.BookSequence != h.BookSequence ||
		cp.SourceSHA256 != h.SourceSHA256 || cp.BookSHA256 != h.BookSHA256 || cp.ObservedUnix <= 0 || cp.ObservedUnix > now || cp.ExpiresUnix <= now {
		return z, false
	}
	for _, f := range outer.Fills {
		if f.MakerAllocation.FeeRaw > 0 || f.TakerAllocation.FeeRaw > 0 {
			return cp, true
		}
	}
	return z, false
}

func VerifyStockFeeBotPositivePrivateRequestV5(p StockFeeBotPositivePrivatePinsV5, raw []byte, now int64) (VerifiedStockFeeBotPositivePrivateRequestV5, error) {
	var z VerifiedStockFeeBotPositivePrivateRequestV5
	bad := ErrOwnerModeInvalidV3
	p, pinsOK := OwnStockFeeBotPositivePrivatePinsV5(p)
	if now <= 0 || !pinsOK {
		return z, bad
	}
	r, e := DecodeStockFeeBotPositivePrivateRequestV5(raw)
	if e != nil {
		return z, e
	}
	raw = bytes.Clone(raw)
	b, e := VerifyStockFeeBotOpenBindingV5(p.Binding, r.DispatchOriginal, r.GrantOriginal, r.GrantSignature, r.BindingOriginal, r.BindingSignature, now)
	if e != nil {
		return z, e
	}
	g, binding, gs, bs, ok := b.Manifest()
	if !ok {
		return z, bad
	}
	var q AtomicFeeV5CurrentOpenRequest
	if !ownerModeDecodeV3(r.DispatchOriginal, &q, 2<<20) {
		return z, bad
	}
	outer, e := decodeOwnerFeePlanRecipientModeV1(q.Plan, true)
	if e != nil {
		return z, e
	}
	recipient, e := VerifyOwnerFeeCurrentRecipientProofV1(q.Plan, q.CurrentRecipientProof, q.CurrentRecipientSignature, p.Registry.Enrollment.CurrentRecipient, p.Registry.Scope.Head.LeaseSHA256, now)
	if e != nil {
		return z, e
	}
	cp, economicsOK := stockFeeBotPositivePrivateEconomicsV5(q, outer, p.Registry.Enrollment, recipient, p.Registry.Scope.Head, now)
	if !economicsOK || g.ExpiresUnix > min(recipient.ExpiryUnix(), cp.ExpiresUnix) {
		return z, bad
	}
	reg, e := VerifyStockFeeBotCurrentRegistryOriginalV5(p.Registry, r.RegistryCurrentOriginal, r.DispatchOriginal, now)
	if e != nil {
		return z, e
	}
	read, _, snapshot, comm, regExpires, claim, ok := reg.OriginalCommitments()
	c := p.PreadmissionCommitments
	var rows []struct {
		Kind           string `json:"kind"`
		Raw            []byte `json:"raw"`
		Signature      []byte `json:"signature"`
		RegisteredUnix int64  `json:"registeredUnix"`
	}
	var rd struct {
		ObservedUnix int64 `json:"observedUnix"`
	}
	if !ok || comm != g.Bytes || c.Bytes != comm || c.GrantEvidenceSHA256 != gs || c.BindingEvidenceSHA256 != bs || c.DurableChildClaimSHA256 != claim || json.Unmarshal(snapshot, &rows) != nil || len(rows) != 5 || rows[0].Kind != "ROOT" || rows[4].Kind != "CLAIM" ||
		ownerModeDigestV3(rows[0].Raw) != c.Scope.LaneEnrollmentSHA256 || ownerModeDigestV3(rows[0].Signature) != c.EnrollmentSignatureSHA256 || ownerModeDigestV3(append(bytes.Clone(rows[4].Raw), rows[4].Signature...)) != claim ||
		json.Unmarshal(read, &rd) != nil || c.NotBeforeUnix != max(rd.ObservedUnix, rows[4].RegisteredUnix, g.IssuedUnix, binding.IssuedUnix) || c.ExpiresUnix > min(regExpires, g.ExpiresUnix, binding.ExpiresUnix, recipient.ExpiryUnix(), cp.ExpiresUnix, p.Registry.Enrollment.ApprovedUntilUnix) || ownerModeDigestV3(r.PreadmissionApprovalOriginal) != p.PreadmissionSHA256 {
		return z, bad
	}
	pv, e := VerifyStockFeeBotPreadmissionApprovalV5(p.Preadmission, c, outer.InnerPlan, r.EffectOriginals, r.PreadmissionApprovalOriginal, r.PreadmissionApprovalSignature, now)
	if e != nil {
		return z, e
	}
	a, _, ok := pv.OriginalEffects()
	if !ok || a.ExpiresUnix != c.ExpiresUnix {
		return z, bad
	}
	pub := p.Publication
	if pub.Head != p.Registry.Scope.Head || pub.WorkerID != p.Registry.Scope.WorkerID || pub.PlanRef != a.PlanRef || pub.PreadmissionSHA256 != p.PreadmissionSHA256 || pub.OuterPlanSHA256 != g.Bytes.OuterPlanSHA256 || pub.GrantEvidenceSHA256 != gs || pub.BindingEvidenceSHA256 != bs || pub.PriorDispatch != a.PreDispatch {
		return z, bad
	}
	ev, e := VerifyStockFeeBotPublicationApprovalV5(pub, r.PublicationApprovalOriginal, r.PublicationApprovalSignature, now)
	if e != nil {
		return z, e
	}
	pa, _, _, ok := ev.Original()
	if !ok || pa.ExpiresUnix > a.ExpiresUnix || pa.ObservedUnix < max(a.ObservedUnix, cp.ObservedUnix, g.IssuedUnix, binding.IssuedUnix) {
		return z, bad
	}
	horizon := min(a.ExpiresUnix, pa.ExpiresUnix, regExpires, g.ExpiresUnix, binding.ExpiresUnix, recipient.ExpiryUnix(), cp.ExpiresUnix)
	if horizon <= now {
		return z, bad
	}
	return VerifiedStockFeeBotPositivePrivateRequestV5{r, raw, g.Scope, b, outer, a, pa, pub, p.PreadmissionSHA256, pub.PublicationSHA256, now, horizon}, nil
}
func (v VerifiedStockFeeBotPositivePrivateRequestV5) Originals() (StockFeeBotPositivePrivateRequestV5, []byte, bool) {
	if v.checked <= 0 || len(v.raw) == 0 {
		return StockFeeBotPositivePrivateRequestV5{}, nil, false
	}
	r, e := DecodeStockFeeBotPositivePrivateRequestV5(v.raw)
	return r, bytes.Clone(v.raw), e == nil
}
func (v VerifiedStockFeeBotPositivePrivateRequestV5) ExpiresUnix() int64            { return v.expires }
func (v VerifiedStockFeeBotPositivePrivateRequestV5) Scope() StockFeeBotOpenScopeV5 { return v.scope }
func stockFeeBotPrivateXIDV5(s string) bool {
	if len(s) == 0 || len(s) > 20 || s[0] == '0' {
		return false
	}
	n, e := strconv.ParseUint(s, 10, 64)
	return e == nil && n >= 3 && strconv.FormatUint(n, 10) == s
}
func (v VerifiedStockFeeBotPositivePrivateRequestV5) MatchPreadmission(r StockFeeBotPositivePrivatePreadmissionReceiptV5, now int64) bool {
	a := v.preadmit
	return v.checked > 0 && now >= v.checked && now < v.expires && r.Version == 1 && r.Kind == "STOCK_FEE_V5_BOT_PREADMISSION_ONLY" && r.PlanRef == a.PlanRef && r.ApprovalSHA256 == v.approvalSHA && r.EnrollmentSHA256 == a.Scope.LaneEnrollmentSHA256 && r.DurableChildClaimSHA256 == a.DurableChildClaimSHA256 && r.EffectsSHA256 == a.EffectsSHA256 && r.DispatchSHA256 == a.Bytes.DispatchSHA256 && r.ExpiresUnix == a.ExpiresUnix && stockFeeBotPrivateXIDV5(r.NativeTxID) && !r.Executed
}
func (v VerifiedStockFeeBotPositivePrivateRequestV5) MatchPublication(r StockFeeBotPositivePrivatePublicationReceiptV5, prior StockFeeBotPositivePrivatePreadmissionReceiptV5, now int64) bool {
	a, p := v.publication, v.pubPins
	return v.MatchPreadmission(prior, now) && r.Version == 1 && r.Kind == "STOCK_FEE_V5_BOT_PUBLICATION_APPROVAL_ONLY" && r.PlanRef == a.PlanRef && r.PreadmissionSHA256 == prior.ApprovalSHA256 && r.PublicationSHA256 == v.pubSHA && r.ActiveGrantSHA256 == p.GrantSHA256 && r.Destination == a.Destination && r.GrantEpoch == a.GrantEpoch && r.PriorDispatch == a.PriorDispatch && r.ExpiresUnix == a.ExpiresUnix && stockFeeBotPrivateXIDV5(r.NativeTxID) && r.NativeTxID != prior.NativeTxID && !r.Published
}
func (v VerifiedStockFeeBotPositivePrivateRequestV5) MatchResult(raw []byte, now int64) (StockFeeBotPositivePrivateResponseV5, error) {
	var z StockFeeBotPositivePrivateResponseV5
	var r StockFeeBotPositivePrivateResponseV5
	if !ownerModeDecodeV3(raw, &r, StockFeeBotPositivePrivateResponseMaxV5) || r.Version != 5 || r.Kind != "STOCK_FEE_V5_BOT_POSITIVE_PRIVATE_ORIGINAL" || r.RequestSHA256 != ownerModeDigestV3(v.raw) || !v.MatchPublication(r.Publication, r.Preadmission, now) {
		return z, ErrOwnerModeInvalidV3
	}
	t, e := MatchStockFeeBotNativeOpenTerminalV5(r.TerminalOriginal, v.binding, v.plan, v.preadmit.PreDispatch, now)
	if e != nil || !stockFeeBotPrivateXIDV5(t.NativeTxID) || t.NativeTxID == r.Preadmission.NativeTxID || t.NativeTxID == r.Publication.NativeTxID ||
		t.DecisionUnix < max(v.checked, v.preadmit.ObservedUnix, v.publication.ObservedUnix) || t.DecisionUnix >= v.expires || t.ExpiresUnix > v.expires {
		return z, ErrOwnerModeInvalidV3
	}
	return r, nil
}

// StockFeeBotPositivePrivateClientConfigV5 names one independently authorized
// writer, wallet peer, and existing original-reader identity. It is never
// decoded from an order or a remote response.
type StockFeeBotPositivePrivateClientConfigV5 struct {
	TLS                                 Config
	Pins                                StockFeeBotPositivePrivatePinsV5
	DispatchPins                        StockFeeBotDispatchStopPinsV5
	DispatchProof                       StockFeeBotDispatchStopProofV5
	AttemptDirectory                    string
	Server, Writer, Reader, NativeActor StockFeeBotOriginalTLSIdentityV5
}

func (StockFeeBotPositivePrivateClientConfigV5) String() string {
	return "fixed stock fee BOT private execution configuration"
}
func (c StockFeeBotPositivePrivateClientConfigV5) GoString() string { return c.String() }
func (StockFeeBotPositivePrivateClientConfigV5) MarshalJSON() ([]byte, error) {
	return nil, ErrAuthority
}

// One private request per stable root and existing private attempt directory.
// A process restart, an expired proof or an unknown response never permits
// resubmission. The separate native current STOP fence remains mandatory.
type StockFeeBotPositivePrivateClientV5 struct {
	mu                            sync.Mutex
	closed, attempted, finished   bool
	target, origin                string
	writer, reader, server, actor StockFeeBotOriginalTLSIdentityV5
	http                          *http.Client
	pins                          StockFeeBotPositivePrivatePinsV5
	clock                         func() time.Time
	attempt                       stockFeeBotPositivePrivateAttemptV5
	durable                       stockFeeBotPositiveDurableAttemptV5
	dir                           string
	dispatchPins                  StockFeeBotDispatchStopPinsV5
	dispatchProof                 StockFeeBotDispatchStopProofV5
}

type stockFeeBotPositivePrivateAttemptV5 struct {
	scope                         StockFeeBotOpenScopeV5
	commit                        StockFeeBotPreadmissionCommitmentsV5
	plan, pub, pubSig, terminal   string
	preDispatch, started, expires int64
}

func (*StockFeeBotPositivePrivateClientV5) String() string {
	return "fixed stock fee BOT private execution client"
}
func (c *StockFeeBotPositivePrivateClientV5) GoString() string { return c.String() }

func stockFeeBotPositivePrivateProofSPKIV5(p StockFeeBotPositivePrivatePinsV5) (map[string]bool, bool) {
	e, r := p.Registry.Enrollment, p.Registry.Registry
	pins := []OwnerFeeSignerPinV1{p.Binding.Grant, p.Binding.Binding, e.Enrollment, e.Grant, e.Binding, e.RegistryReader, e.Owner, e.Policy, e.CurrentRecipient, e.Checkpoint, e.Publication, r.Inception, r.Physical, r.Child, r.Claim, p.Preadmission.Signer, p.Publication.Signer}
	pins = append(pins, e.Makers...)
	pins = append(pins, p.Publication.OtherSigners...)
	m := make(map[string]bool, len(pins))
	for _, k := range pins {
		if !feeSignerPinGoodV1(k) {
			return nil, false
		}
		d, err := x509.MarshalPKIXPublicKey(k.Key)
		if err != nil || len(d) == 0 {
			return nil, false
		}
		m[ownerModeDigestV3(d)] = true
	}
	return m, true
}

func stockFeeBotPositivePrivateTLSRosterV5(c StockFeeBotPositivePrivateClientConfigV5, proof map[string]bool) bool {
	keys, certs, uris := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, p := range []StockFeeBotOriginalTLSIdentityV5{c.Server, c.Writer, c.Reader, c.NativeActor} {
		if !validIdentityURI(p.URI) || !ownerModeDigestsV3(p.CertificateSHA256, p.SPKISHA256) || proof[p.SPKISHA256] ||
			keys[p.SPKISHA256] || certs[p.CertificateSHA256] || uris[p.URI] {
			return false
		}
		keys[p.SPKISHA256], certs[p.CertificateSHA256], uris[p.URI] = true, true, true
	}
	return true
}

func stockFeeBotPositivePrivateLeafV5(leaf *x509.Certificate, id StockFeeBotOriginalTLSIdentityV5, now time.Time) bool {
	if leaf == nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || len(leaf.URIs) != 1 || leaf.URIs[0] == nil || !exactIdentity(leaf, id.URI) {
		return false
	}
	der, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	return err == nil && bytes.Equal(der, leaf.RawSubjectPublicKeyInfo) && ownerModeDigestV3(leaf.Raw) == id.CertificateSHA256 && ownerModeDigestV3(der) == id.SPKISHA256
}

// Own the new authority pins; they must agree with the original separately
// configured registry roster and remain distinct from all execution roles.
func ownStockFeeBotPositiveDispatchV5(p StockFeeBotPositivePrivatePinsV5, d StockFeeBotDispatchStopPinsV5, q StockFeeBotDispatchStopProofV5) (StockFeeBotDispatchStopPinsV5, StockFeeBotDispatchStopProofV5, bool) {
	var z StockFeeBotDispatchStopPinsV5
	var none StockFeeBotDispatchStopProofV5
	if !reflect.DeepEqual(d.Registry, p.Registry) || len(d.AdditionalAuthorities) > 64 || len(d.AdditionalApprovalRefs) > 64 ||
		len(q.RegistryOriginal) > 20<<20 || len(q.DispatchOriginal) > 2<<20 || len(q.RowOriginal) > 32768 || len(q.ObserverOriginal) > 16384 || len(q.ObserverSignature) != 64 ||
		d.Expected.Kind != StockFeeBotDispatchAdmissionKindV5 || d.Expected.Role != StockFeeBotDispatchAdmissionRoleV5 ||
		d.PriorExpected != nil || d.PriorAuthority.Ref != "" || len(d.PriorAuthority.Key) != 0 || d.PriorObserver.Ref != "" || len(d.PriorObserver.Key) != 0 || d.PriorObserverApprovalRef != "" || d.PriorApprovedUntilUnix != 0 ||
		len(q.PriorRowOriginal) != 0 || len(q.PriorObserverOriginal) != 0 || len(q.PriorObserverSignature) != 0 {
		return z, none, false
	}
	keys, ok := stockFeeBotPositivePrivateProofSPKIV5(p)
	if !ok {
		return z, none, false
	}
	refs := map[string]bool{p.Preadmission.Signer.Ref: true, p.Preadmission.ApprovalRef: true, p.Binding.GrantApprovalRef: true, p.Binding.BindingApprovalRef: true}
	for _, x := range p.Publication.OtherSigners {
		refs[x.Ref] = true
	}
	for _, x := range []OwnerFeeSignerPinV1{d.Authority, d.Observer} {
		if !feeSignerPinGoodV1(x) {
			return z, none, false
		}
		b, e := x509.MarshalPKIXPublicKey(x.Key)
		if e != nil || keys[ownerModeDigestV3(b)] || refs[x.Ref] {
			return z, none, false
		}
	}
	if refs[d.Expected.ApprovalRef] || refs[d.ObserverApprovalRef] {
		return z, none, false
	}
	d.Registry = p.Registry
	d.Authority.Key, d.Observer.Key = bytes.Clone(d.Authority.Key), bytes.Clone(d.Observer.Key)
	d.AdditionalAuthorities = append([]OwnerFeeSignerPinV1(nil), d.AdditionalAuthorities...)
	for i := range d.AdditionalAuthorities {
		if !feeSignerPinGoodV1(d.AdditionalAuthorities[i]) {
			return z, none, false
		}
		d.AdditionalAuthorities[i].Key = bytes.Clone(d.AdditionalAuthorities[i].Key)
	}
	for _, ref := range d.AdditionalApprovalRefs {
		if !ownerModeIDsV3(ref) {
			return z, none, false
		}
	}
	d.AdditionalApprovalRefs = append([]string(nil), d.AdditionalApprovalRefs...)
	return d, cloneStockFeeBotDispatchStopProofV5(q), true
}

func stockFeeBotPositiveAttemptForV5(p StockFeeBotPositivePrivatePinsV5, v VerifiedStockFeeBotPositivePrivateRequestV5, d StockFeeBotDispatchStopPinsV5, q StockFeeBotDispatchStopProofV5, origin string, server, writer, reader, actor StockFeeBotOriginalTLSIdentityV5, now int64) (stockFeeBotPositiveDurableAttemptV5, bool) {
	var z stockFeeBotPositiveDurableAttemptV5
	d, q, ok := ownStockFeeBotPositiveDispatchV5(p, d, q)
	if !ok {
		return z, false
	}
	proof, e := VerifyStockFeeBotDispatchStopCommittedV5(d, q, now)
	a, row, o, exact, ok := proof.OriginalsAt(now)
	r, raw, valid := v.Originals()
	if e != nil || !ok || !valid || a.Kind != StockFeeBotDispatchAdmissionKindV5 || a.Role != StockFeeBotDispatchAdmissionRoleV5 || a.AdmissionSHA256 != "" || a.ClaimSHA256 != p.PreadmissionCommitments.DurableChildClaimSHA256 ||
		a.PlanRef != p.Publication.PlanRef || a.DispatchSHA256 != p.PreadmissionCommitments.Bytes.DispatchSHA256 || a.RootSHA256 != v.Scope().Root.RootSHA256 ||
		!bytes.Equal(r.DispatchOriginal, exact.DispatchOriginal) || !bytes.Equal(r.RegistryCurrentOriginal, exact.RegistryOriginal) || now < v.checked || now >= v.expires {
		return z, false
	}
	keys, ok := stockFeeBotPositivePrivateProofSPKIV5(p)
	if !ok {
		return z, false
	}
	for _, x := range append([]OwnerFeeSignerPinV1{d.Authority, d.Observer}, d.AdditionalAuthorities...) {
		key, e := x509.MarshalPKIXPublicKey(x.Key)
		if e != nil {
			return z, false
		}
		keys[ownerModeDigestV3(key)] = true
	}
	if !stockFeeBotPositivePrivateTLSRosterV5(StockFeeBotPositivePrivateClientConfigV5{Server: server, Writer: writer, Reader: reader, NativeActor: actor}, keys) {
		return z, false
	}
	z = stockFeeBotPositiveDurableAttemptV5{Version: 5, Kind: "STOCK_FEE_V5_BOT_PRIVATE_DURABLE_ATTEMPT", Scope: v.Scope(), Commit: p.PreadmissionCommitments, PlanRef: a.PlanRef,
		RequestSHA256: ownerModeDigestV3(raw), AuthoritySHA256: ownerModeDigestV3(row.AuthorityOriginal), AdmissionRowSHA256: ownerModeDigestV3(exact.RowOriginal),
		CommittedObserverSHA256: ownerModeDigestV3(exact.ObserverOriginal), CommittedObserverSignatureSHA256: ownerModeDigestV3(exact.ObserverSignature),
		AdmissionTransactionID: row.TransactionID, PublicationSHA256: ownerModeDigestV3(r.PublicationApprovalOriginal), PublicationSignatureSHA256: ownerModeDigestV3(r.PublicationApprovalSignature),
		PreDispatch: p.Publication.PriorDispatch, StartedUnix: now, ExpiresUnix: min(v.ExpiresUnix(), a.ExpiresUnix, o.ExpiresUnix), RequestExpiresUnix: v.ExpiresUnix(), Origin: origin, Server: server, Writer: writer, Reader: reader, NativeActor: actor}
	return z, z.valid()
}

// NewStockFeeBotPositivePrivateClientV5 creates a stopped, unmounted
// transport; it does not issue a request or choose any authority pins.
func NewStockFeeBotPositivePrivateClientV5(c StockFeeBotPositivePrivateClientConfigV5, enabled bool) (*StockFeeBotPositivePrivateClientV5, error) {
	now := time.Now().UTC()
	if !enabled {
		return nil, ErrAuthority
	}
	p, ok := OwnStockFeeBotPositivePrivatePinsV5(c.Pins)
	if !ok || !stockMixedManualBoundTLSV1(c.TLS) || c.TLS.WalletURI != c.Server.URI || c.TLS.WriterURI != c.Writer.URI ||
		c.TLS.Symbol != p.Registry.Scope.Head.Symbol || c.TLS.Writer != p.Registry.Scope.Head.WriterID ||
		now.Unix() >= min(p.Registry.Scope.RegistryReadExpiresUnix, p.Registry.Enrollment.ApprovedUntilUnix, p.Preadmission.ApprovedUntilUnix, p.PreadmissionCommitments.ExpiresUnix, p.Publication.ApprovedUntilUnix) {
		return nil, ErrAuthority
	}
	d, q, ok := ownStockFeeBotPositiveDispatchV5(p, c.DispatchPins, c.DispatchProof)
	if !ok {
		return nil, ErrAuthority
	}
	verified, err := VerifyStockFeeBotDispatchStopCommittedV5(d, q, now.Unix())
	_, _, _, _, valid := verified.OriginalsAt(now.Unix())
	if err != nil || !valid {
		return nil, ErrAuthority
	}
	root, fd, err := bi2xFencedAttemptRootV8(c.AttemptDirectory)
	if err != nil {
		return nil, ErrAuthority
	}
	root.Close()
	fd.Close()
	origin, ok := strings.CutPrefix(c.TLS.Origin, "https://")
	ip, err := netip.ParseAddrPort(origin)
	if !ok || err != nil || ip.String() != origin || !ip.Addr().Is4() || ip.Port() == 0 || (!ip.Addr().IsPrivate() && !ip.Addr().IsLoopback()) || c.TLS.ServerName != ip.Addr().String() {
		return nil, ErrAuthority
	}
	keys, ok := stockFeeBotPositivePrivateProofSPKIV5(p)
	if !ok || !stockFeeBotPositivePrivateTLSRosterV5(c, keys) {
		return nil, ErrAuthority
	}
	c.TLS.WriterCertPEM, c.TLS.WriterKeyPEM, c.TLS.ServerCAPEM = bytes.Clone(c.TLS.WriterCertPEM), bytes.Clone(c.TLS.WriterKeyPEM), bytes.Clone(c.TLS.ServerCAPEM)
	leaf, err := tls.X509KeyPair(c.TLS.WriterCertPEM, c.TLS.WriterKeyPEM)
	if err != nil || !stockFeeBotPositivePrivateLeafV5(leaf.Leaf, c.Writer, now) {
		return nil, ErrAuthority
	}
	target, h, err := privateAuthorityTransportWithPin(c.TLS, StockFeeBotPositivePrivatePathV5, c.Server.SPKISHA256)
	if err != nil {
		return nil, err
	}
	tr, ok := h.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil {
		return nil, ErrAuthority
	}
	prev, peer := tr.TLSClientConfig.VerifyConnection, c.Server
	tr.TLSClientConfig.MaxVersion = tls.VersionTLS13
	tr.TLSClientConfig.VerifyConnection = func(st tls.ConnectionState) error {
		if st.Version != tls.VersionTLS13 || prev == nil || prev(st) != nil || len(st.PeerCertificates) == 0 || !stockFeeBotPositivePrivateLeafV5(st.PeerCertificates[0], peer, time.Now().UTC()) {
			return ErrAuthority
		}
		return nil
	}
	tr.DisableKeepAlives = true
	tr.ForceAttemptHTTP2 = false
	tr.ResponseHeaderTimeout = 13 * time.Second
	h.Timeout = 15 * time.Second
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &StockFeeBotPositivePrivateClientV5{target: target, origin: c.TLS.Origin, writer: c.Writer, reader: c.Reader, server: c.Server, actor: c.NativeActor, http: h, pins: p, clock: time.Now, dir: c.AttemptDirectory, dispatchPins: d, dispatchProof: q}, nil
}

func (c *StockFeeBotPositivePrivateClientV5) Close() {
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

// Execute only accepts the immutable signed candidate. It never retries a
// POST, even after a network failure, non-OK response, or bad original.
func (c *StockFeeBotPositivePrivateClientV5) Execute(ctx context.Context, raw []byte) (StockFeeBotPositivePrivateResponseV5, error) {
	var zero StockFeeBotPositivePrivateResponseV5
	if c == nil || ctx == nil || ctx.Err() != nil || c.clock == nil || len(raw) < 1 || len(raw) > StockFeeBotPositivePrivateRequestMaxV5 {
		return zero, ErrAuthority
	}
	raw = bytes.Clone(raw)
	c.mu.Lock()
	if c.closed || c.attempted || c.http == nil {
		c.mu.Unlock()
		return zero, ErrUnknown
	}
	checkedAt := c.clock()
	checked := checkedAt.Unix()
	v, err := VerifyStockFeeBotPositivePrivateRequestV5(c.pins, raw, checked)
	if err != nil || v.Scope() != c.pins.Registry.Scope {
		c.mu.Unlock()
		return zero, ErrAuthority
	}
	durable, valid := stockFeeBotPositiveAttemptForV5(c.pins, v, c.dispatchPins, c.dispatchProof, c.origin, c.server, c.writer, c.reader, c.actor, checked)
	if !valid {
		c.mu.Unlock()
		return zero, ErrAuthority
	}
	dst := durable.ExpiresUnix
	bound, stop := context.WithTimeout(ctx, time.Unix(dst, 0).Sub(checkedAt))
	defer stop()
	req, err := http.NewRequestWithContext(bound, http.MethodPost, c.target, bytes.NewReader(raw))
	if err != nil {
		c.mu.Unlock()
		return zero, ErrAuthority
	}
	req.GetBody = nil
	req.Close = true
	req.Header.Set("Content-Type", "application/json")
	before := c.clock().Unix()
	if before < checked || before >= dst || bound.Err() != nil {
		c.mu.Unlock()
		return zero, ErrAuthority
	}
	// Reverify complete authority at the actual before-send clock; a
	// newly supplied STOP or expired observer cannot become an admission.
	durable, valid = stockFeeBotPositiveAttemptForV5(c.pins, v, c.dispatchPins, c.dispatchProof, c.origin, c.server, c.writer, c.reader, c.actor, before)
	if !valid || durable.ExpiresUnix != dst {
		c.mu.Unlock()
		return zero, ErrAuthority
	}
	c.attempt = durable.attempt()
	c.durable = durable
	c.attempted = true
	if claimStockFeeBotPositiveAttemptV5(c.dir, durable) != nil {
		c.finished = true
		c.mu.Unlock()
		return zero, ErrUnknown
	}
	if now := c.clock().Unix(); now < before || now >= dst || bound.Err() != nil || !verifyStockFeeBotPositiveAttemptV5(c.dir, durable) {
		c.finished = true
		c.mu.Unlock()
		return zero, ErrUnknown
	}
	c.mu.Unlock()
	var terminalSHA string
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.attempt.terminal = terminalSHA
		c.finished = true
	}()
	res, err := c.http.Do(req)
	if err != nil {
		return zero, ErrUnknown
	}
	defer res.Body.Close()
	m, params, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || m != "application/json" || len(params) != 0 || res.StatusCode != http.StatusOK || !stockFeeBotPositivePrivateResponseHeadersV5(res.Header) ||
		res.ContentLength == 0 || res.ContentLength > StockFeeBotPositivePrivateResponseMaxV5 {
		return zero, ErrUnknown
	}
	original, err := io.ReadAll(io.LimitReader(res.Body, StockFeeBotPositivePrivateResponseMaxV5+1))
	after := c.clock().Unix()
	if err != nil || len(original) == 0 || len(original) > StockFeeBotPositivePrivateResponseMaxV5 || (res.ContentLength >= 0 && res.ContentLength != int64(len(original))) || bound.Err() != nil || after < before || after >= dst {
		return zero, ErrUnknown
	}
	result, err := v.MatchResult(original, after)
	t, ok := stockFeeBotPositiveTerminalShapeV5(result.TerminalOriginal)
	if err != nil || !ok || t.DecisionUnix < before || t.DecisionUnix >= dst || t.ExpiresUnix > durable.RequestExpiresUnix {
		return zero, ErrUnknown
	}
	if end := c.clock().Unix(); end < after || end >= dst || bound.Err() != nil || !verifyStockFeeBotPositiveAttemptV5(c.dir, durable) {
		return zero, ErrUnknown
	}
	terminalSHA = ownerModeDigestV3(result.TerminalOriginal)
	return result, nil
}

func stockFeeBotPositivePrivateResponseHeadersV5(h http.Header) bool {
	return len(h.Values("Content-Type")) == 1 && len(h.Values("Content-Encoding")) == 0 &&
		len(h.Values("Cache-Control")) == 1 && h.Get("Cache-Control") == "private, no-store" &&
		len(h.Values("Set-Cookie")) == 0 && len(h.Values("Location")) == 0
}

// StockFeeBotPositivePrivateRecoveryV5 wraps the earlier, independently
// appointed protected original-read client, not the execution connection.
type StockFeeBotPositivePrivateRecoveryV5 struct {
	read                          *StockFeeBotOriginalPrivateClientV5
	origin                        string
	writer, reader, server, actor StockFeeBotOriginalTLSIdentityV5
}

func (*StockFeeBotPositivePrivateRecoveryV5) String() string {
	return "fixed stock fee BOT private historical recovery"
}
func (r *StockFeeBotPositivePrivateRecoveryV5) GoString() string { return r.String() }

func NewStockFeeBotPositivePrivateRecoveryV5(cfg StockFeeBotOriginalPrivateClientConfigV5) (*StockFeeBotPositivePrivateRecoveryV5, error) {
	r, err := NewStockFeeBotOriginalPrivateClientV5(cfg)
	if err != nil {
		return nil, err
	}
	return &StockFeeBotPositivePrivateRecoveryV5{r, cfg.TLS.Origin, cfg.NativeWriter,
		StockFeeBotOriginalTLSIdentityV5{cfg.TLS.WriterURI, cfg.ReaderCertificateSHA256, cfg.ReaderSPKISHA256},
		StockFeeBotOriginalTLSIdentityV5{cfg.TLS.WalletURI, cfg.ServerCertificateSHA256, cfg.ServerSPKISHA256}, cfg.NativeActor}, nil
}
func (r *StockFeeBotPositivePrivateRecoveryV5) Close() {
	if r != nil && r.read != nil {
		r.read.Close()
	}
}

func stockFeeBotPositivePrivateOriginalMatchesV5(a stockFeeBotPositivePrivateAttemptV5, p StockFeeBotOriginalPinsV5, h StockFeeBotOriginalApprovalV5) bool {
	d, b := h.Original, a.commit.Bytes
	return p.Binding.Scope == a.scope && h.PlanRef == a.plan && h.Current.Head.ReleaseRef == a.scope.Head.ReleaseRef && h.Current.Head.ReleaseEpoch == a.scope.Head.ReleaseEpoch && h.Current.Head.Symbol == a.scope.Head.Symbol &&
		d.RootSHA256 == a.scope.Root.RootSHA256 && d.LaneEnrollmentSHA256 == a.scope.LaneEnrollmentSHA256 && d.LaneEnrollmentSignatureSHA256 == a.commit.EnrollmentSignatureSHA256 &&
		d.DispatchSHA256 == b.DispatchSHA256 && d.CheckpointSHA256 == b.CheckpointSHA256 && d.CheckpointSignatureSHA256 == b.CheckpointSignatureSHA256 &&
		d.GrantEvidenceSHA256 == a.commit.GrantEvidenceSHA256 && d.BindingEvidenceSHA256 == a.commit.BindingEvidenceSHA256 &&
		d.RegistryReadProofSHA256 == a.scope.RegistryReadProofSHA256 && d.RegistrySnapshotSHA256 == a.scope.RegistrySnapshotSHA256 && d.DurableChildClaimSHA256 == a.commit.DurableChildClaimSHA256 &&
		d.PublicationApprovalSHA256 == a.pub && d.PublicationSignatureSHA256 == a.pubSig && d.PreDispatch == a.preDispatch && a.expires > a.started && d.DecisionUnix >= a.started && d.DecisionUnix < a.expires &&
		(a.terminal == "" || d.TerminalSHA256 == a.terminal)
}

// RecoverOriginal never treats a missing or mismatched archive as proof that
// no execution took place. It performs only the existing protected read.
func (c *StockFeeBotPositivePrivateClientV5) RecoverOriginal(ctx context.Context, bound *StockFeeBotPositivePrivateRecoveryV5) (VerifiedStockFeeBotRetainedOriginalV5, error) {
	var zero VerifiedStockFeeBotRetainedOriginalV5
	if c == nil || bound == nil || bound.read == nil || ctx == nil || ctx.Err() != nil {
		return zero, ErrAuthority
	}
	c.mu.Lock()
	if c.closed || !c.attempted || !c.finished || c.origin != bound.origin || c.writer != bound.writer || c.reader != bound.reader || c.server != bound.server || c.actor != bound.actor ||
		!stockFeeBotPositivePrivateOriginalMatchesV5(c.attempt, bound.read.pins, bound.read.approval) || !verifyStockFeeBotPositiveAttemptV5(c.dir, c.durable) || !stockFeeBotPositiveActualRecoveryReaderV5(bound, c.reader) {
		c.mu.Unlock()
		return zero, ErrUnknown
	}
	a, marker, dir := c.attempt, c.durable, c.dir
	c.mu.Unlock()
	v, err := bound.read.ReadAndVerifyHistoricalOriginal(ctx)
	t, _, ok := v.Terminal()
	d := bound.read.approval.Original
	if err != nil || !ok || t.Scope != a.scope || t.PlanRef != a.plan || t.NativeTxID != d.NativeTxID || t.DecisionUnix != d.DecisionUnix || t.DecisionUnix >= marker.ExpiresUnix || t.ExpiresUnix > marker.RequestExpiresUnix || ctx.Err() != nil || !verifyStockFeeBotPositiveAttemptV5(dir, marker) {
		return zero, ErrUnknown
	}
	return v, nil
}

// Recovery-only, after process restart. No writer key, connection or send
// method can be obtained from this independently configured public binding.
type StockFeeBotPositiveDurableRecoveryConfigV5 struct {
	Pins                                StockFeeBotPositivePrivatePinsV5
	DispatchPins                        StockFeeBotDispatchStopPinsV5
	DispatchProof                       StockFeeBotDispatchStopProofV5
	AttemptDirectory, Origin            string
	Server, Writer, Reader, NativeActor StockFeeBotOriginalTLSIdentityV5
}

func stockFeeBotPositiveActualRecoveryReaderV5(bound *StockFeeBotPositivePrivateRecoveryV5, id StockFeeBotOriginalTLSIdentityV5) bool {
	if bound == nil || bound.read == nil {
		return false
	}
	c := bound.read
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.http == nil {
		return false
	}
	tr, ok := c.http.Transport.(*http.Transport)
	return ok && tr.TLSClientConfig != nil && tr.TLSClientConfig.GetClientCertificate == nil && len(tr.TLSClientConfig.Certificates) == 1 &&
		stockFeeBotPositivePrivateLeafV5(tr.TLSClientConfig.Certificates[0].Leaf, id, time.Now().UTC())
}
func RecoverStockFeeBotPositiveDurableAttemptV5(ctx context.Context, c StockFeeBotPositiveDurableRecoveryConfigV5, raw []byte, bound *StockFeeBotPositivePrivateRecoveryV5) (VerifiedStockFeeBotRetainedOriginalV5, error) {
	var zero VerifiedStockFeeBotRetainedOriginalV5
	if ctx == nil || ctx.Err() != nil || bound == nil || bound.read == nil || len(raw) == 0 || len(raw) > StockFeeBotPositivePrivateRequestMaxV5 {
		return zero, ErrAuthority
	}
	p, ok := OwnStockFeeBotPositivePrivatePinsV5(c.Pins)
	if !ok {
		return zero, ErrAuthority
	}
	m, ok := readStockFeeBotPositiveAttemptV5(c.AttemptDirectory, p.Registry.Scope)
	if !ok || m.StartedUnix > time.Now().Unix() || ownerModeDigestV3(raw) != m.RequestSHA256 {
		return zero, ErrUnknown
	}
	// Historical verification only, pinned to the original immutable
	// attempt clock; no live current permit can escape this function.
	v, e := VerifyStockFeeBotPositivePrivateRequestV5(p, raw, m.StartedUnix)
	want, valid := stockFeeBotPositiveAttemptForV5(p, v, c.DispatchPins, c.DispatchProof, c.Origin, c.Server, c.Writer, c.Reader, c.NativeActor, m.StartedUnix)
	if e != nil || !valid || want != m || bound.origin != m.Origin || bound.server != m.Server || bound.writer != m.Writer || bound.reader != m.Reader || bound.actor != m.NativeActor ||
		!stockFeeBotPositiveActualRecoveryReaderV5(bound, m.Reader) || !stockFeeBotPositivePrivateOriginalMatchesV5(m.attempt(), bound.read.pins, bound.read.approval) {
		return zero, ErrUnknown
	}
	got, e := bound.read.ReadAndVerifyHistoricalOriginal(ctx)
	t, _, ok := got.Terminal()
	d := bound.read.approval.Original
	if e != nil || !ok || t.Scope != m.Scope || t.PlanRef != m.PlanRef || t.NativeTxID != d.NativeTxID || t.DecisionUnix != d.DecisionUnix || t.DecisionUnix < m.StartedUnix ||
		t.DecisionUnix >= m.ExpiresUnix || t.ExpiresUnix > m.RequestExpiresUnix || ctx.Err() != nil || !verifyStockFeeBotPositiveAttemptV5(c.AttemptDirectory, m) {
		return zero, ErrUnknown
	}
	return got, nil
}
