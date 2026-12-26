package futuresv2wallet

import (
	"bytes"
	"encoding/json"
)

const (
	StockFeeBotGrantDomainV5   = "BITDX_FUTURES_STOCK_FEE_V5_BOT_OPEN_GRANT_V1\n"
	StockFeeBotBindingDomainV5 = "BITDX_FUTURES_STOCK_FEE_V5_BOT_ROOT_BINDING_V1\n"
	StockFeeBotGrantRoleV5     = "STOCK_FEE_V5_BOT_OPEN_GRANT_V1"
	StockFeeBotBindingRoleV5   = "STOCK_FEE_V5_BOT_ROOT_BINDING_V1"
	stockFeeBotAdmissionMaxV5  = 16384
)

// One independently admitted, fixed stock fee MARKET IOC child. The actual
// native root/window/child/worker records must be read by the protected
// admission authority; no expected scope is accepted from the wire request.
type StockFeeBotOpenScopeV5 struct {
	Root                      BotNativePriorRootIdentityV1 `json:"root"`
	Strategy                  string                       `json:"strategy"`
	Head                      ConditionalProtectionHeadV1  `json:"head"`
	LaneEnrollmentSHA256      string                       `json:"laneEnrollmentSha256"` // exact independently admitted V5 BOT enrollment, never old V3 registry authority
	InceptionEvidenceSHA256   string                       `json:"inceptionEvidenceSha256"`
	ChildPlanSHA256           string                       `json:"childPlanSha256"`
	CycleBindingSHA256        string                       `json:"cycleBindingSha256"`
	ChildEvidenceSHA256       string                       `json:"childEvidenceSha256"`
	ChildRegisteredUnix       int64                        `json:"childRegisteredUnix"`
	WorkerID                  string                       `json:"workerId"`
	WorkerGeneration          int64                        `json:"workerGeneration"`
	WorkerLeaseSHA256         string                       `json:"workerLeaseSha256"`
	WorkerEvidenceSHA256      string                       `json:"workerEvidenceSha256"`
	WorkerRegisteredUnix      int64                        `json:"workerRegisteredUnix"`
	RegistryWindowRef         string                       `json:"registryWindowRef"`
	RegistryReaderApprovalRef string                       `json:"registryReaderApprovalRef"`
	RegistrySnapshotSHA256    string                       `json:"registrySnapshotSha256"`
	RegistryReadProofSHA256   string                       `json:"registryReadProofSha256"`
	RegistryReadExpiresUnix   int64                        `json:"registryReadExpiresUnix"`
	ClientID                  string                       `json:"clientId"`
	OrderID                   string                       `json:"orderId"`
}

func (s StockFeeBotOpenScopeV5) valid() bool {
	h := s.Head
	return s.Root.Valid() && (s.Strategy == "futures_dca" || s.Strategy == "futures_twap") &&
		h.ReleaseRef == s.Root.ReleaseRef && h.ReleaseEpoch == s.Root.ReleaseEpoch && h.Symbol == s.Root.Symbol &&
		ownerModeIDsV3(h.WriterID, h.CheckpointRef, s.WorkerID, s.RegistryWindowRef, s.RegistryReaderApprovalRef, s.ClientID, s.OrderID) &&
		ownerModeDigestsV3(h.LeaseSHA256, h.SourceSHA256, h.BookSHA256, s.LaneEnrollmentSHA256, s.InceptionEvidenceSHA256, s.ChildPlanSHA256, s.CycleBindingSHA256, s.ChildEvidenceSHA256, s.WorkerLeaseSHA256, s.WorkerEvidenceSHA256, s.RegistrySnapshotSHA256, s.RegistryReadProofSHA256) &&
		h.WriterGeneration > 0 && h.SourceSequence > 0 && h.BookSequence > 0 && s.WorkerGeneration > 0 && h.WriterID != s.WorkerID && h.LeaseSHA256 != s.WorkerLeaseSHA256 &&
		s.ChildRegisteredUnix > 0 && s.WorkerRegisteredUnix > 0 && s.RegistryReadExpiresUnix > max(s.ChildRegisteredUnix, s.WorkerRegisteredUnix) && s.RegistryReadExpiresUnix <= 999999999999 &&
		s.RegistryWindowRef != s.RegistryReaderApprovalRef && s.OrderID == OwnerModeOrderIDV3(s.Root.Symbol, s.Root.ReleaseRef, s.Root.OwnerID, s.ClientID)
}

// Exact original current-recipient V5 request, outer AND inner plan, V5
// checkpoint, current fee-recipient authority, all bound without a V3 BOT
// grant or zero-fee route. No native scope, writer token or execution result
// is returned by this codec.
type StockFeeBotOpenBytesV5 struct {
	DispatchSHA256            string `json:"dispatchSha256"`
	OuterPlanSHA256           string `json:"outerPlanSha256"`
	InnerPlanSHA256           string `json:"innerPlanSha256"`
	CheckpointSHA256          string `json:"checkpointSha256"`
	CheckpointSignatureSHA256 string `json:"checkpointSignatureSha256"`
	RecipientProofSHA256      string `json:"recipientProofSha256"`
	RecipientSignatureSHA256  string `json:"recipientSignatureSha256"`
}

func (b StockFeeBotOpenBytesV5) valid() bool {
	return ownerModeDigestsV3(b.DispatchSHA256, b.OuterPlanSHA256, b.InnerPlanSHA256, b.CheckpointSHA256, b.CheckpointSignatureSHA256, b.RecipientProofSHA256, b.RecipientSignatureSHA256)
}
func StockFeeBotOpeningBytesV5(raw []byte, q AtomicFeeV5CurrentOpenRequest, p OwnerFeePlanV1) StockFeeBotOpenBytesV5 {
	return StockFeeBotOpenBytesV5{ownerModeDigestV3(raw), ownerModeDigestV3(q.Plan), p.InnerPlanSHA256, ownerModeDigestV3(q.CheckpointManifest), ownerModeDigestV3(q.CheckpointSignature), ownerModeDigestV3(q.CurrentRecipientProof), ownerModeDigestV3(q.CurrentRecipientSignature)}
}

type StockFeeBotOpenGrantV5 struct {
	Version         int                    `json:"version"`
	Lane            string                 `json:"lane"`
	Role            string                 `json:"role"`
	SignerRef       string                 `json:"signerRef"`
	SignerKeySHA256 string                 `json:"signerKeySha256"`
	ApprovalRef     string                 `json:"approvalRef"`
	GrantRef        string                 `json:"grantRef"`
	Nonce           string                 `json:"nonce"`
	Scope           StockFeeBotOpenScopeV5 `json:"scope"`
	Bytes           StockFeeBotOpenBytesV5 `json:"bytes"`
	IssuedUnix      int64                  `json:"issuedUnix"`
	ExpiresUnix     int64                  `json:"expiresUnix"`
}
type StockFeeBotOpenBindingV5 struct {
	Version             int                    `json:"version"`
	Lane                string                 `json:"lane"`
	Role                string                 `json:"role"`
	SignerRef           string                 `json:"signerRef"`
	SignerKeySHA256     string                 `json:"signerKeySha256"`
	ApprovalRef         string                 `json:"approvalRef"`
	BindingRef          string                 `json:"bindingRef"`
	Nonce               string                 `json:"nonce"`
	Scope               StockFeeBotOpenScopeV5 `json:"scope"`
	Bytes               StockFeeBotOpenBytesV5 `json:"bytes"`
	GrantEvidenceSHA256 string                 `json:"grantEvidenceSha256"`
	IssuedUnix          int64                  `json:"issuedUnix"`
	ExpiresUnix         int64                  `json:"expiresUnix"`
}

type StockFeeBotOpenBindingPinsV5 struct {
	Scope                                StockFeeBotOpenScopeV5
	Grant, Binding                       OwnerFeeSignerPinV1
	GrantApprovalRef, BindingApprovalRef string
}

// Proof of the two detached original signatures only. It is not a permit
// for the OWNER-only V5 executor and does not indicate native admission,
// same-XID consumption, an executed order or actual fee/recipient postings.
type StockFeeBotOpenBindingEvidenceV5 struct {
	grant                StockFeeBotOpenGrantV5
	binding              StockFeeBotOpenBindingV5
	grantSHA, bindingSHA string
}

func (v StockFeeBotOpenBindingEvidenceV5) Manifest() (StockFeeBotOpenGrantV5, StockFeeBotOpenBindingV5, string, string, bool) {
	return v.grant, v.binding, v.grantSHA, v.bindingSHA, ownerModeDigestsV3(v.grantSHA, v.bindingSHA)
}

func StockFeeBotSignedEvidenceV5(domain string, raw, sig []byte) string {
	return ownerModeDigestV3(append(append([]byte(domain), raw...), sig...))
}

func VerifyStockFeeBotOpenBindingV5(p StockFeeBotOpenBindingPinsV5, rawRequest, grantRaw, grantSig, bindingRaw, bindingSig []byte, now int64) (StockFeeBotOpenBindingEvidenceV5, error) {
	fail := func() (StockFeeBotOpenBindingEvidenceV5, error) {
		return StockFeeBotOpenBindingEvidenceV5{}, ErrOwnerModeInvalidV3
	}
	if now < 1 || !p.Scope.valid() || p.Scope.RegistryReadExpiresUnix <= now || !feeSignerPinGoodV1(p.Grant) || !feeSignerPinGoodV1(p.Binding) || p.Grant.Ref == p.Binding.Ref || bytes.Equal(p.Grant.Key, p.Binding.Key) ||
		!ownerModeIDsV3(p.GrantApprovalRef, p.BindingApprovalRef) || p.GrantApprovalRef == p.BindingApprovalRef || p.GrantApprovalRef == p.Scope.RegistryReaderApprovalRef || p.BindingApprovalRef == p.Scope.RegistryReaderApprovalRef ||
		len(rawRequest) == 0 || len(rawRequest) > 2<<20 || len(grantRaw) == 0 || len(grantRaw) > stockFeeBotAdmissionMaxV5 || len(bindingRaw) == 0 || len(bindingRaw) > stockFeeBotAdmissionMaxV5 || len(grantSig) != 64 || len(bindingSig) != 64 {
		return fail()
	}
	rawRequest, grantRaw, grantSig, bindingRaw, bindingSig = bytes.Clone(rawRequest), bytes.Clone(grantRaw), bytes.Clone(grantSig), bytes.Clone(bindingRaw), bytes.Clone(bindingSig)
	p.Grant.Key, p.Binding.Key = bytes.Clone(p.Grant.Key), bytes.Clone(p.Binding.Key)
	var q AtomicFeeV5CurrentOpenRequest
	var g StockFeeBotOpenGrantV5
	var b StockFeeBotOpenBindingV5
	if !ownerModeDecodeV3(rawRequest, &q, 2<<20) || !ownerModeDecodeV3(grantRaw, &g, stockFeeBotAdmissionMaxV5) || !ownerModeDecodeV3(bindingRaw, &b, stockFeeBotAdmissionMaxV5) {
		return fail()
	}
	outer, e := decodeOwnerFeePlanRecipientModeV1(q.Plan, true)
	if e != nil || q.InnerMakers == nil || q.FeeMakers == nil {
		return fail()
	}
	inner, e := DecodeOwnerModePlanV3(outer.InnerPlan)
	if e != nil || inner.Intent.OrderType != "MARKET" || inner.Intent.TimeInForce != "IOC" || inner.Intent.MarginMode != "ISOLATED" || inner.Intent.PostOnly || inner.Intent.ReduceOnly {
		return fail()
	}
	s, h := p.Scope, p.Scope.Head
	if q.Symbol != s.Root.Symbol || inner.Intent.Symbol != s.Root.Symbol || inner.Intent.ReleaseRef != s.Root.ReleaseRef || inner.Intent.ReleaseEpoch != s.Root.ReleaseEpoch || inner.Intent.OwnerID != s.Root.OwnerID || inner.Intent.ClientID != s.ClientID || inner.Intent.OrderID != s.OrderID ||
		inner.WriterID != h.WriterID || inner.WriterGeneration != h.WriterGeneration || inner.CheckpointRef != h.CheckpointRef || inner.CheckpointSequence != h.SourceSequence || inner.BookSequence != h.BookSequence || inner.SourceHeadSHA256 != h.SourceSHA256 || inner.BookHeadSHA256 != h.BookSHA256 {
		return fail()
	}
	// Re-marshal exact request: no unknown field, duplicate key, alternate
	// encoding, caller-supplied native identity or omitted proof admitted.
	rb, e := json.Marshal(q)
	if e != nil || !bytes.Equal(rb, rawRequest) {
		return fail()
	}
	want := StockFeeBotOpeningBytesV5(rawRequest, q, outer)
	if !want.valid() || g.Version != 5 || g.Lane != OwnerFeeLaneV1 || g.Role != StockFeeBotGrantRoleV5 || g.SignerRef != p.Grant.Ref || g.SignerKeySHA256 != ownerModeDigestV3(p.Grant.Key) || g.ApprovalRef != p.GrantApprovalRef || !ownerModeIDsV3(g.GrantRef, g.Nonce) || g.Scope != s || g.Bytes != want ||
		g.IssuedUnix <= max(s.ChildRegisteredUnix, s.WorkerRegisteredUnix) || g.IssuedUnix < inner.ObservedUnix || g.IssuedUnix > now || g.ExpiresUnix <= now || g.ExpiresUnix > min(inner.ExpiresUnix, s.RegistryReadExpiresUnix) || g.ExpiresUnix-g.IssuedUnix > 300 ||
		!feeVerifyV1(p.Grant, StockFeeBotGrantDomainV5, grantRaw, grantSig) {
		return fail()
	}
	gh := StockFeeBotSignedEvidenceV5(StockFeeBotGrantDomainV5, grantRaw, grantSig)
	if b.Version != 5 || b.Lane != OwnerFeeLaneV1 || b.Role != StockFeeBotBindingRoleV5 || b.SignerRef != p.Binding.Ref || b.SignerKeySHA256 != ownerModeDigestV3(p.Binding.Key) || b.ApprovalRef != p.BindingApprovalRef || !ownerModeIDsV3(b.BindingRef, b.Nonce) || b.Scope != s || b.Bytes != want || b.GrantEvidenceSHA256 != gh || b.IssuedUnix < g.IssuedUnix || b.IssuedUnix > now || b.ExpiresUnix <= now || b.ExpiresUnix > g.ExpiresUnix || !feeVerifyV1(p.Binding, StockFeeBotBindingDomainV5, bindingRaw, bindingSig) {
		return fail()
	}
	return StockFeeBotOpenBindingEvidenceV5{g, b, gh, StockFeeBotSignedEvidenceV5(StockFeeBotBindingDomainV5, bindingRaw, bindingSig)}, nil
}
