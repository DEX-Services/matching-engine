package futuresv2wallet

import (
	"bytes"
	"encoding/json"
)

const (
	StockFeeBotPreadmissionWriterRoleV5 = "bitdx_futures_v3_fee_bot_preadmission_writer"
	StockFeeBotPreadmissionDomainV5     = "BITDX_FUTURES_STOCK_FEE_V5_BOT_PREADMISSION_APPROVAL_V1\n"
	stockFeeBotPreadmissionKindV5       = "STOCK_FEE_V5_BOT_PREADMISSION_APPROVAL"
)

// An independent approval of one immutable intake, not an order execution or
// an authorization to fund, publish, recover, or issue a registry proof.
// The command originals are provided separately. A digest alone cannot
// reconstruct an original command or supply maker/keeper consent.
type StockFeeBotPreadmissionApprovalV5 struct {
	Version                   int                    `json:"version"`
	Kind                      string                 `json:"kind"`
	Lane                      string                 `json:"lane"`
	CustodyLane               string                 `json:"custodyLane"`
	WriterRole                string                 `json:"writerRole"`
	NativeActorRole           string                 `json:"nativeActorRole"`
	ApprovalRef               string                 `json:"approvalRef"`
	Nonce                     string                 `json:"nonce"`
	SignerRef                 string                 `json:"signerRef"`
	SignerKeySHA256           string                 `json:"signerKeySha256"`
	PlanRef                   string                 `json:"planRef"`
	Scope                     StockFeeBotOpenScopeV5 `json:"scope"`
	Bytes                     StockFeeBotOpenBytesV5 `json:"bytes"`
	GrantEvidenceSHA256       string                 `json:"grantEvidenceSha256"`
	BindingEvidenceSHA256     string                 `json:"bindingEvidenceSha256"`
	EnrollmentSignatureSHA256 string                 `json:"enrollmentSignatureSha256"`
	DurableChildClaimSHA256   string                 `json:"durableChildClaimSha256"`
	AuthorityRosterSHA256     string                 `json:"authorityRosterSha256"`
	RecipientAdmissionRef     string                 `json:"recipientAdmissionRef"`
	EffectsSHA256             string                 `json:"effectsSha256"`
	AllStockHeadsSHA256       string                 `json:"allStockHeadsSha256"`
	PreDispatch               int64                  `json:"preDispatch"`
	OwnerEvidenceRef          string                 `json:"ownerEvidenceRef"`
	ObservedUnix              int64                  `json:"observedUnix"`
	ExpiresUnix               int64                  `json:"expiresUnix"`
}

type StockFeeBotPreadmissionEffectOriginalV5 struct {
	Kind              string `json:"kind"`
	EffectID          string `json:"effectId"`
	CommandOriginal   []byte `json:"commandOriginal"`
	EffectEvidenceRef string `json:"effectEvidenceRef"`
	MakerConsentRef   string `json:"makerConsentRef"`
}

// These are independently selected pins plus commitments derived from
// already verified original stock fee, registry, grant, binding and
// enrollment bytes. It is never valid to fill these from approvalRaw.
type StockFeeBotPreadmissionPinsV5 struct {
	Signer                           OwnerFeeSignerPinV1
	ApprovalRef, AllStockHeadsSHA256 string
	PreDispatch, ApprovedUntilUnix   int64
}

type StockFeeBotPreadmissionCommitmentsV5 struct {
	Scope                                              StockFeeBotOpenScopeV5
	Bytes                                              StockFeeBotOpenBytesV5
	GrantEvidenceSHA256, BindingEvidenceSHA256         string
	EnrollmentSignatureSHA256, DurableChildClaimSHA256 string
	AuthorityRosterSHA256                              string
	NotBeforeUnix, ExpiresUnix                         int64
}

type VerifiedStockFeeBotPreadmissionV5 struct {
	approval  StockFeeBotPreadmissionApprovalV5
	effectRaw []byte
}

func (v VerifiedStockFeeBotPreadmissionV5) OriginalEffects() (StockFeeBotPreadmissionApprovalV5, []byte, bool) {
	return v.approval, bytes.Clone(v.effectRaw), len(v.effectRaw) != 0
}

// Field order and ASCII spellings are exactly atomic_v3_command_bytes, not
// JSONB text normalization. SQL repeats the comparison under native locks.
type stockFeeBotPreadmissionCommandV5 struct {
	Version          int    `json:"version"`
	PlanRef          string `json:"planRef"`
	IntentSHA256     string `json:"intentSha256"`
	EffectID         string `json:"effectId"`
	Kind             string `json:"kind"`
	Symbol           string `json:"symbol"`
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	WriterGeneration int64  `json:"writerGeneration"`
	OrderID          string `json:"orderId"`
	OwnerID          string `json:"ownerId"`
	MakerOrderID     string `json:"makerOrderId"`
	MakerOwnerID     string `json:"makerOwnerId"`
	MakerVersion     int64  `json:"makerVersion"`
	TradeID          string `json:"tradeId"`
	EvidenceID       string `json:"evidenceId"`
	QtyRaw           int64  `json:"qtyRaw"`
	PriceRaw         int64  `json:"priceRaw"`
}

func stockFeeBotPreadmissionEffectsV5(p OwnerModePlanV3, raw []byte) bool {
	var supplied []StockFeeBotPreadmissionEffectOriginalV5
	if !ownerModeDecodeV3(raw, &supplied, 384<<10) || p.Reserve == nil || p.RefusalReason != "" || len(p.Fills) == 0 || p.MatchableQtyRaw <= 0 || p.MatchableQtyRaw > p.Intent.QtyRaw ||
		p.Intent.TimeInForce != "IOC" || p.Intent.OrderType != "MARKET" || p.Intent.MarginMode != "ISOLATED" || p.Intent.ReduceOnly || p.Intent.PostOnly {
		return false
	}
	need := 1 + len(p.Fills)
	if p.Remainder != nil {
		need++
	}
	if len(supplied) != need || (p.Remainder != nil) != (p.MatchableQtyRaw < p.Intent.QtyRaw) {
		return false
	}
	i := p.Intent
	refs := map[string]bool{}
	check := func(n int, e OwnerModeEffectV3, kind string, qty, price int64, f OwnerModeFillV3) bool {
		s := supplied[n]
		if !ownerModeIDsV3(s.EffectEvidenceRef) || refs[s.EffectEvidenceRef] || (kind == "execute" && (!ownerModeIDsV3(s.MakerConsentRef) || refs[s.MakerConsentRef] || s.MakerConsentRef == s.EffectEvidenceRef)) ||
			(kind != "execute" && s.MakerConsentRef != "") {
			return false
		}
		refs[s.EffectEvidenceRef] = true
		if s.MakerConsentRef != "" {
			refs[s.MakerConsentRef] = true
		}
		d := stockFeeBotPreadmissionCommandV5{3, p.PlanRef, p.IntentSHA256, e.EffectID, kind, i.Symbol, i.ReleaseRef, i.ReleaseEpoch, p.WriterGeneration, i.OrderID, i.OwnerID,
			f.MakerOrderID, f.MakerOwnerID, f.MakerOrderVersion, f.TradeID, f.EvidenceID, qty, price}
		encoded, err := json.Marshal(d)
		return err == nil && s.Kind == kind && s.EffectID == e.EffectID && len(s.CommandOriginal) <= 4096 && bytes.Equal(encoded, s.CommandOriginal) && ownerModeDigestV3(s.CommandOriginal) == e.CommandSHA256
	}
	if !check(0, *p.Reserve, "reserve", i.QtyRaw, i.MaxPriceRaw, OwnerModeFillV3{}) {
		return false
	}
	for n, f := range p.Fills {
		if !check(n+1, f.Effect, "execute", f.QtyRaw, f.PriceRaw, f) {
			return false
		}
	}
	return p.Remainder == nil || check(need-1, *p.Remainder, "cancel", i.QtyRaw-p.MatchableQtyRaw, 0, OwnerModeFillV3{})
}

func VerifyStockFeeBotPreadmissionApprovalV5(p StockFeeBotPreadmissionPinsV5, c StockFeeBotPreadmissionCommitmentsV5, innerRaw, effectsRaw, approvalRaw, approvalSig []byte, now int64) (VerifiedStockFeeBotPreadmissionV5, error) {
	fail := func() (VerifiedStockFeeBotPreadmissionV5, error) {
		return VerifiedStockFeeBotPreadmissionV5{}, ErrOwnerModeInvalidV3
	}
	if now < 1 || p.PreDispatch < 0 || p.PreDispatch > 2047 || p.ApprovedUntilUnix <= now || p.ApprovedUntilUnix > 999999999999 || c.NotBeforeUnix <= 0 || c.NotBeforeUnix > now || c.ExpiresUnix <= now ||
		!c.Scope.valid() || !c.Bytes.valid() || !ownerModeDigestsV3(p.AllStockHeadsSHA256, c.GrantEvidenceSHA256, c.BindingEvidenceSHA256, c.EnrollmentSignatureSHA256, c.DurableChildClaimSHA256, c.AuthorityRosterSHA256) {
		return fail()
	}
	var a StockFeeBotPreadmissionApprovalV5
	if !ownerModeDecodeV3(approvalRaw, &a, 16384) || !feeVerifyV1(p.Signer, StockFeeBotPreadmissionDomainV5, approvalRaw, approvalSig) ||
		a.Version != 5 || a.Kind != stockFeeBotPreadmissionKindV5 || a.Lane != OwnerFeeLaneV1 || a.CustodyLane != "STOCK_NINE" ||
		a.WriterRole != StockFeeBotPreadmissionWriterRoleV5 || a.NativeActorRole != StockFeeBotNativeExecutorRoleV5 ||
		a.ApprovalRef != p.ApprovalRef || a.SignerRef != p.Signer.Ref || a.SignerKeySHA256 != ownerModeDigestV3(p.Signer.Key) ||
		!ownerModeIDsV3(a.ApprovalRef, a.Nonce, a.SignerRef, a.OwnerEvidenceRef, a.RecipientAdmissionRef) || a.ApprovalRef == a.OwnerEvidenceRef || a.ApprovalRef == a.RecipientAdmissionRef || a.RecipientAdmissionRef == a.OwnerEvidenceRef || a.ApprovalRef == a.Nonce ||
		a.SignerRef == a.WriterRole || a.SignerRef == a.NativeActorRole || a.SignerRef == c.Scope.Head.WriterID || a.SignerRef == c.Scope.WorkerID ||
		a.Scope != c.Scope || a.Bytes != c.Bytes || a.GrantEvidenceSHA256 != c.GrantEvidenceSHA256 || a.BindingEvidenceSHA256 != c.BindingEvidenceSHA256 ||
		a.EnrollmentSignatureSHA256 != c.EnrollmentSignatureSHA256 || a.DurableChildClaimSHA256 != c.DurableChildClaimSHA256 || a.AuthorityRosterSHA256 != c.AuthorityRosterSHA256 || a.AllStockHeadsSHA256 != p.AllStockHeadsSHA256 || a.PreDispatch != p.PreDispatch ||
		a.ObservedUnix < c.NotBeforeUnix || a.ObservedUnix > now || a.ExpiresUnix <= now || a.ExpiresUnix <= a.ObservedUnix || a.ExpiresUnix > min(p.ApprovedUntilUnix, c.ExpiresUnix, c.Scope.RegistryReadExpiresUnix) ||
		a.EffectsSHA256 != ownerModeDigestV3(effectsRaw) || a.Bytes.InnerPlanSHA256 != ownerModeDigestV3(innerRaw) {
		return fail()
	}
	in, err := DecodeOwnerModePlanV3(innerRaw)
	if err != nil || a.PlanRef != in.PlanRef || a.ApprovalRef == in.ApprovalRef || a.ObservedUnix < in.ObservedUnix || a.ExpiresUnix > in.ExpiresUnix ||
		in.Intent.OrderID != c.Scope.OrderID || in.Intent.ClientID != c.Scope.ClientID || in.Intent.OwnerID != c.Scope.Root.OwnerID || in.Intent.Symbol != c.Scope.Root.Symbol || in.Intent.ReleaseRef != c.Scope.Root.ReleaseRef || in.Intent.ReleaseEpoch != c.Scope.Root.ReleaseEpoch ||
		in.WriterID != c.Scope.Head.WriterID || in.WriterGeneration != c.Scope.Head.WriterGeneration || in.CheckpointRef != c.Scope.Head.CheckpointRef ||
		in.CheckpointSequence != c.Scope.Head.SourceSequence || in.BookSequence != c.Scope.Head.BookSequence || in.SourceHeadSHA256 != c.Scope.Head.SourceSHA256 || in.BookHeadSHA256 != c.Scope.Head.BookSHA256 || !stockFeeBotPreadmissionEffectsV5(in, effectsRaw) {
		return fail()
	}
	return VerifiedStockFeeBotPreadmissionV5{a, bytes.Clone(effectsRaw)}, nil
}
