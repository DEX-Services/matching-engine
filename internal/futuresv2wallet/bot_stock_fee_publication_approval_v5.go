package futuresv2wallet

import "bytes"

// Fixed proof-only SQL role, separate from the signer, originating actor,
// original reader, publication reader, and the scope's active publisher.
const StockFeeBotPublicationApprovalWriterRoleV5 = "bitdx_futures_v3_fee_bot_publication_approval_writer"
const StockFeeBotPublicationApprovalDomainV5 = stockFeeBotPublicationDomainV5

// Alias the exact existing archived document: do not make a new shape or
// reinterpret a legacy fresh-publication authority as BOT authority.
type StockFeeBotPublicationApprovalV5 = stockFeeBotPublicationApprovalV5

type StockFeeBotPublicationApprovalPinsV5 struct {
	Signer                                                      OwnerFeeSignerPinV1
	OtherSigners                                                []OwnerFeeSignerPinV1
	Head                                                        ConditionalProtectionHeadV1
	WorkerID, PlanRef                                           string
	PreadmissionSHA256, PublicationSHA256, GrantSHA256          string
	OuterPlanSHA256, GrantEvidenceSHA256, BindingEvidenceSHA256 string
	Destination                                                 string
	PriorDispatch, GrantEpoch, NotBeforeUnix, ApprovedUntilUnix int64
}

type VerifiedStockFeeBotPublicationApprovalV5 struct {
	approval            stockFeeBotPublicationApprovalV5
	original, signature []byte
}

func (v VerifiedStockFeeBotPublicationApprovalV5) Original() (StockFeeBotPublicationApprovalV5, []byte, []byte, bool) {
	return v.approval, bytes.Clone(v.original), bytes.Clone(v.signature), len(v.original) > 0
}

func ValidStockFeeBotPublicationApprovalPinsV5(p StockFeeBotPublicationApprovalPinsV5, now int64) bool {
	h := p.Head
	if now < 1 || p.NotBeforeUnix < 1 || p.NotBeforeUnix > now || p.ApprovedUntilUnix <= now || p.ApprovedUntilUnix > 999999999999 ||
		!ownerModeIDsV3(p.PlanRef, p.Destination, p.WorkerID, h.ReleaseRef, h.WriterID, h.CheckpointRef) || !ownerModeScopeSymbolV3(ownerModeStockScopeV3, h.Symbol) ||
		h.ReleaseEpoch < 1 || h.WriterGeneration < 1 || h.SourceSequence < 1 || h.BookSequence < 1 || h.WriterID == p.WorkerID ||
		p.PriorDispatch < 0 || p.PriorDispatch > 2047 || p.GrantEpoch < 1 || p.GrantEpoch > 999999999999 ||
		!ownerModeDigestsV3(h.LeaseSHA256, h.SourceSHA256, h.BookSHA256, p.PreadmissionSHA256, p.PublicationSHA256, p.GrantSHA256, p.OuterPlanSHA256, p.GrantEvidenceSHA256, p.BindingEvidenceSHA256) ||
		!feeSignerPinGoodV1(p.Signer) || len(p.OtherSigners) < 1 || len(p.OtherSigners) > 96 {
		return false
	}
	refs := map[string]bool{StockFeeBotPublicationApprovalWriterRoleV5: true, StockFeeBotPublicationRoleV5: true, StockFeeBotOriginalReaderRoleV5: true,
		StockFeeBotNativeExecutorRoleV5: true, StockFeeBotPreadmissionWriterRoleV5: true, "bitdx_futures_v2_wallet_authority": true,
		"bitdx_futures_v3_fee_publication_caller": true, "bitdx_futures_v3_fee_atomic_executor": true, "bitdx_futures_v3_fee_exit_executor": true}
	if refs[h.WriterID] || refs[p.WorkerID] || refs[p.Signer.Ref] || p.Signer.Ref == h.WriterID || p.Signer.Ref == p.WorkerID {
		return false
	}
	refs[h.WriterID], refs[p.WorkerID], refs[p.Signer.Ref] = true, true, true
	keys := map[string]bool{string(p.Signer.Key): true}
	for _, k := range p.OtherSigners {
		if !feeSignerPinGoodV1(k) || refs[k.Ref] || keys[string(k.Key)] {
			return false
		}
		refs[k.Ref], keys[string(k.Key)] = true, true
	}
	return true
}

// Verification only. The underlying native publication grant, exact
// admitted plan and current dispatch are independently rechecked by SQL;
// this result cannot issue a grant, publish an event, authorize an order,
// or acknowledge a broker. A digest alone never supplies the original.
func VerifyStockFeeBotPublicationApprovalV5(p StockFeeBotPublicationApprovalPinsV5, raw, sig []byte, now int64) (VerifiedStockFeeBotPublicationApprovalV5, error) {
	if !ValidStockFeeBotPublicationApprovalPinsV5(p, now) || len(raw) > 8192 || len(sig) != 64 {
		return VerifiedStockFeeBotPublicationApprovalV5{}, ErrOwnerModeInvalidV3
	}
	raw, sig = bytes.Clone(raw), bytes.Clone(sig)
	var a stockFeeBotPublicationApprovalV5
	if ownerModeDigestV3(raw) != p.PublicationSHA256 || !ownerModeDecodeV3(raw, &a, 8192) || !feeVerifyV1(p.Signer, stockFeeBotPublicationDomainV5, raw, sig) ||
		a.Version != 5 || a.Kind != "STOCK_FEE_V5_BOT_PUBLICATION_APPROVAL" || a.Lane != OwnerFeeLaneV1 || a.CustodyLane != "STOCK_NINE" || a.ActorKind != "STOCK_FEE_V5_BOT" || a.ReaderRole != StockFeeBotPublicationRoleV5 ||
		a.PlanRef != p.PlanRef || a.ReleaseRef != p.Head.ReleaseRef || a.ReleaseEpoch != p.Head.ReleaseEpoch || a.Symbol != p.Head.Symbol ||
		a.OuterPlanSHA256 != p.OuterPlanSHA256 || a.GrantEvidenceSHA256 != p.GrantEvidenceSHA256 || a.BindingEvidenceSHA256 != p.BindingEvidenceSHA256 ||
		a.PriorDispatch != p.PriorDispatch || a.Destination != p.Destination || a.GrantEpoch != p.GrantEpoch || a.SignerRef != p.Signer.Ref || a.SignerKeySHA256 != ownerModeDigestV3(p.Signer.Key) ||
		a.ObservedUnix < p.NotBeforeUnix || a.ObservedUnix > now || a.ExpiresUnix <= now || a.ExpiresUnix <= a.ObservedUnix || a.ExpiresUnix > p.ApprovedUntilUnix {
		return VerifiedStockFeeBotPublicationApprovalV5{}, ErrOwnerModeInvalidV3
	}
	return VerifiedStockFeeBotPublicationApprovalV5{a, raw, sig}, nil
}
