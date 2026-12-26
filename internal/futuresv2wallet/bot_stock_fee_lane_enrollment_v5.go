package futuresv2wallet

import "bytes"

const (
	StockFeeBotLaneEnrollmentDomainV5 = "BITDX_FUTURES_STOCK_FEE_V5_BOT_LANE_ENROLLMENT_V1\n"
	StockFeeBotNativeExecutorRoleV5   = "bitdx_futures_v3_fee_bot_executor"
	StockFeeBotPublicationRoleV5      = "bitdx_futures_v3_fee_bot_publication_reader"
	StockFeeBotOriginalReaderRoleV5   = "bitdx_futures_v3_fee_bot_original_reader"
)

// Exact ordered lane enrollment emitted by the separate protected V5 Bots
// registry. The stock root identifies geometry; the original signed lane
// enrollment binds that root to the independently trusted V5 authority.
type StockFeeBotLaneEnrollmentV5 struct {
	Version                       int                          `json:"version"`
	Kind                          string                       `json:"kind"`
	Lane                          string                       `json:"lane"`
	CustodyLane                   string                       `json:"custodyLane"`
	ActorKind                     string                       `json:"actorKind"`
	ActorRole                     string                       `json:"actorRole"`
	EnrollmentRef                 string                       `json:"enrollmentRef"`
	SignerRef                     string                       `json:"signerRef"`
	SignerKeySHA256               string                       `json:"signerKeySha256"`
	Root                          BotNativePriorRootIdentityV1 `json:"root"`
	InceptionEvidenceSHA256       string                       `json:"inceptionEvidenceSha256"`
	StockReleaseApprovalRef       string                       `json:"stockReleaseApprovalRef"`
	FeeScopeApprovalRef           string                       `json:"feeScopeApprovalRef"`
	FeeScopeApprovalSHA256        string                       `json:"feeScopeApprovalSha256"`
	GrantIssuerRef                string                       `json:"grantIssuerRef"`
	GrantIssuerKeySHA256          string                       `json:"grantIssuerKeySha256"`
	BindingIssuerRef              string                       `json:"bindingIssuerRef"`
	BindingIssuerKeySHA256        string                       `json:"bindingIssuerKeySha256"`
	RegistryReaderSignerRef       string                       `json:"registryReaderSignerRef"`
	RegistryReaderSignerKeySHA256 string                       `json:"registryReaderSignerKeySha256"`
	MaxOpenQtyRaw                 int64                        `json:"maxOpenQtyRaw"`
	ObservedUnix                  int64                        `json:"observedUnix"`
	ExpiresUnix                   int64                        `json:"expiresUnix"`
}

type StockFeeBotEnrollmentPinsV5 struct {
	EnrollmentRef, StockReleaseApprovalRef, FeeScopeApprovalRef, FeeScopeApprovalSHA256 string
	ApprovedUntilUnix                                                                   int64
	MaxOpenQtyRaw                                                                       int64
	Enrollment, Grant, Binding, RegistryReader                                          OwnerFeeSignerPinV1
	Owner, Policy, CurrentRecipient, Checkpoint, Publication                            OwnerFeeSignerPinV1
	// A producer may have more than one adjacent fill from the same actual
	// maker. Identical retained maker ref and key may repeat only in this
	// maker roster, never across independent proof purposes.
	Makers []OwnerFeeSignerPinV1
}

type VerifiedStockFeeBotEnrollmentV5 struct {
	doc StockFeeBotLaneEnrollmentV5
	sha string
}

func (v VerifiedStockFeeBotEnrollmentV5) OriginalManifest() (StockFeeBotLaneEnrollmentV5, string, bool) {
	return v.doc, v.sha, ownerModeDigestsV3(v.sha)
}

// VerifyStockFeeBotEnrollmentOriginalV5 verifies the original pre-enrolled C
// lane document at the actual historical decision or current decision.
// Pins must come from independent protected configuration/reads. A caller
// cannot promote the result to durable membership, a grant, or admission.
func VerifyStockFeeBotEnrollmentOriginalV5(p StockFeeBotEnrollmentPinsV5, scope StockFeeBotOpenScopeV5, requested int64, raw, sig []byte, decision int64) (VerifiedStockFeeBotEnrollmentV5, error) {
	fail := func() (VerifiedStockFeeBotEnrollmentV5, error) {
		return VerifiedStockFeeBotEnrollmentV5{}, ErrOwnerModeInvalidV3
	}
	if !scope.valid() || !ownerModeIDsV3(p.EnrollmentRef, p.StockReleaseApprovalRef, p.FeeScopeApprovalRef) ||
		!ownerModeDigestsV3(p.FeeScopeApprovalSHA256) ||
		p.EnrollmentRef == p.StockReleaseApprovalRef || p.EnrollmentRef == p.FeeScopeApprovalRef || p.StockReleaseApprovalRef == p.FeeScopeApprovalRef ||
		len(raw) == 0 || len(raw) > stockFeeBotAdmissionMaxV5 || len(sig) != 64 ||
		requested < 1 || p.MaxOpenQtyRaw < requested || decision < 1 || p.ApprovedUntilUnix <= decision ||
		p.ApprovedUntilUnix > 999999999999 || len(p.Makers) < 1 || len(p.Makers) > 64 {
		return fail()
	}
	for _, role := range []string{StockFeeBotNativeExecutorRoleV5, StockFeeBotPublicationRoleV5, StockFeeBotOriginalReaderRoleV5,
		"bitdx_futures_v2_wallet_authority", "bitdx_futures_v2_atomic_plan_executor", "bitdx_futures_v2_atomic_bot_executor", "bitdx_futures_v3_fee_atomic_executor", "bitdx_futures_v3_fee_exit_executor"} {
		if scope.Head.WriterID == role || scope.WorkerID == role {
			return fail()
		}
	}
	raw, sig = bytes.Clone(raw), bytes.Clone(sig)
	expected := []OwnerFeeSignerPinV1{p.Enrollment, p.Grant, p.Binding, p.RegistryReader, p.Owner, p.Policy, p.CurrentRecipient, p.Checkpoint, p.Publication}
	refs := map[string]string{
		StockFeeBotNativeExecutorRoleV5:     "",
		StockFeeBotPublicationRoleV5:        "",
		StockFeeBotOriginalReaderRoleV5:     "",
		"bitdx_futures_v2_wallet_authority": "",
		scope.Head.WriterID:                 "",
		scope.WorkerID:                      "",
	}
	keys := make(map[string]string, len(expected)+len(p.Makers))
	for i := 0; i < len(expected)+len(p.Makers); i++ {
		var signer OwnerFeeSignerPinV1
		isMaker := i >= len(expected)
		if isMaker {
			signer = p.Makers[i-len(expected)]
		} else {
			signer = expected[i]
		}
		if !feeSignerPinGoodV1(signer) {
			return fail()
		}
		key := ownerModeDigestV3(signer.Key)
		if prior, found := refs[signer.Ref]; found {
			if isMaker && prior == key && keys[key] == signer.Ref {
				continue
			}
			return fail()
		}
		if _, found := keys[key]; found {
			return fail()
		}
		refs[signer.Ref] = ""
		if isMaker {
			refs[signer.Ref] = key
		}
		keys[key] = signer.Ref
	}
	var e StockFeeBotLaneEnrollmentV5
	h := ownerModeDigestV3(raw)
	if h != scope.LaneEnrollmentSHA256 || !ownerModeDecodeV3(raw, &e, stockFeeBotAdmissionMaxV5) ||
		e.Version != 1 || e.Kind != "STOCK_FEE_V5_BOT_LANE_ENROLLMENT" || e.Lane != OwnerFeeLaneV1 ||
		e.CustodyLane != "STOCK_NINE" || e.ActorKind != "STOCK_FEE_V5_BOT" || e.ActorRole != StockFeeBotNativeExecutorRoleV5 ||
		e.Root != scope.Root || e.InceptionEvidenceSHA256 != scope.InceptionEvidenceSHA256 || e.EnrollmentRef != p.EnrollmentRef ||
		e.SignerRef != p.Enrollment.Ref || e.SignerKeySHA256 != ownerModeDigestV3(p.Enrollment.Key) ||
		e.StockReleaseApprovalRef != p.StockReleaseApprovalRef || e.FeeScopeApprovalRef != p.FeeScopeApprovalRef || e.FeeScopeApprovalSHA256 != p.FeeScopeApprovalSHA256 ||
		e.GrantIssuerRef != p.Grant.Ref || e.GrantIssuerKeySHA256 != ownerModeDigestV3(p.Grant.Key) ||
		e.BindingIssuerRef != p.Binding.Ref || e.BindingIssuerKeySHA256 != ownerModeDigestV3(p.Binding.Key) ||
		e.RegistryReaderSignerRef != p.RegistryReader.Ref || e.RegistryReaderSignerKeySHA256 != ownerModeDigestV3(p.RegistryReader.Key) ||
		e.MaxOpenQtyRaw != p.MaxOpenQtyRaw || e.ObservedUnix < 1 || e.ObservedUnix >= min(scope.ChildRegisteredUnix, scope.WorkerRegisteredUnix) ||
		e.ObservedUnix > decision || e.ExpiresUnix != p.ApprovedUntilUnix || e.ExpiresUnix <= decision ||
		!feeVerifyV1(p.Enrollment, StockFeeBotLaneEnrollmentDomainV5, raw, sig) {
		return fail()
	}
	return VerifiedStockFeeBotEnrollmentV5{e, h}, nil
}
