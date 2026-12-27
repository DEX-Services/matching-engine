package futuresv2wallet

import (
	"bytes"
	"strconv"
)

const (
	StockFeeBotDispatchAdmissionKindV5   = "STOCK_FEE_V5_BOT_DISPATCH_ADMISSION"
	StockFeeBotDispatchStopKindV5        = "STOCK_FEE_V5_BOT_DISPATCH_STOP"
	StockFeeBotDispatchRowKindV5         = "STOCK_FEE_V5_BOT_DISPATCH_STOP_ROW"
	StockFeeBotDispatchCommittedKindV5   = "STOCK_FEE_V5_BOT_DISPATCH_COMMITTED"
	StockFeeBotDispatchAdmissionRoleV5   = "bitdx_bot_stock_fee_v5_dispatch_admission_writer"
	StockFeeBotDispatchStopRoleV5        = "bitdx_bot_stock_fee_v5_dispatch_stop_writer"
	StockFeeBotDispatchCommittedRoleV5   = "bitdx_bot_stock_fee_v5_dispatch_committed_reader"
	StockFeeBotDispatchAdmissionDomainV5 = "BITDX_FUTURES_STOCK_FEE_V5_BOT_DISPATCH_ADMISSION_V1\n"
	StockFeeBotDispatchStopDomainV5      = "BITDX_FUTURES_STOCK_FEE_V5_BOT_DISPATCH_STOP_V1\n"
	StockFeeBotDispatchCommittedDomainV5 = "BITDX_FUTURES_STOCK_FEE_V5_BOT_DISPATCH_COMMITTED_V1\n"
)

// These fixed documents are evidence of the exact committed local C
// registry action. They grant neither a wallet permit nor an effect.
type StockFeeBotDispatchStopAuthorityV5 struct {
	Version                int    `json:"version"`
	Kind                   string `json:"kind"`
	Lane                   string `json:"lane"`
	CustodyLane            string `json:"custodyLane"`
	Role                   string `json:"role"`
	RootSHA256             string `json:"rootSha256"`
	LaneEnrollmentSHA256   string `json:"laneEnrollmentSha256"`
	ClaimSHA256            string `json:"claimSha256"`
	RegistryProofSHA256    string `json:"registryProofSha256"`
	RegistrySnapshotSHA256 string `json:"registrySnapshotSha256"`
	DispatchSHA256         string `json:"dispatchSha256"`
	OwnerID                string `json:"ownerId"`
	PlanRef                string `json:"planRef"`
	OrderID                string `json:"orderId"`
	ClientID               string `json:"clientId"`
	WorkerID               string `json:"workerId"`
	WorkerGeneration       int64  `json:"workerGeneration"`
	WorkerLeaseSHA256      string `json:"workerLeaseSha256"`
	WriterID               string `json:"writerId"`
	WriterGeneration       int64  `json:"writerGeneration"`
	WriterLeaseSHA256      string `json:"writerLeaseSha256"`
	ReleaseRef             string `json:"releaseRef"`
	ReleaseEpoch           int64  `json:"releaseEpoch"`
	Symbol                 string `json:"symbol"`
	ExpectedRevision       int64  `json:"expectedRevision"`
	AdmissionSHA256        string `json:"admissionSha256"`
	ApprovalRef            string `json:"approvalRef"`
	SignerRef              string `json:"signerRef"`
	SignerKeySHA256        string `json:"signerKeySha256"`
	Nonce                  string `json:"nonce"`
	ObservedUnix           int64  `json:"observedUnix"`
	ExpiresUnix            int64  `json:"expiresUnix"`
}
type StockFeeBotDispatchStopRowV5 struct {
	Version            int    `json:"version"`
	Kind               string `json:"kind"`
	Lane               string `json:"lane"`
	CustodyLane        string `json:"custodyLane"`
	AuthorityOriginal  []byte `json:"authorityOriginal"`
	AuthoritySignature []byte `json:"authoritySignature"`
	Revision           int64  `json:"revision"`
	RegisteredUnix     int64  `json:"registeredUnix"`
	TransactionID      string `json:"transactionId"`
}
type StockFeeBotDispatchStopCommittedV5 struct {
	Version         int    `json:"version"`
	Kind            string `json:"kind"`
	Lane            string `json:"lane"`
	CustodyLane     string `json:"custodyLane"`
	Role            string `json:"role"`
	ApprovalRef     string `json:"approvalRef"`
	SignerRef       string `json:"signerRef"`
	SignerKeySHA256 string `json:"signerKeySha256"`
	Nonce           string `json:"nonce"`
	RowSHA256       string `json:"rowSha256"`
	AuthoritySHA256 string `json:"authoritySha256"`
	RootSHA256      string `json:"rootSha256"`
	TransactionID   string `json:"transactionId"`
	Revision        int64  `json:"revision"`
	RegisteredUnix  int64  `json:"registeredUnix"`
	ObservedUnix    int64  `json:"observedUnix"`
	ExpiresUnix     int64  `json:"expiresUnix"`
}
type StockFeeBotDispatchStopPinsV5 struct {
	Expected                                StockFeeBotDispatchStopAuthorityV5
	Registry                                StockFeeBotCurrentRegistryPinsV5
	Authority, Observer                     OwnerFeeSignerPinV1
	ObserverApprovalRef                     string
	RegistryDecisionUnix, ApprovedUntilUnix int64
	// Extra independently configured proof roles (including the preadmission
	// and publication authority where distinct) cannot share these two keys.
	AdditionalAuthorities         []OwnerFeeSignerPinV1
	AdditionalApprovalRefs        []string
	PriorExpected                 *StockFeeBotDispatchStopAuthorityV5
	PriorAuthority, PriorObserver OwnerFeeSignerPinV1
	PriorObserverApprovalRef      string
	PriorApprovedUntilUnix        int64
}
type StockFeeBotDispatchStopProofV5 struct {
	RegistryOriginal, DispatchOriginal, RowOriginal, ObserverOriginal, ObserverSignature []byte
	PriorRowOriginal, PriorObserverOriginal, PriorObserverSignature                      []byte
}
type VerifiedStockFeeBotDispatchStopV5 struct {
	authority StockFeeBotDispatchStopAuthorityV5
	row       StockFeeBotDispatchStopRowV5
	observer  StockFeeBotDispatchStopCommittedV5
	proof     StockFeeBotDispatchStopProofV5
	checked   int64
}

func cloneStockFeeBotDispatchStopProofV5(p StockFeeBotDispatchStopProofV5) StockFeeBotDispatchStopProofV5 {
	return StockFeeBotDispatchStopProofV5{bytes.Clone(p.RegistryOriginal), bytes.Clone(p.DispatchOriginal), bytes.Clone(p.RowOriginal), bytes.Clone(p.ObserverOriginal), bytes.Clone(p.ObserverSignature), bytes.Clone(p.PriorRowOriginal), bytes.Clone(p.PriorObserverOriginal), bytes.Clone(p.PriorObserverSignature)}
}
func stockFeeDispatchStopXIDV5(x string) bool {
	n, e := strconv.ParseUint(x, 10, 64)
	return e == nil && n >= 3 && strconv.FormatUint(n, 10) == x
}
func stockFeeDispatchStopDistinctV5(p StockFeeBotDispatchStopPinsV5) bool {
	e, r, s := p.Registry.Enrollment, p.Registry.Registry, p.Registry.Scope
	if len(e.Makers) == 0 || len(e.Makers) > 64 || len(p.AdditionalAuthorities) > 64 || len(p.AdditionalApprovalRefs) > 64 || !feeSignerPinGoodV1(p.Authority) || !feeSignerPinGoodV1(p.Observer) || !ownerModeIDsV3(p.ObserverApprovalRef, p.Expected.ApprovalRef) {
		return false
	}
	refs := map[string]bool{}
	for _, v := range []string{StockFeeBotNativeExecutorRoleV5, StockFeeBotPublicationRoleV5, StockFeeBotOriginalReaderRoleV5, StockFeeBotDispatchAdmissionRoleV5, StockFeeBotDispatchStopRoleV5, StockFeeBotDispatchCommittedRoleV5, "bitdx_futures_v2_wallet_authority", "bitdx_futures_v3_fee_atomic_executor", "bitdx_futures_v3_fee_exit_executor", s.Root.OwnerID, s.WorkerID, s.Head.WriterID, e.EnrollmentRef, e.StockReleaseApprovalRef, e.FeeScopeApprovalRef, s.RegistryReaderApprovalRef, r.InceptionApprovalRef, r.PhysicalApprovalRef, r.ChildApprovalRef, r.ClaimApprovalRef} {
		if v != "" {
			refs[v] = true
		}
	}
	for _, v := range p.AdditionalApprovalRefs {
		if !ownerModeIDsV3(v) {
			return false
		}
		refs[v] = true
	}
	actors := append([]OwnerFeeSignerPinV1{e.Enrollment, e.Grant, e.Binding, e.RegistryReader, e.Owner, e.Policy, e.CurrentRecipient, e.Checkpoint, e.Publication}, e.Makers...)
	actors = append(actors, r.signers()...)
	actors = append(actors, p.AdditionalAuthorities...)
	for _, v := range actors {
		if !feeSignerPinGoodV1(v) || p.Authority.Ref == v.Ref || p.Observer.Ref == v.Ref || bytes.Equal(v.Key, p.Authority.Key) || bytes.Equal(v.Key, p.Observer.Key) {
			return false
		}
		refs[v.Ref] = true
	}
	for _, v := range []string{p.Authority.Ref, p.Observer.Ref, p.Expected.ApprovalRef, p.ObserverApprovalRef} {
		if refs[v] {
			return false
		}
		refs[v] = true
	}
	return !bytes.Equal(p.Authority.Key, p.Observer.Key)
}
func stockFeeDispatchStopScopeV5(p StockFeeBotDispatchStopPinsV5, reg, dispatch []byte) bool {
	a, s := p.Expected, p.Registry.Scope
	if !s.valid() || a.Version != 1 || a.Lane != OwnerFeeLaneV1 || a.CustodyLane != "STOCK_NINE" ||
		a.RootSHA256 != s.Root.RootSHA256 || a.LaneEnrollmentSHA256 != s.LaneEnrollmentSHA256 || a.RegistryProofSHA256 != s.RegistryReadProofSHA256 || a.RegistrySnapshotSHA256 != s.RegistrySnapshotSHA256 ||
		a.OwnerID != s.Root.OwnerID || a.OrderID != s.OrderID || a.ClientID != s.ClientID || a.WorkerID != s.WorkerID || a.WorkerGeneration != s.WorkerGeneration || a.WorkerLeaseSHA256 != s.WorkerLeaseSHA256 ||
		a.WriterID != s.Head.WriterID || a.WriterGeneration != s.Head.WriterGeneration || a.WriterLeaseSHA256 != s.Head.LeaseSHA256 || a.ReleaseRef != s.Root.ReleaseRef || a.ReleaseEpoch != s.Root.ReleaseEpoch || a.Symbol != s.Root.Symbol ||
		!ownerModeDigestsV3(a.ClaimSHA256, a.DispatchSHA256, a.SignerKeySHA256) || !ownerModeIDsV3(a.PlanRef, a.ApprovalRef, a.SignerRef, a.Nonce) || a.ExpectedRevision < 5 || a.ExpectedRevision > 4096 ||
		p.RegistryDecisionUnix < 1 || p.RegistryDecisionUnix > a.ObservedUnix || a.ObservedUnix <= 0 || a.ExpiresUnix <= a.ObservedUnix || a.ExpiresUnix-a.ObservedUnix > 30 || a.ExpiresUnix > 999999999999 ||
		a.SignerRef != p.Authority.Ref || a.SignerKeySHA256 != ownerModeDigestV3(p.Authority.Key) || len(reg) == 0 || len(reg) > 20<<20 || len(dispatch) == 0 || len(dispatch) > 2<<20 || ownerModeDigestV3(dispatch) != a.DispatchSHA256 {
		return false
	}
	if a.Kind == StockFeeBotDispatchAdmissionKindV5 {
		if a.Role != StockFeeBotDispatchAdmissionRoleV5 || a.AdmissionSHA256 != "" || a.ExpiresUnix > s.RegistryReadExpiresUnix {
			return false
		}
	} else if a.Kind != StockFeeBotDispatchStopKindV5 || a.Role != StockFeeBotDispatchStopRoleV5 || a.AdmissionSHA256 != "" && !ownerModeDigestsV3(a.AdmissionSHA256) {
		return false
	}
	checked, e := VerifyStockFeeBotCurrentRegistryOriginalV5(p.Registry, reg, dispatch, p.RegistryDecisionUnix)
	read, _, _, commitments, _, claim, ok := checked.OriginalCommitments()
	var rd stockFeeBotRegistryReadV5
	var request AtomicFeeV5CurrentOpenRequest
	if e != nil || !ok || claim != a.ClaimSHA256 || commitments.DispatchSHA256 != a.DispatchSHA256 ||
		!ownerModeDecodeV3(read, &rd, 16384) || rd.Revision != a.ExpectedRevision || rd.ObservedUnix != p.RegistryDecisionUnix || rd.ClaimRegisteredUnix > p.RegistryDecisionUnix ||
		!ownerModeDecodeV3(dispatch, &request, 2<<20) {
		return false
	}
	outer, e := decodeOwnerFeePlanRecipientModeV1(request.Plan, true)
	if e != nil {
		return false
	}
	inner, e := DecodeOwnerModePlanV3(outer.InnerPlan)
	return e == nil && inner.PlanRef == a.PlanRef
}

// The independently configured RegistryDecisionUnix is the actual old
// candidate decision, not inferred now or a manipulated expiry. STOP may
// use those immutable originals after their admission horizon but cannot
// make them a fresh admission. The fresh observer signs an actual row/XID.
func VerifyStockFeeBotDispatchStopCommittedV5(p StockFeeBotDispatchStopPinsV5, proof StockFeeBotDispatchStopProofV5, now int64) (VerifiedStockFeeBotDispatchStopV5, error) {
	var z VerifiedStockFeeBotDispatchStopV5
	if now <= 0 || now >= p.ApprovedUntilUnix || p.ApprovedUntilUnix > 999999999999 ||
		len(proof.RowOriginal) == 0 || len(proof.RowOriginal) > 32768 || len(proof.ObserverOriginal) == 0 || len(proof.ObserverOriginal) > 16384 || len(proof.ObserverSignature) != 64 ||
		!stockFeeDispatchStopDistinctV5(p) || !stockFeeDispatchStopScopeV5(p, proof.RegistryOriginal, proof.DispatchOriginal) {
		return z, ErrOwnerModeInvalidV3
	}
	proof = cloneStockFeeBotDispatchStopProofV5(proof)
	var row StockFeeBotDispatchStopRowV5
	var a StockFeeBotDispatchStopAuthorityV5
	var o StockFeeBotDispatchStopCommittedV5
	if !ownerModeDecodeV3(proof.RowOriginal, &row, 32768) || !ownerModeDecodeV3(row.AuthorityOriginal, &a, 16384) || !ownerModeDecodeV3(proof.ObserverOriginal, &o, 16384) ||
		row.Version != 1 || row.Kind != StockFeeBotDispatchRowKindV5 || row.Lane != OwnerFeeLaneV1 || row.CustodyLane != "STOCK_NINE" || a != p.Expected ||
		!stockFeeDispatchStopXIDV5(row.TransactionID) || row.Revision != a.ExpectedRevision+1 || row.RegisteredUnix < a.ObservedUnix || row.RegisteredUnix >= a.ExpiresUnix || row.RegisteredUnix > now || len(row.AuthoritySignature) != 64 ||
		o.Version != 1 || o.Kind != StockFeeBotDispatchCommittedKindV5 || o.Lane != OwnerFeeLaneV1 || o.CustodyLane != "STOCK_NINE" || o.Role != StockFeeBotDispatchCommittedRoleV5 ||
		o.ApprovalRef != p.ObserverApprovalRef || o.SignerRef != p.Observer.Ref || o.SignerKeySHA256 != ownerModeDigestV3(p.Observer.Key) || !ownerModeIDsV3(o.Nonce) || o.Nonce == a.Nonce ||
		o.RowSHA256 != ownerModeDigestV3(proof.RowOriginal) || o.AuthoritySHA256 != ownerModeDigestV3(row.AuthorityOriginal) || o.RootSHA256 != a.RootSHA256 || o.TransactionID != row.TransactionID || o.Revision != row.Revision || o.RegisteredUnix != row.RegisteredUnix ||
		o.ObservedUnix <= row.RegisteredUnix || o.ObservedUnix > now || o.ExpiresUnix <= now || o.ExpiresUnix > p.ApprovedUntilUnix || o.ExpiresUnix-o.ObservedUnix > 30 ||
		!feeVerifyV1(p.Observer, StockFeeBotDispatchCommittedDomainV5, proof.ObserverOriginal, proof.ObserverSignature) {
		return z, ErrOwnerModeInvalidV3
	}
	domain := StockFeeBotDispatchStopDomainV5
	if a.Kind == StockFeeBotDispatchAdmissionKindV5 {
		domain = StockFeeBotDispatchAdmissionDomainV5
		if now >= a.ExpiresUnix || o.ExpiresUnix > a.ExpiresUnix || o.ExpiresUnix > p.Registry.Scope.RegistryReadExpiresUnix {
			return z, ErrOwnerModeInvalidV3
		}
	}
	if !feeVerifyV1(p.Authority, domain, row.AuthorityOriginal, row.AuthoritySignature) {
		return z, ErrOwnerModeInvalidV3
	}
	if !stockFeeDispatchStopPriorV5(p, a, row, o, proof) {
		return z, ErrOwnerModeInvalidV3
	}
	return VerifiedStockFeeBotDispatchStopV5{a, row, o, proof, now}, nil
}
func (v VerifiedStockFeeBotDispatchStopV5) OriginalsAt(now int64) (StockFeeBotDispatchStopAuthorityV5, StockFeeBotDispatchStopRowV5, StockFeeBotDispatchStopCommittedV5, StockFeeBotDispatchStopProofV5, bool) {
	if v.checked <= 0 || now < v.checked || now >= v.observer.ExpiresUnix || v.authority.Kind == StockFeeBotDispatchAdmissionKindV5 && now >= v.authority.ExpiresUnix {
		return StockFeeBotDispatchStopAuthorityV5{}, StockFeeBotDispatchStopRowV5{}, StockFeeBotDispatchStopCommittedV5{}, StockFeeBotDispatchStopProofV5{}, false
	}
	row := v.row
	row.AuthorityOriginal, row.AuthoritySignature = bytes.Clone(row.AuthorityOriginal), bytes.Clone(row.AuthoritySignature)
	return v.authority, row, v.observer, cloneStockFeeBotDispatchStopProofV5(v.proof), true
}

func stockFeeDispatchStopPriorV5(p StockFeeBotDispatchStopPinsV5, a StockFeeBotDispatchStopAuthorityV5, row StockFeeBotDispatchStopRowV5, observer StockFeeBotDispatchStopCommittedV5, proof StockFeeBotDispatchStopProofV5) bool {
	if a.AdmissionSHA256 == "" {
		return p.PriorExpected == nil && len(proof.PriorRowOriginal) == 0 && len(proof.PriorObserverOriginal) == 0 && len(proof.PriorObserverSignature) == 0
	}
	if p.PriorExpected == nil || a.Kind != StockFeeBotDispatchStopKindV5 || len(proof.PriorRowOriginal) == 0 || len(proof.PriorRowOriginal) > 32768 || len(proof.PriorObserverOriginal) == 0 || len(proof.PriorObserverOriginal) > 16384 || len(proof.PriorObserverSignature) != 64 ||
		ownerModeDigestV3(proof.PriorRowOriginal) != a.AdmissionSHA256 || p.PriorExpected.Kind != StockFeeBotDispatchAdmissionKindV5 || p.PriorExpected.AdmissionSHA256 != "" || p.Authority.Ref == p.PriorAuthority.Ref || bytes.Equal(p.Authority.Key, p.PriorAuthority.Key) ||
		p.Observer.Ref == p.PriorAuthority.Ref || bytes.Equal(p.Observer.Key, p.PriorAuthority.Key) || p.Authority.Ref == p.PriorObserver.Ref || bytes.Equal(p.Authority.Key, p.PriorObserver.Key) ||
		p.Observer.Ref != p.PriorObserver.Ref || !bytes.Equal(p.Observer.Key, p.PriorObserver.Key) || a.ApprovalRef == p.PriorExpected.ApprovalRef || p.ObserverApprovalRef != p.PriorObserverApprovalRef ||
		a.ApprovalRef == p.PriorObserver.Ref || a.ApprovalRef == p.PriorAuthority.Ref || p.ObserverApprovalRef == p.PriorExpected.ApprovalRef || p.ObserverApprovalRef == p.PriorObserver.Ref || p.ObserverApprovalRef == p.PriorAuthority.Ref {
		return false
	}
	prior := *p.PriorExpected
	if prior.Nonce == a.Nonce || prior.Nonce == observer.Nonce {
		return false
	}
	want := a
	want.Kind, want.Role, want.AdmissionSHA256 = prior.Kind, prior.Role, ""
	want.ApprovalRef, want.SignerRef, want.SignerKeySHA256, want.Nonce = prior.ApprovalRef, prior.SignerRef, prior.SignerKeySHA256, prior.Nonce
	want.ObservedUnix, want.ExpiresUnix = prior.ObservedUnix, prior.ExpiresUnix
	if want != prior {
		return false
	}
	var oldObserver StockFeeBotDispatchStopCommittedV5
	if !ownerModeDecodeV3(proof.PriorObserverOriginal, &oldObserver, 16384) || oldObserver.ObservedUnix >= a.ObservedUnix || oldObserver.Nonce == a.Nonce || oldObserver.Nonce == observer.Nonce {
		return false
	}
	prevPins := StockFeeBotDispatchStopPinsV5{Expected: prior, Registry: p.Registry, Authority: p.PriorAuthority, Observer: p.PriorObserver, ObserverApprovalRef: p.PriorObserverApprovalRef, RegistryDecisionUnix: p.RegistryDecisionUnix, ApprovedUntilUnix: p.PriorApprovedUntilUnix, AdditionalAuthorities: append([]OwnerFeeSignerPinV1(nil), p.AdditionalAuthorities...), AdditionalApprovalRefs: append(append([]string(nil), p.AdditionalApprovalRefs...), a.ApprovalRef)}
	prevPins.AdditionalAuthorities = append(prevPins.AdditionalAuthorities, p.Authority)
	oldProof := StockFeeBotDispatchStopProofV5{RegistryOriginal: proof.RegistryOriginal, DispatchOriginal: proof.DispatchOriginal, RowOriginal: proof.PriorRowOriginal, ObserverOriginal: proof.PriorObserverOriginal, ObserverSignature: proof.PriorObserverSignature}
	// Historical only: use the independently signed prior observer's actual
	// decision timestamp, never a guessed timestamp or current admission.
	old, e := VerifyStockFeeBotDispatchStopCommittedV5(prevPins, oldProof, oldObserver.ObservedUnix)
	_, retained, _, _, ok := old.OriginalsAt(oldObserver.ObservedUnix)
	return e == nil && ok && retained.TransactionID != row.TransactionID && retained.RegisteredUnix < row.RegisteredUnix
}
