package futuresv2wallet

import (
	"bytes"
	"encoding/json"
)

const (
	stockFeeBotRegistryInceptionDomainV5 = "BITDX_FUTURES_STOCK_FEE_V5_BOT_ROOT_INCEPTION_V1\n"
	stockFeeBotRegistryWorkerDomainV5    = "BITDX_FUTURES_STOCK_FEE_V5_BOT_PHYSICAL_WORKER_V1\n"
	stockFeeBotRegistryChildDomainV5     = "BITDX_FUTURES_STOCK_FEE_V5_BOT_CHILD_V1\n"
	stockFeeBotRegistryClaimDomainV5     = "BITDX_FUTURES_STOCK_FEE_V5_BOT_DURABLE_CHILD_CLAIM_V1\n"
)

// Independently retained C registry role and inception pins. Old evidence
// is replayed at its actual old append, never used for a new child claim.
type StockFeeBotOriginalRegistryPinsV5 struct {
	Inception, Physical, Child, Claim                                                                                   OwnerFeeSignerPinV1
	InceptionApprovalRef, PhysicalApprovalRef, ChildApprovalRef, ClaimApprovalRef                                       string
	PriorInventorySHA256, LegacyObligationSHA256, PredecessorFenceSHA256, BirthReceiptSHA256, WorkerClaimEvidenceSHA256 string
}

func (v StockFeeBotOriginalRegistryPinsV5) signers() []OwnerFeeSignerPinV1 {
	return []OwnerFeeSignerPinV1{v.Inception, v.Physical, v.Child, v.Claim}
}

type stockFeeBotOldRegistryInceptionV5 struct {
	Version                int                          `json:"version"`
	Lane                   string                       `json:"lane"`
	ActorRole              string                       `json:"actorRole"`
	Root                   BotNativePriorRootIdentityV1 `json:"root"`
	SignerRef              string                       `json:"signerRef"`
	ApprovalRef            string                       `json:"approvalRef"`
	Nonce                  string                       `json:"nonce"`
	PriorInventorySHA256   string                       `json:"priorInventorySha256"`
	LegacyObligationSHA256 string                       `json:"legacyObligationSha256"`
	PredecessorFenceSHA256 string                       `json:"predecessorFenceSha256"`
	BirthReceiptSHA256     string                       `json:"birthReceiptSha256"`
	ObservedUnix           int64                        `json:"observedUnix"`
	ExpiresUnix            int64                        `json:"expiresUnix"`
}

type stockFeeBotOldRegistrySignedScopeV5 struct {
	Version              int                          `json:"version"`
	Lane                 string                       `json:"lane"`
	ActorRole            string                       `json:"actorRole"`
	Root                 BotNativePriorRootIdentityV1 `json:"root"`
	LaneEnrollmentSHA256 string                       `json:"laneEnrollmentSha256"`
	SignerRef            string                       `json:"signerRef"`
	ApprovalRef          string                       `json:"approvalRef"`
	Nonce                string                       `json:"nonce"`
	ObservedUnix         int64                        `json:"observedUnix"`
	ExpiresUnix          int64                        `json:"expiresUnix"`
}

type stockFeeBotOldRegistryWorkerV5 struct {
	stockFeeBotOldRegistrySignedScopeV5
	InceptionEvidenceSHA256   string `json:"inceptionEvidenceSha256"`
	WorkerID                  string `json:"workerId"`
	WorkerGeneration          int64  `json:"workerGeneration"`
	WorkerLeaseSHA256         string `json:"workerLeaseSha256"`
	WriterID                  string `json:"writerId"`
	WriterGeneration          int64  `json:"writerGeneration"`
	WriterLeaseSHA256         string `json:"writerLeaseSha256"`
	WorkerClaimEvidenceSHA256 string `json:"workerClaimEvidenceSha256"`
	Sequence                  int64  `json:"sequence"`
	PreviousEvidenceSHA256    string `json:"previousEvidenceSha256"`
	State                     string `json:"state"`
	ProcessIdentitySHA256     string `json:"processIdentitySha256"`
	BirthObservationSHA256    string `json:"birthObservationSha256"`
	PhysicalObservationSHA256 string `json:"physicalObservationSha256"`
}

type stockFeeBotOldRegistryChildV5 struct {
	stockFeeBotOldRegistrySignedScopeV5
	Strategy             string `json:"strategy"`
	ChildPlanSHA256      string `json:"childPlanSha256"`
	CycleBindingSHA256   string `json:"cycleBindingSha256"`
	WorkerEvidenceSHA256 string `json:"workerEvidenceSha256"`
	WorkerID             string `json:"workerId"`
	WorkerGeneration     int64  `json:"workerGeneration"`
	WorkerLeaseSHA256    string `json:"workerLeaseSha256"`
	ClientID             string `json:"clientId"`
	OrderID              string `json:"orderId"`
	QtyRaw               int64  `json:"qtyRaw"`
	Side                 string `json:"side"`
	MarginMode           string `json:"marginMode"`
	OrderType            string `json:"orderType"`
	TimeInForce          string `json:"timeInForce"`
	PostOnly             bool   `json:"postOnly"`
	ReduceOnly           bool   `json:"reduceOnly"`
}

type stockFeeBotOldRegistryClaimV5 struct {
	stockFeeBotOldRegistrySignedScopeV5
	ExpectedRevision     int64                       `json:"expectedRevision"`
	Slot                 int64                       `json:"slot"`
	ChildPlanSHA256      string                      `json:"childPlanSha256"`
	CycleBindingSHA256   string                      `json:"cycleBindingSha256"`
	ChildEvidenceSHA256  string                      `json:"childEvidenceSha256"`
	ChildRegisteredUnix  int64                       `json:"childRegisteredUnix"`
	WorkerEvidenceSHA256 string                      `json:"workerEvidenceSha256"`
	WorkerRegisteredUnix int64                       `json:"workerRegisteredUnix"`
	WorkerID             string                      `json:"workerId"`
	WorkerGeneration     int64                       `json:"workerGeneration"`
	WorkerLeaseSHA256    string                      `json:"workerLeaseSha256"`
	Head                 ConditionalProtectionHeadV1 `json:"head"`
	PlanRef              string                      `json:"planRef"`
	ClientID             string                      `json:"clientId"`
	OrderID              string                      `json:"orderId"`
	QtyRaw               int64                       `json:"qtyRaw"`
	Bytes                StockFeeBotOpenBytesV5      `json:"bytes"`
}

func stockFeeBotVerifyOldRegistryRowsV5(p StockFeeBotOriginalRegistryPinsV5, rows []stockFeeBotRegistryRecordV5, s StockFeeBotOpenScopeV5,
	r stockFeeBotRegistryReadV5, outerRaw []byte, outer OwnerFeePlanV1, decision int64) bool {
	if len(rows) < 5 || len(rows) > 256 ||
		!ownerModeIDsV3(p.InceptionApprovalRef, p.PhysicalApprovalRef, p.ChildApprovalRef, p.ClaimApprovalRef) ||
		!ownerModeDigestsV3(p.PriorInventorySHA256, p.LegacyObligationSHA256, p.PredecessorFenceSHA256, p.BirthReceiptSHA256, p.WorkerClaimEvidenceSHA256) {
		return false
	}
	approvals := map[string]bool{s.RegistryReaderApprovalRef: true, s.RegistryWindowRef: true}
	for _, ref := range []string{p.InceptionApprovalRef, p.PhysicalApprovalRef, p.ChildApprovalRef, p.ClaimApprovalRef} {
		if approvals[ref] {
			return false
		}
		approvals[ref] = true
	}
	win := func(observed, expiry, registered int64) bool {
		return observed > 0 && observed <= registered && registered <= decision && expiry > registered && expiry <= 999999999999 && expiry-observed <= 300
	}
	begin := rows[0]
	var in stockFeeBotOldRegistryInceptionV5
	var enrollment StockFeeBotLaneEnrollmentV5
	if !ownerModeDecodeV3(begin.Raw, &enrollment, 16384) || !ownerModeDecodeV3(begin.Aux, &in, 8192) ||
		!feeVerifyV1(p.Inception, stockFeeBotRegistryInceptionDomainV5, begin.Aux, begin.AuxSignature) ||
		ownerModeDigestV3(append(bytes.Clone(begin.Aux), begin.AuxSignature...)) != s.InceptionEvidenceSHA256 || len(begin.Dispatch) != 0 ||
		in.Version != 1 || in.Lane != OwnerFeeLaneV1 || in.ActorRole != StockFeeBotNativeExecutorRoleV5 || in.SignerRef != p.Inception.Ref ||
		in.ApprovalRef != p.InceptionApprovalRef || !ownerModeIDsV3(in.Nonce) || in.Root != s.Root ||
		in.PriorInventorySHA256 != p.PriorInventorySHA256 || in.LegacyObligationSHA256 != p.LegacyObligationSHA256 ||
		in.PredecessorFenceSHA256 != p.PredecessorFenceSHA256 || in.BirthReceiptSHA256 != p.BirthReceiptSHA256 ||
		!win(in.ObservedUnix, in.ExpiresUnix, begin.RegisteredUnix) || !win(enrollment.ObservedUnix, enrollment.ExpiresUnix, begin.RegisteredUnix) ||
		in.ObservedUnix > enrollment.ObservedUnix || in.ExpiresUnix < enrollment.ExpiresUnix {
		return false
	}
	nonces := map[string]bool{in.Nonce: true, r.Nonce: true}
	if in.Nonce == r.Nonce {
		return false
	}
	seen := map[string]bool{ownerModeDigestV3(append(bytes.Clone(begin.Raw), begin.Signature...)): true}
	common := func(x stockFeeBotOldRegistrySignedScopeV5, pin OwnerFeeSignerPinV1, approval string, actual int64) bool {
		if x.Version != 1 || x.Lane != OwnerFeeLaneV1 || x.ActorRole != StockFeeBotNativeExecutorRoleV5 || x.Root != s.Root ||
			x.LaneEnrollmentSHA256 != s.LaneEnrollmentSHA256 || x.SignerRef != pin.Ref || x.ApprovalRef != approval ||
			!ownerModeIDsV3(x.Nonce) || nonces[x.Nonce] || !win(x.ObservedUnix, x.ExpiresUnix, actual) || x.ExpiresUnix > enrollment.ExpiresUnix {
			return false
		}
		nonces[x.Nonce] = true
		return true
	}
	var worker stockFeeBotOldRegistryWorkerV5
	var child stockFeeBotOldRegistryChildV5
	var workerDigest, childDigest string
	var workerTime, childTime int64
	for j, ev := range rows[1:] {
		at := j + 1
		if ev.Revision != int64(at+1) || ev.RegisteredUnix < rows[at-1].RegisteredUnix || ev.RegisteredUnix > decision ||
			ev.RegisteredUnix >= enrollment.ExpiresUnix || len(ev.Aux) != 0 || len(ev.AuxSignature) != 0 || len(ev.Raw) == 0 || len(ev.Raw) > 16384 || len(ev.Signature) != 64 {
			return false
		}
		digest := ownerModeDigestV3(append(bytes.Clone(ev.Raw), ev.Signature...))
		if seen[digest] {
			return false
		}
		seen[digest] = true
		switch ev.Kind {
		case "WORKER":
			var x stockFeeBotOldRegistryWorkerV5
			if childDigest != "" || len(ev.Dispatch) != 0 || !ownerModeDecodeV3(ev.Raw, &x, 16384) ||
				!feeVerifyV1(p.Physical, stockFeeBotRegistryWorkerDomainV5, ev.Raw, ev.Signature) ||
				!common(x.stockFeeBotOldRegistrySignedScopeV5, p.Physical, p.PhysicalApprovalRef, ev.RegisteredUnix) ||
				x.InceptionEvidenceSHA256 != s.InceptionEvidenceSHA256 || x.WorkerID != s.WorkerID || x.WorkerGeneration != s.WorkerGeneration ||
				x.WorkerLeaseSHA256 != s.WorkerLeaseSHA256 || x.WriterID != s.Head.WriterID || x.WriterGeneration != s.Head.WriterGeneration ||
				x.WriterLeaseSHA256 != s.Head.LeaseSHA256 || x.WorkerClaimEvidenceSHA256 != p.WorkerClaimEvidenceSHA256 ||
				x.ObservedUnix <= max(begin.RegisteredUnix, workerTime) ||
				!ownerModeDigestsV3(x.ProcessIdentitySHA256, x.BirthObservationSHA256, x.PhysicalObservationSHA256) {
				return false
			}
			if workerDigest == "" {
				if x.State != "BIRTH" || x.Sequence != 1 || x.PreviousEvidenceSHA256 != "" {
					return false
				}
			} else if x.State != "ACTIVE" || x.Sequence != worker.Sequence+1 || x.PreviousEvidenceSHA256 != workerDigest ||
				x.ProcessIdentitySHA256 != worker.ProcessIdentitySHA256 || x.BirthObservationSHA256 != worker.BirthObservationSHA256 ||
				x.PhysicalObservationSHA256 == worker.PhysicalObservationSHA256 {
				return false
			}
			worker, workerDigest, workerTime = x, digest, ev.RegisteredUnix
		case "CHILD":
			var x stockFeeBotOldRegistryChildV5
			if childDigest != "" || worker.State != "ACTIVE" || len(ev.Dispatch) != 0 || !ownerModeDecodeV3(ev.Raw, &x, 16384) ||
				!feeVerifyV1(p.Child, stockFeeBotRegistryChildDomainV5, ev.Raw, ev.Signature) ||
				!common(x.stockFeeBotOldRegistrySignedScopeV5, p.Child, p.ChildApprovalRef, ev.RegisteredUnix) ||
				x.WorkerID != worker.WorkerID || x.WorkerGeneration != worker.WorkerGeneration || x.WorkerLeaseSHA256 != worker.WorkerLeaseSHA256 ||
				x.WorkerEvidenceSHA256 != workerDigest || x.ObservedUnix < workerTime || x.ExpiresUnix > worker.ExpiresUnix ||
				x.Strategy != s.Strategy || x.CycleBindingSHA256 != s.CycleBindingSHA256 || x.ChildPlanSHA256 != s.ChildPlanSHA256 ||
				x.ClientID != s.ClientID || x.OrderID != s.OrderID || x.QtyRaw < 1 || x.QtyRaw > enrollment.MaxOpenQtyRaw ||
				(x.Side != "LONG" && x.Side != "SHORT") || x.MarginMode != "ISOLATED" || x.OrderType != "MARKET" || x.TimeInForce != "IOC" || x.PostOnly || x.ReduceOnly {
				return false
			}
			plan, _ := json.Marshal([]any{"bitdx-stock-fee-v5-bot-child-plan-v1", x.Root, x.LaneEnrollmentSHA256, x.Strategy, x.CycleBindingSHA256, x.WorkerEvidenceSHA256,
				x.WorkerID, x.WorkerGeneration, x.WorkerLeaseSHA256, x.QtyRaw, x.Side, x.MarginMode, x.OrderType, x.TimeInForce, x.PostOnly, x.ReduceOnly})
			client, _ := json.Marshal([]any{"bitdx-stock-fee-v5-bot-client-v1", x.ChildPlanSHA256, 0})
			if ownerModeDigestV3(plan) != x.ChildPlanSHA256 || ownerModeDigestV3(client) != x.ClientID {
				return false
			}
			child, childDigest, childTime = x, digest, ev.RegisteredUnix
		case "CLAIM":
			var x stockFeeBotOldRegistryClaimV5
			if at != len(rows)-1 || childDigest == "" || worker.State != "ACTIVE" || !ownerModeDecodeV3(ev.Raw, &x, 16384) ||
				!feeVerifyV1(p.Claim, stockFeeBotRegistryClaimDomainV5, ev.Raw, ev.Signature) || !common(x.stockFeeBotOldRegistrySignedScopeV5, p.Claim, p.ClaimApprovalRef, ev.RegisteredUnix) ||
				x.ExpectedRevision != int64(at) || x.Slot != 0 || x.Head != s.Head || x.ChildPlanSHA256 != child.ChildPlanSHA256 || x.CycleBindingSHA256 != child.CycleBindingSHA256 ||
				x.ChildEvidenceSHA256 != childDigest || x.ChildRegisteredUnix != childTime || x.WorkerEvidenceSHA256 != workerDigest || x.WorkerRegisteredUnix != workerTime ||
				x.WorkerID != worker.WorkerID || x.WorkerGeneration != worker.WorkerGeneration || x.WorkerLeaseSHA256 != worker.WorkerLeaseSHA256 ||
				x.ClientID != child.ClientID || x.OrderID != child.OrderID || x.QtyRaw != child.QtyRaw ||
				x.ObservedUnix < max(workerTime, childTime) || x.ExpiresUnix > min(worker.ExpiresUnix, child.ExpiresUnix) || x.ExpiresUnix < r.ExpiresUnix ||
				x.Bytes != r.Bytes || ownerModeDigestV3(ev.Dispatch) != x.Bytes.DispatchSHA256 || ownerModeDigestV3(outerRaw) != x.Bytes.OuterPlanSHA256 ||
				digest != r.DurableChildClaimSHA256 || ev.RegisteredUnix != r.ClaimRegisteredUnix ||
				childDigest != s.ChildEvidenceSHA256 || childTime != s.ChildRegisteredUnix || workerDigest != s.WorkerEvidenceSHA256 || workerTime != s.WorkerRegisteredUnix {
				return false
			}
			i, err := DecodeOwnerModePlanV3(outer.InnerPlan)
			return err == nil && x.PlanRef == i.PlanRef && i.Intent.Side == child.Side && i.Intent.QtyRaw == child.QtyRaw && i.Intent.OrderID == child.OrderID
		default:
			return false
		}
	}
	return false
}
