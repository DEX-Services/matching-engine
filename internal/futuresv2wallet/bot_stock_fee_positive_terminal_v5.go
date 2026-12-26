package futuresv2wallet

import (
	"encoding/json"
	"math"
	"math/big"
	"strconv"
)

const stockFeeBotPositiveTerminalMaxV5 = 1 << 20

// This value is the separately typed historical terminal format. Matching
// its economic fields is not actor provenance or a read/admission grant.
// A native original must still come from the distinct independently
// verified BOT actor archive, not the old OWNER/raw result path.
type StockFeeBotPositiveTerminalV5 struct {
	Version                int                             `json:"version"`
	Kind                   string                          `json:"kind"`
	Lane                   string                          `json:"lane"`
	CustodyLane            string                          `json:"custodyLane"`
	ActorKind              string                          `json:"actorKind"`
	PlanRef                string                          `json:"planRef"`
	Scope                  StockFeeBotOpenScopeV5          `json:"scope"`
	GrantEvidenceSHA256    string                          `json:"grantEvidenceSha256"`
	BindingEvidenceSHA256  string                          `json:"bindingEvidenceSha256"`
	CurrentRecipientSHA256 string                          `json:"currentRecipientSha256"`
	RequestedRaw           int64                           `json:"requestedRaw"`
	FilledRaw              int64                           `json:"filledRaw"`
	CanceledRaw            int64                           `json:"canceledRaw"`
	PaidFeeRaw             string                          `json:"paidFeeRaw"`
	ReferralPaidRaw        string                          `json:"referralPaidRaw"`
	TreasuryPaidRaw        string                          `json:"treasuryPaidRaw"`
	ChildPaidFeeRaw        string                          `json:"childPaidFeeRaw"`
	ChildReferralPaidRaw   string                          `json:"childReferralPaidRaw"`
	ChildTreasuryPaidRaw   string                          `json:"childTreasuryPaidRaw"`
	ChildLots              []StockFeeBotTerminalChildLotV5 `json:"childLots"`
	OutcomeSHA256          string                          `json:"outcomeSha256"`
	EventSHA256            string                          `json:"eventSha256"`
	ConservationSHA256     string                          `json:"conservationSha256"`
	PreSourceSHA256        string                          `json:"preSourceSha256"`
	PreBookSHA256          string                          `json:"preBookSha256"`
	PostSourceSHA256       string                          `json:"postSourceSha256"`
	PostBookSHA256         string                          `json:"postBookSha256"`
	PreDispatch            int64                           `json:"preDispatch"`
	DispatchNo             int64                           `json:"dispatchNo"`
	NativeTxID             string                          `json:"nativeTxId"`
	DecisionUnix           int64                           `json:"decisionUnix"`
	ExpiresUnix            int64                           `json:"expiresUnix"`
}

type StockFeeBotTerminalChildLotV5 struct {
	EffectID         string `json:"effectId"`
	LotID            string `json:"lotId"`
	OrderID          string `json:"orderId"`
	OwnerID          string `json:"ownerId"`
	Side             string `json:"side"`
	QtyRaw           int64  `json:"qtyRaw"`
	EntryPriceRaw    int64  `json:"entryPriceRaw"`
	EntryNotionalRaw string `json:"entryNotionalRaw"`
	RiskRaw          int64  `json:"riskRaw"`
	FeeRaw           int64  `json:"feeRaw"`
}

type stockFeeBotOriginalEventV5 struct {
	Version               int    `json:"version"`
	Lane                  string `json:"lane"`
	CustodyLane           string `json:"custodyLane"`
	Kind                  string `json:"kind"`
	ActorKind             string `json:"actorKind"`
	ReleaseRef            string `json:"releaseRef"`
	ReleaseEpoch          int64  `json:"releaseEpoch"`
	Symbol                string `json:"symbol"`
	Destination           string `json:"destination"`
	GrantEpoch            int64  `json:"grantEpoch"`
	DispatchNo            int64  `json:"dispatchNo"`
	PlanRef               string `json:"planRef"`
	OuterPlanSHA256       string `json:"outerPlanSha256"`
	OutcomeSHA256         string `json:"outcomeSha256"`
	GrantEvidenceSHA256   string `json:"grantEvidenceSha256"`
	BindingEvidenceSHA256 string `json:"bindingEvidenceSha256"`
	WriterID              string `json:"writerId"`
	WriterGeneration      int64  `json:"writerGeneration"`
}

func stockFeeBotExactTerminalScopeV5(raw []byte, s *StockFeeBotOpenScopeV5) bool {
	if !feeReadOutcomeObjectV1(raw, s, []string{"root", "strategy", "head", "laneEnrollmentSha256", "inceptionEvidenceSha256", "childPlanSha256",
		"cycleBindingSha256", "childEvidenceSha256", "childRegisteredUnix", "workerId", "workerGeneration", "workerLeaseSha256", "workerEvidenceSha256",
		"workerRegisteredUnix", "registryWindowRef", "registryReaderApprovalRef", "registrySnapshotSha256", "registryReadProofSha256", "registryReadExpiresUnix", "clientId", "orderId"}, nil) ||
		!s.valid() {
		return false
	}
	var n struct{ Root, Head json.RawMessage }
	return json.Unmarshal(raw, &n) == nil &&
		feeReadOutcomeObjectV1(n.Root, &s.Root, []string{"botId", "ownerId", "symbol", "specSha256", "releaseRef", "releaseEpoch", "rootSha256"}, nil) &&
		feeReadOutcomeObjectV1(n.Head, &s.Head, []string{"releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "leaseSha256", "checkpointRef",
			"sourceSequence", "bookSequence", "sourceSha256", "bookSha256"}, nil)
}

func stockFeeBotPositiveTerminalShapeV5(raw []byte) (StockFeeBotPositiveTerminalV5, bool) {
	var z, t StockFeeBotPositiveTerminalV5
	if len(raw) < 1 || len(raw) > stockFeeBotPositiveTerminalMaxV5 ||
		!feeReadOutcomeObjectV1(raw, &t, []string{"version", "kind", "lane", "custodyLane", "actorKind", "planRef", "scope",
			"grantEvidenceSha256", "bindingEvidenceSha256", "currentRecipientSha256", "requestedRaw", "filledRaw", "canceledRaw", "paidFeeRaw",
			"referralPaidRaw", "treasuryPaidRaw", "childPaidFeeRaw", "childReferralPaidRaw", "childTreasuryPaidRaw", "childLots",
			"outcomeSha256", "eventSha256", "conservationSha256", "preSourceSha256", "preBookSha256", "postSourceSha256", "postBookSha256", "preDispatch", "dispatchNo", "nativeTxId", "decisionUnix", "expiresUnix"}, nil) ||
		t.Version != 5 || t.Kind != "STOCK_FEE_V5_BOT_OPEN_TERMINAL" || t.Lane != OwnerFeeLaneV1 || t.CustodyLane != "STOCK_NINE" || t.ActorKind != "STOCK_FEE_V5_BOT" ||
		!ownerModeIDsV3(t.PlanRef) || !ownerModeDigestsV3(t.GrantEvidenceSHA256, t.BindingEvidenceSHA256, t.CurrentRecipientSHA256, t.OutcomeSHA256, t.EventSHA256,
		t.ConservationSHA256, t.PreSourceSHA256, t.PreBookSHA256, t.PostSourceSHA256, t.PostBookSHA256) ||
		t.RequestedRaw < 1 || t.FilledRaw < 1 || t.FilledRaw > t.RequestedRaw || t.CanceledRaw != t.RequestedRaw-t.FilledRaw ||
		t.PreDispatch < 0 || t.PreDispatch == math.MaxInt64 || t.DispatchNo != t.PreDispatch+1 || t.DecisionUnix < 1 || t.DecisionUnix >= t.ExpiresUnix ||
		len(t.ChildLots) < 1 || len(t.ChildLots) > 64 {
		return z, false
	}
	xid, e := strconv.ParseUint(t.NativeTxID, 10, 64)
	if e != nil || xid < 3 || strconv.FormatUint(xid, 10) != t.NativeTxID {
		return z, false
	}
	var n struct {
		Scope     json.RawMessage
		ChildLots []json.RawMessage
	}
	var scope StockFeeBotOpenScopeV5
	if json.Unmarshal(raw, &n) != nil || !stockFeeBotExactTerminalScopeV5(n.Scope, &scope) || scope != t.Scope || len(n.ChildLots) != len(t.ChildLots) {
		return z, false
	}
	for i, rawChild := range n.ChildLots {
		var a StockFeeBotTerminalChildLotV5
		if !feeReadOutcomeObjectV1(rawChild, &a, []string{"effectId", "lotId", "orderId", "ownerId", "side", "qtyRaw", "entryPriceRaw", "entryNotionalRaw", "riskRaw", "feeRaw"}, nil) || a != t.ChildLots[i] {
			return z, false
		}
	}
	return t, true
}

// MatchStockFeeBotPositiveTerminalEconomicsV5 compares the typed candidate
// to prestate, event and receipt economics whose original bytes were
// protected independently. This intentionally returns no authorizing
// result: the detached current fee recovery has no BOT actor archive
// authority, and this comparator cannot turn it into one.
func MatchStockFeeBotPositiveTerminalEconomicsV5(binding StockFeeBotOpenBindingEvidenceV5, economic OwnerFeeVerifiedRecoveryV5,
	outerPlanRaw, readerRaw, preSourceRaw, eventRaw, terminalRaw []byte) error {
	deny := ErrOwnerModeInvalidV3
	t, ok := stockFeeBotPositiveTerminalShapeV5(terminalRaw)
	g, b, gs, bs, proven := binding.Manifest()
	verifiedOutcome, hasOutcome := economic.OriginalOutcome()
	m := economic.manifest
	if !ok || !proven || !hasOutcome || len(readerRaw) > ownerFeeRecoveryReadMaxV5 || len(preSourceRaw) > ownerFeeRecoverySourceMaxV5 ||
		ownerModeDigestV3(readerRaw) != m.ReaderSHA256 || ownerModeDigestV3(verifiedOutcome) != m.OutcomeSHA256 ||
		ownerModeDigestV3(preSourceRaw) != m.PreSourceSHA256 || ownerModeDigestV3(eventRaw) != t.EventSHA256 ||
		g.Scope != t.Scope || b.Scope != t.Scope || gs != t.GrantEvidenceSHA256 || bs != t.BindingEvidenceSHA256 ||
		g.Bytes != b.Bytes || g.Bytes.RecipientProofSHA256 != t.CurrentRecipientSHA256 ||
		t.OutcomeSHA256 != m.OutcomeSHA256 || t.ConservationSHA256 != m.ConservationSHA256 || t.PreSourceSHA256 != m.PreSourceSHA256 || t.PreBookSHA256 != m.PreBookSHA256 ||
		t.PostSourceSHA256 != m.PostSourceSHA256 || t.PostBookSHA256 != m.PostBookSHA256 ||
		t.Scope.Head.SourceSHA256 != m.PreSourceSHA256 || t.Scope.Head.BookSHA256 != m.PreBookSHA256 ||
		t.Scope.Head.SourceSequence != m.PreSourceSequence || t.Scope.Head.BookSequence != m.PreBookSequence || t.Scope.OrderID != m.OrderID ||
		t.DecisionUnix < b.IssuedUnix || t.ExpiresUnix > min(g.ExpiresUnix, b.ExpiresUnix, t.Scope.RegistryReadExpiresUnix) {
		return deny
	}
	if g.Bytes.OuterPlanSHA256 != ownerModeDigestV3(outerPlanRaw) || g.Bytes.OuterPlanSHA256 != m.OuterPlanSHA256 ||
		g.Bytes.InnerPlanSHA256 != m.InnerPlanSHA256 {
		return deny
	}
	p, e := decodeOwnerFeePlanRecipientModeV1(outerPlanRaw, true)
	if e != nil {
		return deny
	}
	i, e := DecodeOwnerModePlanV3(p.InnerPlan)
	if e != nil || i.PlanRef != t.PlanRef || i.Intent.OrderID != t.Scope.OrderID || i.Intent.QtyRaw != t.RequestedRaw ||
		i.Intent.MarginMode != "ISOLATED" || i.Intent.OrderType != "MARKET" || i.Intent.TimeInForce != "IOC" || i.Intent.ReduceOnly || i.Intent.PostOnly {
		return deny
	}
	o, e := decodeOwnerFeeOutcomeRecipientModeV1(verifiedOutcome, outerPlanRaw, true)
	if e != nil || o.Outcome != "COMMITTED" || o.FilledRaw != t.FilledRaw || o.CanceledRaw != t.CanceledRaw || o.RestingRaw != 0 ||
		o.DecisionUnix != t.DecisionUnix || len(o.Fills) != len(t.ChildLots) {
		return deny
	}
	var ev stockFeeBotOriginalEventV5
	if len(eventRaw) > 8192 || !feeReadOutcomeObjectV1(eventRaw, &ev, []string{"version", "lane", "custodyLane", "kind", "actorKind", "releaseRef", "releaseEpoch",
		"symbol", "destination", "grantEpoch", "dispatchNo", "planRef", "outerPlanSha256", "outcomeSha256", "grantEvidenceSha256", "bindingEvidenceSha256", "writerId", "writerGeneration"}, nil) ||
		ev.Version != t.Version || ev.Lane != t.Lane || ev.CustodyLane != t.CustodyLane || ev.Kind != "stock-fee-v5-bot-open-outcome" || ev.ActorKind != t.ActorKind ||
		ev.ReleaseRef != t.Scope.Root.ReleaseRef || ev.ReleaseEpoch != t.Scope.Root.ReleaseEpoch || ev.Symbol != t.Scope.Root.Symbol || ev.PlanRef != t.PlanRef ||
		!ownerModeIDsV3(ev.Destination) || ev.GrantEpoch < 1 || ev.DispatchNo != t.DispatchNo || ev.OuterPlanSHA256 != g.Bytes.OuterPlanSHA256 || ev.OutcomeSHA256 != t.OutcomeSHA256 ||
		ev.GrantEvidenceSHA256 != gs || ev.BindingEvidenceSHA256 != bs || ev.WriterID != t.Scope.Head.WriterID || ev.WriterGeneration != t.Scope.Head.WriterGeneration {
		return deny
	}
	var r ownerFeeRecoveryReadV5
	var prior, next ownerFeeRecoverySourceV5
	if json.Unmarshal(readerRaw, &r) != nil || json.Unmarshal(preSourceRaw, &prior) != nil ||
		prior.ReleaseRef != ev.ReleaseRef || prior.ReleaseEpoch != ev.ReleaseEpoch || prior.Symbol != ev.Symbol || prior.WriterID != ev.WriterID ||
		prior.WriterGeneration != ev.WriterGeneration || int64(len(prior.Outbox)) != t.PreDispatch {
		return deny
	}
	postBook, ok1 := ownerModeRecoveryB64V3(r.PostBookBytes, ownerFeeRecoverySourceMaxV5)
	postSrc, ok2 := ownerModeRecoveryB64V3(r.PostSourceBytes, ownerFeeRecoverySourceMaxV5)
	if !ok1 || !ok2 || json.Unmarshal(postSrc, &next) != nil || int64(len(next.Outbox)) != t.DispatchNo {
		return deny
	}
	for j, raw := range prior.Outbox {
		var old, retained ownerFeeImageEventV5
		if !ownerModeReadObjectV3(raw, &old, "outerPlanSha256", "eventSha256") ||
			!ownerModeReadObjectV3(next.Outbox[j], &retained, "outerPlanSha256", "eventSha256") || old != retained {
			return deny
		}
	}
	var original ownerFeeImageEventV5
	if !ownerModeReadObjectV3(next.Outbox[len(next.Outbox)-1], &original, "outerPlanSha256", "eventSha256") ||
		original.OuterPlanSHA256 != g.Bytes.OuterPlanSHA256 || original.EventSHA256 != t.EventSHA256 {
		return deny
	}
	images, ok := readOwnerFeeImagesV5(i, r, postBook, postSrc)
	if !ok {
		return deny
	}
	var qty int64
	var total, ref, treas, childFee, childRef, childTreas big.Int
	seen := make(map[string]bool, len(t.ChildLots))
	plus := func(a *big.Int, x int64) { a.Add(a, big.NewInt(x)) }
	for j, fill := range o.Fills {
		var x OwnerFeeEffectReceiptV1
		var mr, tr OwnerFeeLegReceiptV1
		if json.Unmarshal(fill.OriginalBytes, &x) != nil || json.Unmarshal(x.Maker.OriginalBytes, &mr) != nil || json.Unmarshal(x.Taker.OriginalBytes, &tr) != nil ||
			mr.Role != "MAKER" || tr.Role != "TAKER" || tr.LotEntryNotionalRaw < 1 || tr.QtyRaw < 1 || tr.QtyRaw > t.FilledRaw-qty {
			return deny
		}
		l := t.ChildLots[j]
		actual, there := images.lots[tr.LotID]
		if !there || seen[tr.LotID] || l != (StockFeeBotTerminalChildLotV5{x.EffectID, tr.LotID, tr.OrderID, tr.OwnerID, i.Intent.Side,
			tr.QtyRaw, tr.PriceRaw, strconv.FormatInt(tr.LotEntryNotionalRaw, 10), tr.LotRiskRaw, tr.LotFeeRaw}) ||
			actual.OriginOrderID != l.OrderID || actual.Account != l.OwnerID || actual.Side != l.Side || actual.QtyRaw != l.QtyRaw ||
			actual.EntryPriceRaw != l.EntryPriceRaw || actual.EntryNotionalRaw.String() != l.EntryNotionalRaw || actual.RiskRaw != l.RiskRaw || actual.FeeRaw != l.FeeRaw {
			return deny
		}
		seen[tr.LotID] = true
		qty += tr.QtyRaw
		for _, x := range []OwnerFeeLegReceiptV1{mr, tr} {
			plus(&total, x.FeeRaw)
			plus(&ref, x.ReferralRaw)
			plus(&treas, x.TreasuryRaw)
		}
		plus(&childFee, tr.FeeRaw)
		plus(&childRef, tr.ReferralRaw)
		plus(&childTreas, tr.TreasuryRaw)
	}
	for id, l := range images.lots {
		if l.OriginOrderID == t.Scope.OrderID && !seen[id] {
			return deny
		}
	}
	if qty != t.FilledRaw || total.Sign() <= 0 || total.String() != t.PaidFeeRaw || ref.String() != t.ReferralPaidRaw || treas.String() != t.TreasuryPaidRaw ||
		childFee.String() != t.ChildPaidFeeRaw || childRef.String() != t.ChildReferralPaidRaw || childTreas.String() != t.ChildTreasuryPaidRaw {
		return deny
	}
	return nil
}
