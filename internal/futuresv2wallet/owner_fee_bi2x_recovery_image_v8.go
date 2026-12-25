package futuresv2wallet

import (
	"encoding/json"
	"math/big"
	"strings"
)

const bi2xFeeSourceMaxV8 = 4 << 20
const bi2xFeeBookMaxV8 = 512 << 10

// Exact native SQL to_jsonb(order) projection. PostgreSQL bytea is literal
// \x followed by lowercase hex, not a regenerated JSON digest.
type bi2xFeeNativeOrderV8 struct {
	ID             string `json:"order_id"`
	ReleaseRef     string `json:"release_ref"`
	ReleaseEpoch   int64  `json:"release_epoch"`
	Symbol         string `json:"symbol"`
	OwnerID        string `json:"owner_id"`
	ClientID       string `json:"client_id"`
	Side           string `json:"side"`
	PlanRef        string `json:"plan_ref"`
	PolicyRef      string `json:"policy_ref"`
	PolicyDigest   string `json:"policy_digest"`
	TermsDigest    string `json:"terms_digest"`
	OrderType      string `json:"order_type"`
	TimeInForce    string `json:"time_in_force"`
	LimitRaw       int64  `json:"limit_raw"`
	CeilingRaw     int64  `json:"ceiling_raw"`
	Leverage       int64  `json:"leverage"`
	QtyRaw         int64  `json:"qty_raw"`
	FilledRaw      int64  `json:"filled_raw"`
	RemainingRaw   int64  `json:"remaining_raw"`
	CanceledRaw    int64  `json:"canceled_raw"`
	RiskRaw        int64  `json:"risk_raw"`
	PositionFeeRaw int64  `json:"position_fee_raw"`
	OpeningFeeRaw  int64  `json:"opening_fee_raw"`
	Version        int64  `json:"version"`
	CreatedNS      int64  `json:"created_ns"`
	State          string `json:"state"`
}
type bi2xFeeNativeLotV8 struct {
	ID             string `json:"lot_id"`
	OriginOrderID  string `json:"origin_order_id"`
	EffectID       string `json:"effect_id"`
	ReleaseRef     string `json:"release_ref"`
	ReleaseEpoch   int64  `json:"release_epoch"`
	Symbol         string `json:"symbol"`
	OwnerID        string `json:"owner_id"`
	Side           string `json:"side"`
	QtyRaw         int64  `json:"qty_raw"`
	EntryRaw       int64  `json:"entry_raw"`
	RiskRaw        int64  `json:"risk_raw"`
	PositionFeeRaw int64  `json:"position_fee_raw"`
	Version        int64  `json:"version"`
}
type bi2xFeeImageScopeV8 struct {
	Version      int    `json:"version"`
	Lane         string `json:"lane"`
	CustodyLane  string `json:"custodyLane"`
	ReleaseRef   string `json:"releaseRef"`
	ReleaseEpoch int64  `json:"releaseEpoch"`
	Symbol       string `json:"symbol"`
	BookSequence int64  `json:"bookSequence"`
}
type bi2xFeeNativeBookRowV8 struct {
	Order          bi2xFeeNativeOrderV8 `json:"order"`
	CustodyVersion int64                `json:"custodyVersion"`
	CustodySHA256  string               `json:"custodySha256"`
}
type bi2xFeeNativeBookV8 struct {
	bi2xFeeImageScopeV8
	Orders []bi2xFeeNativeBookRowV8 `json:"orders"`
}
type bi2xFeeNativeCustodyV8 struct {
	OwnerID       string `json:"ownerId"`
	CustodyRef    string `json:"custodyRef"`
	Revision      int64  `json:"revision"`
	CustodySHA256 string `json:"custodySha256"`
	TotalRaw      string `json:"totalRaw"`
	HeldRaw       string `json:"heldRaw"`
}
type bi2xFeeNativeIdentityV8 struct {
	OrderID         string `json:"orderId"`
	OwnerID         string `json:"ownerId"`
	ClientID        string `json:"clientId"`
	OuterPlanSHA256 string `json:"outerPlanSha256"`
}
type bi2xFeeNativeRecipientV8 struct {
	RecipientID    string `json:"recipientId"`
	CustodyRef     string `json:"custodyRef"`
	ApprovalRef    string `json:"approvalRef"`
	ApprovalSHA256 string `json:"approvalSha256"`
	CreditedRaw    string `json:"creditedRaw"`
	Revision       int64  `json:"revision"`
	CustodySHA256  string `json:"custodySha256"`
}
type bi2xFeeNativeClearingV8 struct {
	OwnerID       string      `json:"ownerId"`
	CustodyRef    string      `json:"custodyRef"`
	Version       int64       `json:"version"`
	FundedRaw     json.Number `json:"fundedRaw"`
	PrincipalRaw  json.Number `json:"principalRaw"`
	SurplusRaw    json.Number `json:"surplusRaw"`
	CustodySHA256 string      `json:"custodySha256"`
}
type bi2xFeeNativeEffectV8 struct {
	EffectID        string `json:"effectId"`
	Role            string `json:"role"`
	OuterPlanSHA256 string `json:"outerPlanSha256"`
	ReceiptSHA256   string `json:"receiptSha256"`
}
type bi2xFeeNativePostingV8 struct {
	EffectID      string      `json:"effectId"`
	Role          string      `json:"role"`
	Kind          string      `json:"kind"`
	RecipientID   string      `json:"recipientId"`
	AmountRaw     json.Number `json:"amountRaw"`
	PostingSHA256 string      `json:"postingSha256"`
}
type bi2xFeeNativeOutcomeHeadV8 struct {
	OuterPlanSHA256 string `json:"outerPlanSha256"`
	OutcomeSHA256   string `json:"outcomeSha256"`
}
type bi2xFeeNativeOutboxV8 struct {
	OuterPlanSHA256 string `json:"outerPlanSha256"`
	DispatchNo      int64  `json:"dispatchNo"`
	EventSHA256     string `json:"eventSha256"`
}
type bi2xFeeNativeSourceV8 struct {
	bi2xFeeImageScopeV8
	WriterID         string                       `json:"writerId"`
	WriterGeneration int64                        `json:"writerGeneration"`
	SourceSequence   int64                        `json:"sourceSequence"`
	BookSHA256       string                       `json:"bookSha256"`
	Custody          []bi2xFeeNativeCustodyV8     `json:"custody"`
	Identities       []bi2xFeeNativeIdentityV8    `json:"identities"`
	Orders           []bi2xFeeNativeOrderV8       `json:"orders"`
	Positions        []bi2xFeeNativeLotV8         `json:"positions"`
	FeeRecipients    []bi2xFeeNativeRecipientV8   `json:"feeRecipients"`
	Clearing         []bi2xFeeNativeClearingV8    `json:"clearing"`
	Effects          []bi2xFeeNativeEffectV8      `json:"effects"`
	FeePostings      []bi2xFeeNativePostingV8     `json:"feePostings"`
	Outcomes         []bi2xFeeNativeOutcomeHeadV8 `json:"outcomes"`
	Outbox           []bi2xFeeNativeOutboxV8      `json:"outbox"`
}
type bi2xFeeImagesV8 struct {
	Source     bi2xFeeNativeSourceV8
	Book       bi2xFeeNativeBookV8
	projection []OwnerModeRecoveryBookRowV3
}

func bi2xFeeScopedOrderV8(o bi2xFeeNativeOrderV8, s bi2xFeeImageScopeV8) bool {
	if o.ReleaseRef != s.ReleaseRef || o.ReleaseEpoch != s.ReleaseEpoch || o.Symbol != s.Symbol ||
		!ownerModeIDsV3(o.ID, o.OwnerID, o.ClientID, o.PlanRef, o.PolicyRef) || o.ID != OwnerModeOrderIDV3(o.Symbol, o.ReleaseRef, o.OwnerID, o.ClientID) ||
		!bi2xFeeByteDigestV8(o.PolicyDigest) || !bi2xFeeByteDigestV8(o.TermsDigest) ||
		(o.Side != "LONG" && o.Side != "SHORT") || (o.OrderType != "LIMIT" && o.OrderType != "MARKET") ||
		(o.TimeInForce != "GTC" && o.TimeInForce != "IOC" && o.TimeInForce != "FOK") ||
		o.LimitRaw < 0 || o.CeilingRaw <= 0 || o.Leverage < 1 || o.Leverage > 50 || o.QtyRaw <= 0 || o.FilledRaw < 0 || o.FilledRaw > o.QtyRaw || o.RemainingRaw < 0 || o.RemainingRaw > o.QtyRaw-o.FilledRaw || o.CanceledRaw != o.QtyRaw-o.FilledRaw-o.RemainingRaw ||
		o.RiskRaw < 0 || o.PositionFeeRaw < 0 || o.OpeningFeeRaw < 0 || o.Version < 1 || o.CreatedNS < 1 {
		return false
	}
	switch o.State {
	case "OPEN":
		return o.RemainingRaw > 0 && o.CanceledRaw == 0 && o.RiskRaw > 0 && o.OrderType == "LIMIT" && o.TimeInForce == "GTC" && o.LimitRaw > 0 && o.CeilingRaw >= o.LimitRaw && (o.Side != "LONG" || o.CeilingRaw == o.LimitRaw)
	case "FILLED":
		return o.RemainingRaw == 0 && o.CanceledRaw == 0 && o.RiskRaw == 0 && o.PositionFeeRaw == 0 && o.OpeningFeeRaw == 0
	case "CANCELED":
		return o.RemainingRaw == 0 && o.CanceledRaw > 0 && o.RiskRaw == 0 && o.PositionFeeRaw == 0 && o.OpeningFeeRaw == 0
	}
	return false
}
func bi2xFeeByteDigestV8(v string) bool {
	return strings.HasPrefix(v, "\\x") && ownerModeDigestsV3(v[2:])
}
func bi2xFeeImageKeyOrderV8(last, now string) bool { return now != "" && now > last }

// This parser verifies the actual complete native image including every
// historical order and lot, and exact resting-row projection. It never
// remarshal-hashes SQL bytes or supplies a missing row from an order plan.
func parseBI2XFeeNativeImagesV8(sourceRaw, bookRaw []byte, expected BI2XFeeCheckpointV8) (bi2xFeeImagesV8, bool) {
	var z bi2xFeeImagesV8
	if len(sourceRaw) == 0 || len(sourceRaw) > bi2xFeeSourceMaxV8 || len(bookRaw) == 0 || len(bookRaw) > bi2xFeeBookMaxV8 ||
		ownerModeDigestV3(sourceRaw) != expected.SourceSHA256 || ownerModeDigestV3(bookRaw) != expected.BookSHA256 {
		return z, false
	}
	var s bi2xFeeNativeSourceV8
	var b bi2xFeeNativeBookV8
	// The shared strict semantic JSON decoder rejects duplicates, unknown,
	// absent and type-coerced keys recursively, but allows PostgreSQL key order.
	if !rnDecodeV1(sourceRaw, &s, bi2xFeeSourceMaxV8) || !rnDecodeV1(bookRaw, &b, bi2xFeeBookMaxV8) {
		return z, false
	}
	scope := bi2xFeeImageScopeV8{8, BI2XFeeLaneV1, "BI2X_ONLY", expected.ReleaseRef, expected.ReleaseEpoch, expected.Symbol, expected.BookSequence}
	if expected.Version != 8 || expected.Lane != BI2XFeeLaneV1 || expected.CustodyLane != "BI2X_ONLY" || expected.Symbol != "BI2X-BI2XUSD" || !ownerModeIDsV3(expected.ReleaseRef, expected.WriterID) || expected.ReleaseEpoch <= 0 || expected.WriterGeneration <= 0 || expected.SourceSequence < 1 || expected.BookSequence < 1 || s.bi2xFeeImageScopeV8 != scope || b.bi2xFeeImageScopeV8 != scope ||
		s.WriterID != expected.WriterID || s.WriterGeneration != expected.WriterGeneration || s.SourceSequence != expected.SourceSequence || s.BookSHA256 != expected.BookSHA256 ||
		s.Custody == nil || s.Identities == nil || s.Orders == nil || s.Positions == nil || s.FeeRecipients == nil || s.Clearing == nil || s.Effects == nil || s.FeePostings == nil || s.Outcomes == nil || s.Outbox == nil || b.Orders == nil ||
		len(s.Custody) > 4096 || len(s.Identities) > 4096 || len(s.Orders) > 4096 || len(s.Positions) > 1024 || len(s.FeeRecipients) > 4096 || len(s.Clearing) > 1 || len(s.Effects) > 4096 || len(s.FeePostings) > 4096 || len(s.Outcomes) > 2048 || len(s.Outbox) != len(s.Outcomes) || s.SourceSequence != s.BookSequence || int64(len(s.Outcomes)) != s.SourceSequence-1 || len(b.Orders) > 512 {
		return z, false
	}
	custody := make(map[string]bi2xFeeNativeCustodyV8, len(s.Custody))
	refs := map[string]bool{}
	holds := map[string]*big.Int{}
	last := ""
	for _, c := range s.Custody {
		total, ok := ownerModeRecoveryIntegerV3(json.Number(c.TotalRaw))
		held, good := ownerModeRecoveryIntegerV3(json.Number(c.HeldRaw))
		if !ok || !good || total.BitLen() > 63 || held.Cmp(total) > 0 || c.Revision < 1 || !ownerModeIDsV3(c.OwnerID, c.CustodyRef) || !ownerModeDigestsV3(c.CustodySHA256) || refs[c.CustodyRef] || !bi2xFeeImageKeyOrderV8(last, c.OwnerID) {
			return z, false
		}
		last = c.OwnerID
		refs[c.CustodyRef] = true
		custody[c.OwnerID] = c
		holds[c.OwnerID] = new(big.Int)
	}
	identities := make(map[string]bi2xFeeNativeIdentityV8, len(s.Identities))
	last = ""
	for _, i := range s.Identities {
		if _, ok := custody[i.OwnerID]; !ok || !ownerModeIDsV3(i.OrderID, i.OwnerID, i.ClientID) || !ownerModeDigestsV3(i.OuterPlanSHA256) || i.OrderID != OwnerModeOrderIDV3(scope.Symbol, scope.ReleaseRef, i.OwnerID, i.ClientID) || !bi2xFeeImageKeyOrderV8(last, i.OrderID) {
			return z, false
		}
		last = i.OrderID
		identities[i.OrderID] = i
	}
	orders := make(map[string]bi2xFeeNativeOrderV8, len(s.Orders))
	resting := map[string]bool{}
	last = ""
	addHold := func(owner string, values ...int64) {
		for _, v := range values {
			holds[owner].Add(holds[owner], big.NewInt(v))
		}
	}
	for _, o := range s.Orders {
		identity, ok := identities[o.ID]
		if !ok || identity.OwnerID != o.OwnerID || identity.ClientID != o.ClientID || !bi2xFeeScopedOrderV8(o, scope) || !bi2xFeeImageKeyOrderV8(last, o.ID) {
			return z, false
		}
		last = o.ID
		orders[o.ID] = o
		if o.State == "OPEN" {
			resting[o.ID] = true
		}
		addHold(o.OwnerID, o.RiskRaw, o.PositionFeeRaw, o.OpeningFeeRaw)
	}
	last = ""
	for _, l := range s.Positions {
		o, ok := orders[l.OriginOrderID]
		if !ok || o.OwnerID != l.OwnerID || o.Side != l.Side || l.ReleaseRef != scope.ReleaseRef || l.ReleaseEpoch != scope.ReleaseEpoch || l.Symbol != scope.Symbol ||
			!ownerModeIDsV3(l.OriginOrderID, l.EffectID, l.OwnerID) || !strings.HasSuffix(l.ID, ":"+l.Side) || !ownerModeIDsV3(strings.TrimSuffix(l.ID, ":"+l.Side)) || !bi2xFeeImageKeyOrderV8(last, l.ID) || l.Version < 1 || l.QtyRaw < 0 || l.EntryRaw < 0 || l.RiskRaw < 0 || l.PositionFeeRaw < 0 || (l.QtyRaw == 0 && (l.EntryRaw != 0 || l.RiskRaw != 0 || l.PositionFeeRaw != 0)) || (l.QtyRaw > 0 && (l.EntryRaw <= 0 || l.RiskRaw <= 0)) {
			return z, false
		}
		last = l.ID
		addHold(l.OwnerID, l.RiskRaw, l.PositionFeeRaw)
	}
	for id, h := range holds {
		if h.String() != custody[id].HeldRaw {
			return z, false
		}
	}
	last = ""
	recipients := map[string]bi2xFeeNativeRecipientV8{}
	for _, r := range s.FeeRecipients {
		if _, ok := ownerModeRecoveryIntegerV3(json.Number(r.CreditedRaw)); !ok || !ownerModeIDsV3(r.RecipientID, r.CustodyRef, r.ApprovalRef) || !ownerModeDigestsV3(r.ApprovalSHA256, r.CustodySHA256) || r.Revision < 1 || refs[r.CustodyRef] || !bi2xFeeImageKeyOrderV8(last, r.RecipientID) {
			return z, false
		}
		last = r.RecipientID
		refs[r.CustodyRef] = true
		recipients[r.RecipientID] = r
	}
	for _, c := range s.Clearing {
		f, ok := ownerModeRecoveryIntegerV3(c.FundedRaw)
		p, good := ownerModeRecoveryIntegerV3(c.PrincipalRaw)
		su, sur := ownerModeRecoveryIntegerV3(c.SurplusRaw)
		if !ok || !good || !sur || f.Sign() <= 0 || p.Cmp(f) > 0 || (su.Sign() > 0 && p.Cmp(f) != 0) || new(big.Int).Add(p, su).BitLen() > 63 || custody[c.OwnerID].OwnerID != "" || !ownerModeIDsV3(c.OwnerID, c.CustodyRef) || refs[c.CustodyRef] || c.Version < 1 || !ownerModeDigestsV3(c.CustodySHA256) {
			return z, false
		}
	}
	outcomes := map[string]bool{}
	outcomeDigests := map[string]bool{}
	for _, o := range s.Outcomes {
		if !ownerModeDigestsV3(o.OuterPlanSHA256, o.OutcomeSHA256) || outcomes[o.OuterPlanSHA256] || outcomeDigests[o.OutcomeSHA256] {
			return z, false
		}
		outcomes[o.OuterPlanSHA256] = true
		outcomeDigests[o.OutcomeSHA256] = true
	}
	outbox := map[string]bool{}
	eventDigests := map[string]bool{}
	var dispatch int64
	for _, o := range s.Outbox {
		if !outcomes[o.OuterPlanSHA256] || outbox[o.OuterPlanSHA256] || !ownerModeDigestsV3(o.EventSHA256) || eventDigests[o.EventSHA256] || o.DispatchNo <= dispatch || o.DispatchNo-dispatch != 1 {
			return z, false
		}
		dispatch = o.DispatchNo
		outbox[o.OuterPlanSHA256] = true
		eventDigests[o.EventSHA256] = true
	}
	for _, i := range s.Identities {
		if !outcomes[i.OuterPlanSHA256] {
			return z, false
		}
	}
	last = ""
	effects := map[string]bi2xFeeNativeEffectV8{}
	receiptDigests := map[string]bool{}
	for _, e := range s.Effects {
		k := e.EffectID + "\x00" + e.Role
		if !ownerModeIDsV3(e.EffectID) || (e.Role != "OWNER" && e.Role != "MAKER" && e.Role != "TAKER") || !ownerModeDigestsV3(e.ReceiptSHA256) || receiptDigests[e.ReceiptSHA256] || !outcomes[e.OuterPlanSHA256] || !bi2xFeeImageKeyOrderV8(last, k) {
			return z, false
		}
		last = k
		effects[k] = e
		receiptDigests[e.ReceiptSHA256] = true
	}
	last = ""
	postingDigests := map[string]bool{}
	for _, p := range s.FeePostings {
		k := p.EffectID + "\x00" + p.Role
		amount, ok := ownerModeRecoveryIntegerV3(p.AmountRaw)
		if _, found := effects[k]; !found || (p.Role != "MAKER" && p.Role != "TAKER") || !ok || amount.BitLen() > 63 || (p.Kind != "REFERRAL" && p.Kind != "TREASURY") || !ownerModeDigestsV3(p.PostingSHA256) || postingDigests[p.PostingSHA256] || recipients[p.RecipientID].RecipientID != p.RecipientID || !bi2xFeeImageKeyOrderV8(last, k+"\x00"+p.Kind) {
			return z, false
		}
		last = k + "\x00" + p.Kind
		postingDigests[p.PostingSHA256] = true
	}
	projection := make([]OwnerModeRecoveryBookRowV3, 0, len(b.Orders))
	last = ""
	var created int64
	for _, r := range b.Orders {
		o := r.Order
		c, ok := custody[o.OwnerID]
		if !ok || !resting[o.ID] || orders[o.ID] != o || c.Revision != r.CustodyVersion || c.CustodySHA256 != r.CustodySHA256 || o.CreatedNS < created || (o.CreatedNS == created && o.ID <= last) {
			return z, false
		}
		created = o.CreatedNS
		last = o.ID
		delete(resting, o.ID)
		held := new(big.Int).Add(big.NewInt(o.RiskRaw), big.NewInt(o.PositionFeeRaw))
		held.Add(held, big.NewInt(o.OpeningFeeRaw))
		projection = append(projection, OwnerModeRecoveryBookRowV3{ID: o.ID, Account: o.OwnerID, ClientID: o.ClientID, Side: o.Side, PriceRaw: o.LimitRaw, MaxPriceRaw: o.CeilingRaw, QtyRaw: o.QtyRaw, FilledRaw: o.FilledRaw, RemainingRaw: o.RemainingRaw, Leverage: o.Leverage, HeldRaw: json.Number(held.String()), HeldRiskRaw: o.RiskRaw, HeldFeeRaw: o.PositionFeeRaw, CreatedNS: o.CreatedNS, Version: o.Version, PolicyRef: o.PolicyRef, PolicySHA256: o.PolicyDigest[2:], CustodyRef: c.CustodyRef, CustodyVersion: c.Revision, CustodySHA256: c.CustodySHA256})
	}
	if len(resting) != 0 {
		return z, false
	}
	return bi2xFeeImagesV8{Source: s, Book: b, projection: projection}, true
}
