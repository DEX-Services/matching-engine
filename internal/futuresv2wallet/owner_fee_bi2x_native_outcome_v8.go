package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"math/big"
	"strings"
)

// Original native JSONB bytes only. A locally valid outcome is not a
// signed current source/Book, fund authorization or replay permission.
type BI2XFeeNativeLegOriginalV8 struct {
	EffectID string `json:"effectId"`
	Role     string `json:"role"`
	OwnerFeeOriginalV1
}
type BI2XFeeNativePostingOriginalV8 struct {
	EffectID string `json:"effectId"`
	Role     string `json:"role"`
	Kind     string `json:"kind"`
	OwnerFeeOriginalV1
}
type BI2XFeeNativeOutcomeV8 struct {
	Version          int                              `json:"version"`
	Lane             string                           `json:"lane"`
	OuterPlanSHA256  string                           `json:"outerPlanSha256"`
	InnerPlanSHA256  string                           `json:"innerPlanSha256"`
	PlanRef          string                           `json:"planRef"`
	Kind             string                           `json:"kind"`
	Disposition      string                           `json:"disposition"`
	RefusalReason    string                           `json:"refusalReason"`
	RequestedQtyRaw  int64                            `json:"requestedQtyRaw"`
	FilledQtyRaw     int64                            `json:"filledQtyRaw"`
	CanceledQtyRaw   int64                            `json:"canceledQtyRaw"`
	RestingQtyRaw    int64                            `json:"restingQtyRaw"`
	DecisionUnix     int64                            `json:"decisionUnix"`
	ReleaseRef       string                           `json:"releaseRef"`
	ReleaseEpoch     int64                            `json:"releaseEpoch"`
	Symbol           string                           `json:"symbol"`
	WriterID         string                           `json:"writerId"`
	WriterGeneration int64                            `json:"writerGeneration"`
	SourceSequence   int64                            `json:"sourceSequence"`
	BookSequence     int64                            `json:"bookSequence"`
	Receipts         []BI2XFeeNativeLegOriginalV8     `json:"receipts"`
	Postings         []BI2XFeeNativePostingOriginalV8 `json:"postings"`
	Clearing         *OwnerFeeOriginalV1              `json:"clearing"`
}
type v8NativeOrder struct {
	ID           string `json:"order_id"`
	Release      string `json:"release_ref"`
	Epoch        int64  `json:"release_epoch"`
	Symbol       string `json:"symbol"`
	Owner        string `json:"owner_id"`
	Client       string `json:"client_id"`
	Side         string `json:"side"`
	Plan         string `json:"plan_ref"`
	Policy       string `json:"policy_ref"`
	PolicyDigest string `json:"policy_digest"`
	TermsDigest  string `json:"terms_digest"`
	Type         string `json:"order_type"`
	TIF          string `json:"time_in_force"`
	Limit        int64  `json:"limit_raw"`
	Ceiling      int64  `json:"ceiling_raw"`
	Leverage     int64  `json:"leverage"`
	Qty          int64  `json:"qty_raw"`
	Filled       int64  `json:"filled_raw"`
	Remaining    int64  `json:"remaining_raw"`
	Canceled     int64  `json:"canceled_raw"`
	Risk         int64  `json:"risk_raw"`
	PositionFee  int64  `json:"position_fee_raw"`
	OpeningFee   int64  `json:"opening_fee_raw"`
	Version      int64  `json:"version"`
	Created      int64  `json:"created_ns"`
	State        string `json:"state"`
}
type v8NativeLot struct {
	ID          string `json:"lot_id"`
	Order       string `json:"origin_order_id"`
	Effect      string `json:"effect_id"`
	Release     string `json:"release_ref"`
	Epoch       int64  `json:"release_epoch"`
	Symbol      string `json:"symbol"`
	Owner       string `json:"owner_id"`
	Side        string `json:"side"`
	Qty         int64  `json:"qty_raw"`
	Entry       int64  `json:"entry_raw"`
	Risk        int64  `json:"risk_raw"`
	PositionFee int64  `json:"position_fee_raw"`
	Version     int64  `json:"version"`
}
type v8NativeLeg struct {
	Version       int             `json:"version"`
	Lane          string          `json:"lane"`
	Outer         string          `json:"outerPlanSha256"`
	Effect        string          `json:"effectId"`
	Kind          string          `json:"kind"`
	Role          string          `json:"role"`
	Owner         string          `json:"ownerId"`
	Order         string          `json:"orderId"`
	LotID         string          `json:"lotId"`
	Terms         string          `json:"termsSha256"`
	Qty           int64           `json:"qtyRaw"`
	Price         int64           `json:"priceRaw"`
	BeforeOrder   json.RawMessage `json:"beforeOrder"`
	AfterOrder    json.RawMessage `json:"afterOrder"`
	Lot           json.RawMessage `json:"lot"`
	BeforeLot     json.RawMessage `json:"beforeLot"`
	AfterLot      json.RawMessage `json:"afterLot"`
	Allocation    json.RawMessage `json:"allocation"`
	VersionBefore int64           `json:"custodyVersionBefore"`
	VersionAfter  int64           `json:"custodyVersionAfter"`
	DigestBefore  string          `json:"custodySha256Before"`
	DigestAfter   string          `json:"custodySha256After"`
	TotalBefore   string          `json:"totalBeforeRaw"`
	TotalAfter    string          `json:"totalAfterRaw"`
	HeldBefore    string          `json:"heldBeforeRaw"`
	HeldAfter     string          `json:"heldAfterRaw"`
	Notional      int64           `json:"notionalRaw"`
	Rate          int64           `json:"effectiveRateRaw8"`
	Fee           int64           `json:"feeRaw"`
	Referral      int64           `json:"referralRaw"`
	Treasury      int64           `json:"treasuryRaw"`
}
type v8NativePosting struct {
	Version       int    `json:"version"`
	Lane          string `json:"lane"`
	Outer         string `json:"outerPlanSha256"`
	Effect        string `json:"effectId"`
	Role          string `json:"role"`
	Kind          string `json:"kind"`
	Recipient     string `json:"recipientId"`
	Custody       string `json:"custodyRef"`
	Approval      string `json:"approvalRef"`
	ApprovalSHA   string `json:"approvalSha256"`
	VersionBefore int64  `json:"custodyVersionBefore"`
	VersionAfter  int64  `json:"custodyVersionAfter"`
	DigestBefore  string `json:"custodySha256Before"`
	DigestAfter   string `json:"custodySha256After"`
	CreditBefore  string `json:"creditedBeforeRaw"`
	CreditAfter   string `json:"creditedAfterRaw"`
	Credit        int64  `json:"creditRaw"`
}
type v8NativePool struct {
	Release       string `json:"release_ref"`
	Epoch         int64  `json:"release_epoch"`
	Symbol        string `json:"symbol"`
	Owner         string `json:"owner_id"`
	Custody       string `json:"custody_ref"`
	Funding       string `json:"funding_ref"`
	Approval      string `json:"approval_ref"`
	ApprovalSHA   string `json:"approval_digest"`
	ApprovedUntil string `json:"approved_until"`
	Active        bool   `json:"active"`
	Funded        int64  `json:"funded_raw"`
	Principal     int64  `json:"principal_raw"`
	Surplus       int64  `json:"surplus_raw"`
	Version       int64  `json:"version"`
}

func v8Sum(v ...int64) *big.Int {
	n := new(big.Int)
	for _, x := range v {
		n.Add(n, big.NewInt(x))
	}
	return n
}
func v8EqualSum(a int64, v ...int64) bool { return v8Sum(v...).Cmp(big.NewInt(a)) == 0 }
func v8Diff(after, before string, delta *big.Int) bool {
	a, ok := feeDecimal38V1(after)
	if !ok {
		return false
	}
	b, ok := feeDecimal38V1(before)
	return ok && new(big.Int).Sub(a, b).Cmp(delta) == 0
}
func v8CashBounds(total, held string) bool {
	a, ok := feeDecimal38V1(total)
	if !ok || a.Cmp(big.NewInt(math.MaxInt64)) > 0 {
		return false
	}
	b, ok := feeDecimal38V1(held)
	return ok && b.Cmp(a) <= 0
}
func v8PgDigest(x string) bool { return strings.HasPrefix(x, "\\x") && ownerModeValidDigestV3(x[2:]) }
func v8Next(a, b int64) bool   { return a > 0 && a < math.MaxInt64 && b == a+1 }
func v8NativeOrderRead(raw []byte) (v8NativeOrder, bool) {
	var o v8NativeOrder
	if !feeReadOutcomeObjectV1(raw, &o, []string{"order_id", "release_ref", "release_epoch", "symbol", "owner_id", "client_id", "side", "plan_ref", "policy_ref", "policy_digest", "terms_digest", "order_type", "time_in_force", "limit_raw", "ceiling_raw", "leverage", "qty_raw", "filled_raw", "remaining_raw", "canceled_raw", "risk_raw", "position_fee_raw", "opening_fee_raw", "version", "created_ns", "state"}, nil) {
		return o, false
	}
	if !ownerModeIDsV3(o.ID, o.Release, o.Symbol, o.Owner, o.Plan, o.Policy) || o.Epoch < 1 || o.Symbol != bi2xAtomicSymbol || !ownerModeClientV3.MatchString(o.Client) || !v8PgDigest(o.PolicyDigest) || !v8PgDigest(o.TermsDigest) || o.ID != OwnerModeOrderIDV3(o.Symbol, o.Release, o.Owner, o.Client) || (o.Side != "LONG" && o.Side != "SHORT") || o.Qty <= 0 || o.Filled < 0 || o.Remaining < 0 || o.Canceled < 0 || !v8EqualSum(o.Qty, o.Filled, o.Remaining, o.Canceled) || o.Risk < 0 || o.PositionFee < 0 || o.OpeningFee < 0 || o.Version < 1 || o.Created < 1 || o.Ceiling < 1 || o.Leverage < 1 || o.Leverage > 50 || o.Limit < 0 {
		return o, false
	}
	if o.Type == "MARKET" {
		if o.TIF != "IOC" || o.Limit != 0 {
			return o, false
		}
	} else if o.Type != "LIMIT" || o.Limit < 1 || o.Ceiling < o.Limit || o.TIF != "GTC" && o.TIF != "IOC" && o.TIF != "FOK" {
		return o, false
	}
	switch o.State {
	case "OPEN":
		return o, o.Remaining > 0 && o.Canceled == 0 && o.Risk > 0
	case "FILLED":
		return o, o.Remaining == 0 && o.Canceled == 0 && o.Risk == 0 && o.PositionFee == 0 && o.OpeningFee == 0
	case "CANCELED":
		return o, o.Remaining == 0 && o.Canceled > 0 && o.Risk == 0 && o.PositionFee == 0 && o.OpeningFee == 0
	}
	return o, false
}
func v8NativeLotRead(raw []byte) (v8NativeLot, bool) {
	var l v8NativeLot
	if !feeReadOutcomeObjectV1(raw, &l, []string{"lot_id", "origin_order_id", "effect_id", "release_ref", "release_epoch", "symbol", "owner_id", "side", "qty_raw", "entry_raw", "risk_raw", "position_fee_raw", "version"}, nil) {
		return l, false
	}
	return l, ownerModeIDsV3(l.Order, l.Effect, l.Release, l.Symbol, l.Owner) && strings.HasSuffix(l.ID, ":"+l.Side) && ownerModeIDsV3(strings.TrimSuffix(l.ID, ":"+l.Side)) && l.Epoch > 0 && l.Symbol == bi2xAtomicSymbol && (l.Side == "LONG" || l.Side == "SHORT") && l.Qty >= 0 && l.Entry >= 0 && l.Risk >= 0 && l.PositionFee >= 0 && l.Version > 0 && ((l.Qty == 0 && l.Entry == 0 && l.Risk == 0 && l.PositionFee == 0) || (l.Qty > 0 && l.Entry > 0 && l.Risk > 0))
}
func v8OrderImmutable(a, b v8NativeOrder) bool {
	a.Filled, a.Remaining, a.Canceled, a.Risk, a.PositionFee, a.OpeningFee, a.Version, a.State = 0, 0, 0, 0, 0, 0, 0, ""
	b.Filled, b.Remaining, b.Canceled, b.Risk, b.PositionFee, b.OpeningFee, b.Version, b.State = 0, 0, 0, 0, 0, 0, 0, ""
	return a == b
}
func v8LotImmutable(a, b v8NativeLot) bool {
	a.Qty, a.Entry, a.Risk, a.PositionFee, a.Version = 0, 0, 0, 0, 0
	b.Qty, b.Entry, b.Risk, b.PositionFee, b.Version = 0, 0, 0, 0, 0
	return a == b
}
func v8Risk(q, px, lev int64, entry bool) (int64, bool) {
	if q < 1 || px < 1 || lev < 1 {
		return 0, false
	}
	n := new(big.Int).Mul(big.NewInt(q), big.NewInt(px))
	if !entry {
		n.Add(n, big.NewInt(9999999999))
	}
	n.Quo(n, big.NewInt(10000000000))
	if !n.IsInt64() || n.Sign() <= 0 {
		return 0, false
	}
	n.Add(n, big.NewInt(lev-1)).Quo(n, big.NewInt(lev))
	return n.Int64(), n.IsInt64() && n.Sign() > 0
}

type v8ExpectLeg struct {
	effect, role, kind, owner, order, terms string
	qty, price                              int64
	fee                                     OwnerFeeAllocationV1
	termsRow                                *BI2XFeeTermsV1
	intent                                  *OwnerModeIntentV3
	fill                                    *OwnerModeFillV3
	closeLeg                                *AtomicV3ExitLeg
	allocation                              *OwnerFeeExitAllocationV1
	cancelOpening                           int64
}
type v8CustodyTail struct {
	v                   int64
	digest, total, held string
}

func v8StrictOriginalV8(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if !rnTokenV1(d, 0) {
		return false
	}
	_, e := d.Token()
	return e == io.EOF
}
func v8NativeLegRead(raw []byte, kind string) (v8NativeLeg, bool) {
	if !v8StrictOriginalV8(raw) {
		return v8NativeLeg{}, false
	}
	k := []string{"version", "lane", "outerPlanSha256", "effectId", "kind", "role", "ownerId", "orderId", "termsSha256", "qtyRaw", "custodyVersionBefore", "custodyVersionAfter", "custodySha256Before", "custodySha256After", "totalBeforeRaw", "totalAfterRaw", "heldBeforeRaw", "heldAfterRaw", "feeRaw", "referralRaw", "treasuryRaw"}
	nullable := map[string]bool{}
	switch kind {
	case "RESERVE", "CANCEL":
		k = append(k, "beforeOrder", "afterOrder")
		nullable["beforeOrder"] = kind == "RESERVE"
	case "OPEN_FILL":
		k = append(k, "priceRaw", "beforeOrder", "afterOrder", "lot", "notionalRaw", "effectiveRateRaw8")
	case "CLOSE":
		k = append(k, "lotId", "priceRaw", "beforeLot", "afterLot", "allocation")
	default:
		return v8NativeLeg{}, false
	}
	var r v8NativeLeg
	ok := feeReadOutcomeObjectV1(raw, &r, k, nullable)
	return r, ok
}
func v8VerifyLeg(r v8NativeLeg, e v8ExpectLeg, context bi2xFeePlanContextV1, planRef, outerSHA string, tails map[string]v8CustodyTail, orders map[string]v8NativeOrder) bool {
	if r.Version != 8 || r.Lane != BI2XFeeLaneV1 || r.Outer != outerSHA || r.Effect != e.effect || r.Role != e.role || r.Kind != e.kind || r.Owner != e.owner || r.Order != e.order || r.Terms != e.terms || r.Qty != e.qty || r.Price != e.price || r.Fee != e.fee.FeeRaw || r.Referral != e.fee.ReferralRaw || r.Treasury != e.fee.TreasuryRaw || !v8Next(r.VersionBefore, r.VersionAfter) || !ownerModeDigestsV3(r.DigestBefore, r.DigestAfter) || r.DigestBefore == r.DigestAfter || !v8CashBounds(r.TotalBefore, r.HeldBefore) || !v8CashBounds(r.TotalAfter, r.HeldAfter) {
		return false
	}
	if known, ok := tails[e.owner]; ok {
		if known != (v8CustodyTail{r.VersionBefore, r.DigestBefore, r.TotalBefore, r.HeldBefore}) {
			return false
		}
	} else {
		switch {
		case e.intent != nil:
			if r.VersionBefore != e.intent.CustodyVersion || r.DigestBefore != e.intent.CustodySHA256 {
				return false
			}
		case e.fill != nil && e.role == "MAKER":
			if r.VersionBefore != e.fill.MakerCustodyVersion || r.DigestBefore != e.fill.MakerCustodySHA256 {
				return false
			}
		case e.closeLeg != nil:
			if r.VersionBefore != e.closeLeg.CustodyVersion || r.DigestBefore != e.closeLeg.CustodySHA256 {
				return false
			}
		default:
			return false
		}
	}
	var hdelta, tdelta *big.Int
	switch e.kind {
	case "RESERVE":
		if !bytes.Equal(bytes.TrimSpace(r.BeforeOrder), []byte("null")) || e.intent == nil || e.termsRow == nil {
			return false
		}
		a, ok := v8NativeOrderRead(r.AfterOrder)
		if !ok || a.Version != 1 || a.Filled != 0 || a.Canceled != 0 || a.Qty != e.qty || a.Remaining != e.qty || a.State != "OPEN" || a.Plan != planRef || a.Owner != e.owner || a.ID != e.order || a.Client != e.intent.ClientID || a.Side != e.intent.Side || a.Policy != e.intent.PolicyRef || a.PolicyDigest != "\\x"+e.intent.PolicySHA256 || a.TermsDigest != "\\x"+e.terms || a.Type != e.intent.OrderType || a.TIF != e.intent.TimeInForce || a.Limit != e.intent.LimitPriceRaw || a.Ceiling != e.intent.MaxPriceRaw || a.Leverage != e.intent.Leverage {
			return false
		}
		risk, ok := v8Risk(a.Qty, a.Ceiling, a.Leverage, false)
		esc, ok2 := e.termsRow.OpeningFeeReserve(a.Qty, a.Ceiling)
		if !ok || !ok2 || a.Risk != risk || a.OpeningFee != esc {
			return false
		}
		if a.Release != context.release || a.Epoch != context.epoch || a.Symbol != context.symbol {
			return false
		}
		orders[e.order] = a
		hdelta = v8Sum(a.Risk, a.PositionFee, a.OpeningFee)
		tdelta = new(big.Int)
	case "CANCEL", "OPEN_FILL":
		b, ok := v8NativeOrderRead(r.BeforeOrder)
		a, ok2 := v8NativeOrderRead(r.AfterOrder)
		if !ok || !ok2 || !v8OrderImmutable(a, b) || !v8Next(b.Version, a.Version) || b.ID != e.order || b.Owner != e.owner || b.TermsDigest != "\\x"+e.terms || b.Release != context.release || b.Epoch != context.epoch || b.Symbol != context.symbol || b.State != "OPEN" {
			return false
		}
		if old, ok := orders[e.order]; ok && old != b {
			return false
		}
		if e.kind == "CANCEL" {
			if e.closeLeg != nil && (b.Version != e.closeLeg.Version || b.Side != e.closeLeg.Side || b.Policy != e.closeLeg.PolicyRef || b.PolicyDigest != "\\x"+e.closeLeg.PolicySHA256 || b.Risk != e.closeLeg.RiskRaw || b.PositionFee != e.closeLeg.FeeRaw || b.OpeningFee != e.cancelOpening) {
				return false
			}
			if b.Remaining != e.qty || a.Remaining != 0 || a.Canceled != e.qty || a.Filled != b.Filled || a.State != "CANCELED" {
				return false
			}
			hdelta = v8Sum(-b.Risk, -b.PositionFee, -b.OpeningFee)
			tdelta = new(big.Int)
		} else {
			if e.fill == nil || e.termsRow == nil || r.Notional != e.fee.NotionalRaw || r.Rate != e.fee.EffectiveRateRaw8 || e.qty > b.Remaining || a.Remaining != b.Remaining-e.qty || a.Filled != b.Filled+e.qty || a.Canceled != 0 {
				return false
			}
			if e.role == "MAKER" && (b.Version != e.fill.MakerOrderVersion || b.Remaining != e.fill.MakerAvailableQtyRaw || b.Side != e.fill.MakerSide || b.PolicyDigest != "\\x"+e.fill.MakerPolicySHA256 || b.Limit != e.price || b.TIF != "GTC" || b.Type != "LIMIT") {
				return false
			}
			l, ok := v8NativeLotRead(r.Lot)
			risk, ok2 := v8Risk(e.qty, e.price, b.Leverage, true)
			if !ok || !ok2 || l.ID != e.fill.TradeID+":"+b.Side || l.Order != b.ID || l.Effect != e.effect || l.Owner != e.owner || l.Side != b.Side || l.Release != context.release || l.Epoch != context.epoch || l.Symbol != context.symbol || l.Qty != e.qty || l.Entry != r.Notional || l.Risk != risk || l.Version != 1 {
				return false
			}
			if v8Sum(a.Risk, l.Risk).Cmp(big.NewInt(b.Risk)) > 0 || v8Sum(a.PositionFee, l.PositionFee).Cmp(big.NewInt(b.PositionFee)) > 0 || v8Sum(a.OpeningFee, r.Fee).Cmp(big.NewInt(b.OpeningFee)) > 0 {
				return false
			}
			if a.Remaining > 0 {
				rr, ok := v8Risk(a.Remaining, a.Ceiling, a.Leverage, false)
				ro, ok2 := e.termsRow.OpeningFeeReserve(a.Remaining, a.Ceiling)
				if !ok || !ok2 || a.Risk != rr || a.OpeningFee != ro {
					return false
				}
			}
			hdelta = v8Sum(-b.Risk, -b.PositionFee, -b.OpeningFee, l.Risk, l.PositionFee, a.Risk, a.PositionFee, a.OpeningFee)
			tdelta = big.NewInt(-r.Fee)
		}
		orders[e.order] = a
	case "CLOSE":
		if e.closeLeg == nil || e.allocation == nil {
			return false
		}
		b, ok := v8NativeLotRead(r.BeforeLot)
		a, ok2 := v8NativeLotRead(r.AfterLot)
		x := e.closeLeg
		v := e.allocation
		var alloc OwnerFeeExitAllocationV1
		if !rnDecodeV1(r.Allocation, &alloc, 8192) || !feeReadOutcomeObjectV1(r.Allocation, &alloc, []string{"qtyRaw", "entryNotionalRaw", "riskReleasedRaw", "positionFeeReleasedRaw", "pnlRaw", "role", "fee"}, nil) || alloc != *v {
			return false
		}
		if !ok || !ok2 || !v8LotImmutable(a, b) || !v8Next(b.Version, a.Version) || b.Owner != e.owner || b.Order != e.order || b.ID != x.LotID || r.LotID != x.LotID || b.Side != x.Side || b.Version != x.Version || b.Qty != x.QtyRaw || b.Entry != x.EntryNotionalRaw || b.Risk != x.RiskRaw || b.PositionFee != x.FeeRaw || b.Release != context.release || b.Epoch != context.epoch || b.Symbol != context.symbol || a.Qty != b.Qty-e.qty || a.Entry != b.Entry-v.EntryNotionalRaw || a.Risk != b.Risk-v.RiskReleasedRaw || a.PositionFee != b.PositionFee-v.PositionFeeReleasedRaw {
			return false
		}
		hdelta = v8Sum(-v.RiskReleasedRaw, -v.PositionFeeReleasedRaw)
		tdelta = v8Sum(v.PnLRaw, -r.Fee)
	default:
		return false
	}
	if !v8Diff(r.HeldAfter, r.HeldBefore, hdelta) || !v8Diff(r.TotalAfter, r.TotalBefore, tdelta) {
		return false
	}
	tails[e.owner] = v8CustodyTail{r.VersionAfter, r.DigestAfter, r.TotalAfter, r.HeldAfter}
	return true
}

type v8RecipientTail struct {
	v              int64
	digest, credit string
}

func v8VerifyPosting(r v8NativePosting, e v8ExpectLeg, w OwnerFeeRecipientV1, kind, outerSHA string, credit int64, tails map[string]v8RecipientTail, current *BI2XFeeVerifiedCurrentRecipientsV1) bool {
	if r.Version != 8 || r.Lane != BI2XFeeLaneV1 || r.Outer != outerSHA || r.Effect != e.effect || r.Role != e.role || r.Kind != kind || r.Recipient != w.RecipientID || r.Custody != w.CustodyRef || r.Approval != w.ApprovalRef || r.ApprovalSHA != w.ApprovalSHA256 || r.Credit != credit || r.Credit < 0 || r.VersionBefore < 1 || !ownerModeDigestsV3(r.DigestBefore, r.DigestAfter) || !v8Diff(r.CreditAfter, r.CreditBefore, big.NewInt(r.Credit)) {
		return false
	}
	if prev, ok := tails[r.Recipient]; ok {
		if prev != (v8RecipientTail{r.VersionBefore, r.DigestBefore, r.CreditBefore}) {
			return false
		}
	} else {
		if r.VersionBefore < w.CustodyVersion || (r.VersionBefore == w.CustodyVersion && r.DigestBefore != w.CustodySHA256) {
			return false
		}
		if current != nil {
			head, ok := current.Head(w.RecipientID)
			if !ok || !sameFeeRecipientIdentityV1(head.Recipient, w) || r.VersionBefore != head.Recipient.CustodyVersion || r.DigestBefore != head.Recipient.CustodySHA256 || r.CreditBefore != head.CreditedRaw {
				return false
			}
		}
	}
	if r.Credit == 0 {
		if r.VersionBefore != r.VersionAfter || r.DigestBefore != r.DigestAfter {
			return false
		}
	} else if !v8Next(r.VersionBefore, r.VersionAfter) || r.DigestBefore == r.DigestAfter {
		return false
	}
	tails[r.Recipient] = v8RecipientTail{r.VersionAfter, r.DigestAfter, r.CreditAfter}
	return true
}
func v8PoolRead(raw []byte) (v8NativePool, bool) {
	var p v8NativePool
	if !feeReadOutcomeObjectV1(raw, &p, []string{"release_ref", "release_epoch", "symbol", "owner_id", "custody_ref", "funding_ref", "approval_ref", "approval_digest", "approved_until", "active", "funded_raw", "principal_raw", "surplus_raw", "version"}, nil) {
		return p, false
	}
	return p, ownerModeIDsV3(p.Release, p.Symbol, p.Owner, p.Custody, p.Funding, p.Approval) && p.Symbol == bi2xAtomicSymbol && p.Epoch > 0 && v8PgDigest(p.ApprovalSHA) && p.ApprovedUntil != "" && p.Active && p.Funded > 0 && p.Principal >= 0 && p.Principal <= p.Funded && p.Surplus >= 0 && (p.Surplus == 0 || p.Principal == p.Funded) && v8Sum(p.Principal, p.Surplus).Cmp(big.NewInt(math.MaxInt64)) <= 0 && p.Version > 0
}
func v8VerifyClearing(raw []byte, p AtomicV3ExitPlan, fee BI2XFeeExitPlanV1, outerSHA string) bool {
	var c struct {
		Version      int             `json:"version"`
		Lane         string          `json:"lane"`
		Outer        string          `json:"outerPlanSha256"`
		Effect       string          `json:"effectId"`
		Net          string          `json:"netTradingPnLRaw"`
		Before       json.RawMessage `json:"clearingBefore"`
		After        json.RawMessage `json:"clearingAfter"`
		DigestBefore string          `json:"clearingSha256Before"`
		DigestAfter  string          `json:"clearingSha256After"`
	}
	if fee.FirstAllocation == nil || fee.SecondAllocation == nil || p.Clearing == nil || !feeReadOutcomeObjectV1(raw, &c, []string{"version", "lane", "outerPlanSha256", "effectId", "netTradingPnLRaw", "clearingBefore", "clearingAfter", "clearingSha256Before", "clearingSha256After"}, nil) || c.Version != 8 || c.Lane != BI2XFeeLaneV1 || c.Outer != outerSHA || c.Effect != p.EffectID || c.DigestBefore != p.Clearing.CustodySHA256 || !ownerModeDigestsV3(c.DigestBefore, c.DigestAfter) || c.DigestBefore == c.DigestAfter {
		return false
	}
	net := v8Sum(fee.FirstAllocation.PnLRaw, fee.SecondAllocation.PnLRaw)
	if c.Net != net.String() {
		return false
	}
	before, ok := v8PoolRead(c.Before)
	after, ok2 := v8PoolRead(c.After)
	g := p.Clearing
	if !ok || !ok2 || before.Release != p.ReleaseRef || before.Epoch != p.ReleaseEpoch || before.Symbol != p.Symbol || before.Owner != g.OwnerID || before.Custody != g.CustodyRef || before.Version != g.Version || before.Funded != g.FundedRaw || before.Principal != g.PrincipalRaw || before.Surplus != g.SurplusRaw || !v8Next(before.Version, after.Version) {
		return false
	}
	a, b := before, after
	a.Principal, a.Surplus, a.Version = 0, 0, 0
	b.Principal, b.Surplus, b.Version = 0, 0, 0
	if a != b {
		return false
	}
	principal, surplus := big.NewInt(before.Principal), big.NewInt(before.Surplus)
	if net.Sign() >= 0 {
		if net.Cmp(v8Sum(before.Principal, before.Surplus)) > 0 {
			return false
		}
		d := new(big.Int).Set(net)
		if d.Cmp(surplus) > 0 {
			d.Set(surplus)
		}
		surplus.Sub(surplus, d)
		principal.Sub(principal, new(big.Int).Sub(net, d))
	} else {
		inc := new(big.Int).Neg(net)
		room := big.NewInt(before.Funded - before.Principal)
		if room.Cmp(inc) > 0 {
			room.Set(inc)
		}
		principal.Add(principal, room)
		surplus.Add(surplus, new(big.Int).Sub(inc, room))
	}
	return principal.IsInt64() && surplus.IsInt64() && principal.Int64() == after.Principal && surplus.Int64() == after.Surplus
}

// DecodeBI2XFeeNativeOutcomeV8 verifies exact original native JSONB::text,
// closed result and original leg/posting/clearing bytes, application order,
// signed quantities/economics and contiguous per-custody receipt chains.
// The exact post-image and independently signed current recovery are
// separate: this function never returns current trading authority.
func DecodeBI2XFeeNativeOutcomeV8(raw, outer []byte, kind string) (BI2XFeeNativeOutcomeV8, error) {
	return decodeBI2XFeeNativeOutcomeV8(raw, outer, kind, nil)
}

// Current admission only: first actual native recipient posting must
// extend the independently verified current head, not merely the older
// immutable term identity. Historical recovery retains the original decoder.
func DecodeBI2XFeeNativeOutcomeWithRecipientsV8(raw, outer []byte, kind string, current BI2XFeeVerifiedCurrentRecipientsV1) (BI2XFeeNativeOutcomeV8, error) {
	if kind != "OPEN" && kind != "CLOSE" {
		return BI2XFeeNativeOutcomeV8{}, ErrOwnerModeInvalidV3
	}
	return decodeBI2XFeeNativeOutcomeV8(raw, outer, kind, &current)
}
func decodeBI2XFeeNativeOutcomeV8(raw, outer []byte, kind string, current *BI2XFeeVerifiedCurrentRecipientsV1) (BI2XFeeNativeOutcomeV8, error) {
	var z BI2XFeeNativeOutcomeV8
	fail := func() (BI2XFeeNativeOutcomeV8, error) { return BI2XFeeNativeOutcomeV8{}, ErrOwnerModeInvalidV3 }
	if len(raw) == 0 || len(raw) > 2097152 || len(outer) == 0 || len(outer) > feeMaxPlanBytesV1 {
		return fail()
	}
	raw, outer = bytes.Clone(raw), bytes.Clone(outer)
	if current != nil && (current.heads == nil || current.proof.Purpose != kind || current.proof.OuterPlanSHA256 != ownerModeDigestV3(outer)) {
		return fail()
	}
	keys := []string{"version", "lane", "outerPlanSha256", "innerPlanSha256", "planRef", "kind", "disposition", "refusalReason", "requestedQtyRaw", "filledQtyRaw", "canceledQtyRaw", "restingQtyRaw", "decisionUnix", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "sourceSequence", "bookSequence", "receipts", "postings", "clearing"}
	if !rnDecodeV1(raw, &z, 2097152) || !feeReadOutcomeObjectV1(raw, &z, keys, map[string]bool{"clearing": true}) || z.Version != 8 || z.Lane != BI2XFeeLaneV1 || z.Kind != kind || z.OuterPlanSHA256 != ownerModeDigestV3(outer) || z.Receipts == nil || z.Postings == nil || len(z.Receipts) > 130 || len(z.Postings) > 256 {
		return fail()
	}
	var c bi2xFeePlanContextV1
	var expected []v8ExpectLeg
	var qty, filled, canceled, resting int64
	var refusal, ref string
	var exit AtomicV3ExitPlan
	var exitFee BI2XFeeExitPlanV1
	switch kind {
	case "OPEN":
		fee, e := DecodeBI2XFeeOpeningPlanV1(outer)
		if e != nil {
			return fail()
		}
		m, e := DecodeBI2XAtomicPlanV1(fee.InnerPlan)
		if e != nil {
			return fail()
		}
		p := m.Plan
		var ok bool
		c, ok = bi2xFeeContextV1(outer, "OPEN")
		if !ok {
			return fail()
		}
		ref = p.PlanRef
		qty = p.Intent.QtyRaw
		refusal = p.RefusalReason
		if refusal == "" {
			term, e := DecodeBI2XFeeTermsV1(fee.TakerTerms)
			if e != nil || p.Reserve == nil {
				return fail()
			}
			expected = append(expected, v8ExpectLeg{effect: p.Reserve.EffectID, role: "OWNER", kind: "RESERVE", owner: p.Intent.OwnerID, order: p.Intent.OrderID, terms: fee.TakerTermsSHA256, qty: qty, termsRow: &term, intent: &p.Intent})
			makerHeads := map[string]struct {
				version int64
				digest  string
			}{}
			for i := range p.Fills {
				f := &p.Fills[i]
				v := fee.Fills[i]
				mt, e := DecodeBI2XFeeTermsV1(v.MakerTerms)
				if e != nil {
					return fail()
				}
				head := struct {
					version int64
					digest  string
				}{f.MakerCustodyVersion, f.MakerCustodySHA256}
				if prev, ok := makerHeads[f.MakerOwnerID]; ok && prev != head {
					return fail()
				}
				makerHeads[f.MakerOwnerID] = head
				expected = append(expected, v8ExpectLeg{effect: f.Effect.EffectID, role: "MAKER", kind: "OPEN_FILL", owner: f.MakerOwnerID, order: f.MakerOrderID, terms: v.MakerTermsSHA256, qty: f.QtyRaw, price: f.PriceRaw, fee: v.MakerAllocation, termsRow: &mt, fill: f}, v8ExpectLeg{effect: f.Effect.EffectID, role: "TAKER", kind: "OPEN_FILL", owner: p.Intent.OwnerID, order: p.Intent.OrderID, terms: fee.TakerTermsSHA256, qty: f.QtyRaw, price: f.PriceRaw, fee: v.TakerAllocation, termsRow: &term, fill: f})
				if filled > qty-f.QtyRaw {
					return fail()
				}
				filled += f.QtyRaw
			}
			if p.Remainder != nil {
				canceled = qty - filled
				expected = append(expected, v8ExpectLeg{effect: p.Remainder.EffectID, role: "OWNER", kind: "CANCEL", owner: p.Intent.OwnerID, order: p.Intent.OrderID, terms: fee.TakerTermsSHA256, qty: canceled, termsRow: &term})
			} else if p.Intent.TimeInForce == "GTC" {
				resting = qty
			}
		}
	case "CANCEL", "CLOSE":
		fee, e := DecodeBI2XFeeExitPlanV1(outer)
		if e != nil {
			return fail()
		}
		m, e := DecodeBI2XAtomicExitPlanV1(fee.InnerExitPlan)
		if e != nil {
			return fail()
		}
		p := AtomicV3ExitPlan(m.Plan)
		exit = p
		exitFee = fee
		if (kind == "CANCEL") != (p.Kind == "CANCEL") {
			return fail()
		}
		ref = p.ActionRef
		qty = p.First.QtyRaw
		if kind == "CANCEL" {
			c = bi2xFeePlanContextV1{purpose: kind, innerSHA: fee.InnerExitPlanSHA256, release: p.ReleaseRef, symbol: p.Symbol, writer: p.WriterID, checkpoint: p.CheckpointRef, sourceHash: p.SourceSHA256, bookHash: p.BookSHA256, epoch: p.ReleaseEpoch, generation: p.WriterGeneration, sourceSeq: p.SourceSequence, bookSeq: p.BookSequence, observed: p.ObservedUnix, expires: p.ExpiresUnix}
			canceled = qty
			expected = append(expected, v8ExpectLeg{effect: p.EffectID, role: "OWNER", kind: "CANCEL", owner: p.First.OwnerID, order: p.First.OrderID, terms: fee.CancelOriginalTermsSHA256, qty: qty, closeLeg: &p.First, cancelOpening: fee.CancelOpeningFeeRaw})
		} else {
			var ok bool
			c, ok = bi2xFeeContextV1(outer, "CLOSE")
			if !ok || p.Second == nil || fee.FirstAllocation == nil || fee.SecondAllocation == nil {
				return fail()
			}
			if p.Kind == "PARTIAL_PAIRED_CLOSE" {
				qty = p.CloseQtyRaw
			}
			filled = qty
			ft, e := DecodeBI2XFeeTermsV1(fee.FirstTerms)
			if e != nil {
				return fail()
			}
			st, e := DecodeBI2XFeeTermsV1(fee.SecondTerms)
			if e != nil {
				return fail()
			}
			f := v8ExpectLeg{effect: p.EffectID, role: fee.FirstAllocation.Role, kind: "CLOSE", owner: p.First.OwnerID, order: p.First.OrderID, terms: fee.FirstTermsSHA256, qty: qty, price: p.PriceRaw, fee: fee.FirstAllocation.Fee, termsRow: &ft, closeLeg: &p.First, allocation: fee.FirstAllocation}
			s := v8ExpectLeg{effect: p.EffectID, role: fee.SecondAllocation.Role, kind: "CLOSE", owner: p.Second.OwnerID, order: p.Second.OrderID, terms: fee.SecondTermsSHA256, qty: qty, price: p.PriceRaw, fee: fee.SecondAllocation.Fee, termsRow: &st, closeLeg: p.Second, allocation: fee.SecondAllocation}
			if f.role == "MAKER" {
				expected = append(expected, f, s)
			} else {
				expected = append(expected, s, f)
			}
		}
	default:
		return fail()
	}
	if current != nil && (current.proof.InnerPlanSHA256 != c.innerSHA || current.proof.ReleaseRef != c.release || current.proof.ReleaseEpoch != c.epoch || current.proof.Symbol != c.symbol || current.proof.WriterID != c.writer || current.proof.WriterGeneration != c.generation || current.proof.CheckpointRef != c.checkpoint || current.proof.SourceSequence != c.sourceSeq || current.proof.BookSequence != c.bookSeq || current.proof.SourceSHA256 != c.sourceHash || current.proof.BookSHA256 != c.bookHash || z.DecisionUnix < current.proof.ObservedUnix || z.DecisionUnix >= current.proof.ExpiresUnix) {
		return fail()
	}
	if z.PlanRef != ref || z.InnerPlanSHA256 != c.innerSHA || z.ReleaseRef != c.release || z.ReleaseEpoch != c.epoch || z.Symbol != c.symbol || z.WriterID != c.writer || z.WriterGeneration != c.generation || !v8Next(c.sourceSeq, z.SourceSequence) || !v8Next(c.bookSeq, z.BookSequence) || z.DecisionUnix < c.observed || z.DecisionUnix >= c.expires || z.RequestedQtyRaw != qty || z.FilledQtyRaw != filled || z.CanceledQtyRaw != canceled || z.RestingQtyRaw != resting || z.RefusalReason != refusal {
		return fail()
	}
	if refusal != "" {
		if z.Disposition != "REFUSED" || kind != "OPEN" || len(z.Receipts) != 0 || len(z.Postings) != 0 || z.Clearing != nil {
			return fail()
		}
		return z, nil
	}
	if z.Disposition != "COMMITTED" || !v8EqualSum(qty, filled, canceled, resting) || len(z.Receipts) != len(expected) {
		return fail()
	}
	// Strict wrapper shape/keys, canonical SQL byte order, original digests.
	var w struct {
		Receipts []json.RawMessage `json:"receipts"`
		Postings []json.RawMessage `json:"postings"`
		Clearing *json.RawMessage  `json:"clearing"`
	}
	if json.Unmarshal(raw, &w) != nil || len(w.Receipts) != len(z.Receipts) || len(w.Postings) != len(z.Postings) {
		return fail()
	}
	lm := map[string]BI2XFeeNativeLegOriginalV8{}
	pm := map[string]BI2XFeeNativePostingOriginalV8{}
	last := ""
	for i, x := range z.Receipts {
		var v BI2XFeeNativeLegOriginalV8
		if !feeReadOutcomeObjectV1(w.Receipts[i], &v, []string{"effectId", "role", "originalBytes", "originalSha256"}, nil) || !feeOriginalValidV1(v.OwnerFeeOriginalV1, 16384) {
			return fail()
		}
		k := x.EffectID + "\x00" + x.Role
		if k <= last || v.EffectID != x.EffectID || v.Role != x.Role || v.OriginalSHA256 != x.OriginalSHA256 {
			return fail()
		}
		last = k
		lm[k] = v
	}
	last = ""
	for i, x := range z.Postings {
		var v BI2XFeeNativePostingOriginalV8
		if !feeReadOutcomeObjectV1(w.Postings[i], &v, []string{"effectId", "role", "kind", "originalBytes", "originalSha256"}, nil) || !feeOriginalValidV1(v.OwnerFeeOriginalV1, 8192) {
			return fail()
		}
		k := x.EffectID + "\x00" + x.Role + "\x00" + x.Kind
		if k <= last || v.EffectID != x.EffectID || v.Role != x.Role || v.Kind != x.Kind || v.OriginalSHA256 != x.OriginalSHA256 {
			return fail()
		}
		last = k
		pm[k] = v
	}
	tails := map[string]v8CustodyTail{}
	orders := map[string]v8NativeOrder{}
	rtails := map[string]v8RecipientTail{}
	for _, e := range expected {
		k := e.effect + "\x00" + e.role
		x, ok := lm[k]
		if !ok {
			return fail()
		}
		delete(lm, k)
		r, ok := v8NativeLegRead(x.OriginalBytes, e.kind)
		if !ok || !v8VerifyLeg(r, e, c, ref, z.OuterPlanSHA256, tails, orders) {
			return fail()
		}
		if e.kind == "OPEN_FILL" || e.kind == "CLOSE" {
			if e.termsRow == nil {
				return fail()
			}
			for _, v := range []struct {
				kind      string
				recipient *OwnerFeeRecipientV1
				amount    int64
			}{{"REFERRAL", e.termsRow.Referral, e.fee.ReferralRaw}, {"TREASURY", &e.termsRow.Treasury, e.fee.TreasuryRaw}} {
				if v.recipient == nil {
					if v.amount != 0 {
						return fail()
					}
					continue
				}
				pk := k + "\x00" + v.kind
				po, ok := pm[pk]
				if !ok {
					return fail()
				}
				delete(pm, pk)
				var rr v8NativePosting
				if !feeReadOutcomeObjectV1(po.OriginalBytes, &rr, []string{"version", "lane", "outerPlanSha256", "effectId", "role", "kind", "recipientId", "custodyRef", "approvalRef", "approvalSha256", "custodyVersionBefore", "custodyVersionAfter", "custodySha256Before", "custodySha256After", "creditedBeforeRaw", "creditedAfterRaw", "creditRaw"}, nil) || !v8VerifyPosting(rr, e, *v.recipient, v.kind, z.OuterPlanSHA256, v.amount, rtails, current) {
					return fail()
				}
			}
		}
	}
	if len(lm) != 0 || len(pm) != 0 {
		return fail()
	}
	if kind == "CLOSE" {
		var native OwnerFeeOriginalV1
		if z.Clearing == nil || w.Clearing == nil || !feeReadOutcomeObjectV1(*w.Clearing, &native, []string{"originalBytes", "originalSha256"}, nil) || !feeOriginalValidV1(native, 8192) || native.OriginalSHA256 != z.Clearing.OriginalSHA256 || !v8VerifyClearing(native.OriginalBytes, exit, exitFee, z.OuterPlanSHA256) {
			return fail()
		}
	} else if z.Clearing != nil {
		return fail()
	}
	return z, nil
}
