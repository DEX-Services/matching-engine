package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"math"
	"math/big"
	"reflect"
	"strings"
)

const StockUnequalPairedTypeV1 = "STOCK_UNEQUAL_PAIRED_V1"

type StockUnequalPairedPlanV1 struct {
	Version             int                  `json:"version"`
	Type                string               `json:"type"`
	ActionRef           string               `json:"actionRef"`
	EffectID            string               `json:"effectId"`
	Kind                string               `json:"kind"`
	ReleaseRef          string               `json:"releaseRef"`
	ReleaseEpoch        int64                `json:"releaseEpoch"`
	Symbol              string               `json:"symbol"`
	WriterID            string               `json:"writerId"`
	WriterGeneration    int64                `json:"writerGeneration"`
	ApprovalRef         string               `json:"approvalRef"`
	ApprovalSHA256      string               `json:"approvalSha256"`
	CheckpointRef       string               `json:"checkpointRef"`
	SourceSequence      int64                `json:"sourceSequence"`
	BookSequence        int64                `json:"bookSequence"`
	SourceSHA256        string               `json:"sourceSha256"`
	BookSHA256          string               `json:"bookSha256"`
	ObservedUnix        int64                `json:"observedUnix"`
	ExpiresUnix         int64                `json:"expiresUnix"`
	First               AtomicV3ExitLeg      `json:"first"`
	Second              AtomicV3ExitLeg      `json:"second"`
	Clearing            AtomicV3ExitClearing `json:"clearing"`
	PriceRaw            int64                `json:"priceRaw"`
	MakerSide           string               `json:"makerSide"`
	TradeID             string               `json:"tradeId"`
	MatchEvidenceRef    string               `json:"matchEvidenceRef"`
	MatchEvidenceSHA256 string               `json:"matchEvidenceSha256"`
	CloseQtyRaw         int64                `json:"closeQtyRaw"`
}

type StockUnequalLegAllocationV1 struct {
	VersionBefore                          int64
	VersionAfter                           *int64
	Terminal                               bool
	QtyBefore, QtyClosed, QtyAfter         int64
	BasisBefore, BasisReleased, BasisAfter int64
	RiskBefore, RiskReleased, RiskAfter    int64
	FeeBefore, FeeReleased, FeeAfter       int64
	PnLRaw                                 int64
}

type StockUnequalPairedMathV1 struct {
	Long, Short                          StockUnequalLegAllocationV1
	PoolPrincipalAfter, PoolSurplusAfter int64
}

func unequalLegV1(l AtomicV3ExitLeg, q int64) (StockUnequalLegAllocationV1, bool) {
	var z StockUnequalLegAllocationV1
	if !atomicV3ExitValidLeg(l) || l.EntryNotionalRaw <= 0 || q <= 0 || q > l.QtyRaw {
		return z, false
	}
	floor := func(v int64) int64 {
		return new(big.Int).Quo(new(big.Int).Mul(big.NewInt(v), big.NewInt(q)), big.NewInt(l.QtyRaw)).Int64()
	}
	a := StockUnequalLegAllocationV1{VersionBefore: l.Version, Terminal: q == l.QtyRaw, QtyBefore: l.QtyRaw, QtyClosed: q, QtyAfter: l.QtyRaw - q, BasisBefore: l.EntryNotionalRaw, RiskBefore: l.RiskRaw, FeeBefore: l.FeeRaw}
	if a.Terminal {
		a.BasisReleased = l.EntryNotionalRaw
		a.RiskReleased = l.RiskRaw
		a.FeeReleased = l.FeeRaw
	} else {
		after := l.Version + 1
		a.VersionAfter = &after
		a.BasisReleased = floor(l.EntryNotionalRaw)
		a.RiskReleased = floor(l.RiskRaw)
		a.FeeReleased = floor(l.FeeRaw)
		if a.BasisReleased <= 0 || a.BasisReleased >= l.EntryNotionalRaw || a.RiskReleased <= 0 || a.RiskReleased >= l.RiskRaw || a.FeeReleased < 0 || a.FeeReleased > l.FeeRaw {
			return z, false
		}
	}
	a.BasisAfter = a.BasisBefore - a.BasisReleased
	a.RiskAfter = a.RiskBefore - a.RiskReleased
	a.FeeAfter = a.FeeBefore - a.FeeReleased
	return a, true
}

// Only exact approved matched quantity on two existing opposite lots.
// Ordinary pool arithmetic is unchanged; no fee, mixed opener, deficit,
// user payout authority or inferred cash from custody is created here.
func CalculateStockUnequalPairedV1(p StockUnequalPairedPlanV1) (StockUnequalPairedMathV1, error) {
	var z StockUnequalPairedMathV1
	c := p.Clearing
	if p.Version != 1 || p.Type != StockUnequalPairedTypeV1 || p.Kind != "UNEQUAL_PAIRED_CLOSE" || p.First.Side != "LONG" || p.Second.Side != "SHORT" ||
		p.First.QtyRaw == p.Second.QtyRaw || p.First.OwnerID == p.Second.OwnerID || p.First.OrderID == p.Second.OrderID || p.First.LotID == p.Second.LotID || p.First.CustodyRef == p.Second.CustodyRef ||
		p.First.LimitRaw <= 0 || p.Second.LimitRaw <= 0 || p.PriceRaw <= 0 || p.First.LimitRaw > p.PriceRaw || p.Second.LimitRaw < p.PriceRaw || (p.MakerSide != "LONG" && p.MakerSide != "SHORT") ||
		p.MakerSide == "LONG" && p.First.LimitRaw != p.PriceRaw || p.MakerSide == "SHORT" && p.Second.LimitRaw != p.PriceRaw ||
		!atomicV3ExitID(p.First.LotID) || !atomicV3ExitID(p.Second.LotID) || !atomicV3ExitID(p.First.InstructionRef) || !atomicV3ExitID(p.Second.InstructionRef) || p.First.InstructionRef == p.Second.InstructionRef ||
		!atomicV3ExitID(c.OwnerID) || c.OwnerID == p.First.OwnerID || c.OwnerID == p.Second.OwnerID || !atomicV3ExitID(c.CustodyRef) || c.CustodyRef == p.First.CustodyRef || c.CustodyRef == p.Second.CustodyRef ||
		c.Version < 1 || c.Version == math.MaxInt64 || !atomicV3ExitDigest(c.CustodySHA256) || c.FundedRaw <= 0 || c.PrincipalRaw < 0 || c.PrincipalRaw > c.FundedRaw || c.SurplusRaw < 0 ||
		c.SurplusRaw > math.MaxInt64-c.PrincipalRaw || c.SurplusRaw > 0 && c.PrincipalRaw != c.FundedRaw {
		return z, ErrOwnerModeInvalidV3
	}
	l, ok := unequalLegV1(p.First, p.CloseQtyRaw)
	if !ok {
		return z, ErrOwnerModeInvalidV3
	}
	s, ok := unequalLegV1(p.Second, p.CloseQtyRaw)
	if !ok {
		return z, ErrOwnerModeInvalidV3
	}
	n := new(big.Int).Quo(new(big.Int).Mul(big.NewInt(p.CloseQtyRaw), big.NewInt(p.PriceRaw)), big.NewInt(10000000000))
	lp := new(big.Int).Sub(n, big.NewInt(l.BasisReleased))
	sp := new(big.Int).Sub(big.NewInt(s.BasisReleased), n)
	if n.Sign() <= 0 || !lp.IsInt64() || !sp.IsInt64() || lp.Cmp(big.NewInt(-l.RiskReleased)) < 0 || sp.Cmp(big.NewInt(-s.RiskReleased)) < 0 {
		return z, ErrOwnerModeInvalidV3
	}
	l.PnLRaw = lp.Int64()
	s.PnLRaw = sp.Int64()
	net := new(big.Int).Add(lp, sp)
	principal, surplus := big.NewInt(c.PrincipalRaw), big.NewInt(c.SurplusRaw)
	before := new(big.Int).Add(principal, surplus)
	if net.Cmp(before) > 0 {
		return z, ErrOwnerModeInvalidV3
	}
	if net.Sign() >= 0 {
		draw := new(big.Int).Set(net)
		if draw.Cmp(surplus) > 0 {
			draw.Set(surplus)
		}
		surplus.Sub(surplus, draw)
		principal.Sub(principal, new(big.Int).Sub(net, draw))
	} else {
		gain := new(big.Int).Neg(net)
		repay := new(big.Int).Sub(big.NewInt(c.FundedRaw), principal)
		if repay.Cmp(gain) > 0 {
			repay.Set(gain)
		}
		principal.Add(principal, repay)
		surplus.Add(surplus, new(big.Int).Sub(gain, repay))
	}
	after := new(big.Int).Add(principal, surplus)
	if principal.Sign() < 0 || surplus.Sign() < 0 || !after.IsInt64() || new(big.Int).Add(net, new(big.Int).Sub(after, before)).Sign() != 0 {
		return z, ErrOwnerModeInvalidV3
	}
	return StockUnequalPairedMathV1{Long: l, Short: s, PoolPrincipalAfter: principal.Int64(), PoolSurplusAfter: surplus.Int64()}, nil
}

func EncodeStockUnequalPairedPlanV1(p StockUnequalPairedPlanV1) ([]byte, error) {
	if !atomicV3ExitID(p.ActionRef) || !strings.HasPrefix(p.ActionRef, "exit-") || !atomicV3ExitID(p.EffectID) || !strings.HasPrefix(p.EffectID, "exit-") ||
		!atomicV3ExitID(p.ReleaseRef) || p.ReleaseEpoch < 1 || !atomicV3ExitSymbol(p.Symbol) || !atomicV3ExitWriterID.MatchString(p.WriterID) || p.WriterGeneration < 1 ||
		!atomicV3ExitID(p.ApprovalRef) || !atomicV3ExitDigest(p.ApprovalSHA256) || !atomicV3ExitID(p.CheckpointRef) || p.SourceSequence < 1 || p.BookSequence < 1 ||
		!atomicV3ExitDigest(p.SourceSHA256) || !atomicV3ExitDigest(p.BookSHA256) || p.ObservedUnix < 1 || p.ExpiresUnix <= p.ObservedUnix || p.ExpiresUnix > 999999999999 ||
		!atomicV3ExitID(p.TradeID) || !atomicV3ExitID(p.MatchEvidenceRef) || !atomicV3ExitDigest(p.MatchEvidenceSHA256) {
		return nil, ErrOwnerModeInvalidV3
	}
	if _, e := CalculateStockUnequalPairedV1(p); e != nil {
		return nil, e
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > 16384 {
		return nil, ErrOwnerModeInvalidV3
	}
	return raw, nil
}

func DecodeStockUnequalPairedPlanV1(raw []byte) (StockUnequalPairedPlanV1, error) {
	var p StockUnequalPairedPlanV1
	if len(raw) == 0 || len(raw) > 16384 {
		return StockUnequalPairedPlanV1{}, ErrOwnerModeInvalidV3
	}
	raw = bytes.Clone(raw)
	if json.Unmarshal(raw, &p) != nil {
		return StockUnequalPairedPlanV1{}, ErrOwnerModeInvalidV3
	}
	enc, e := EncodeStockUnequalPairedPlanV1(p)
	if e != nil || !bytes.Equal(raw, enc) {
		return StockUnequalPairedPlanV1{}, ErrOwnerModeInvalidV3
	}
	return p, nil
}

type StockUnequalLegOriginalV1 struct {
	Version              int    `json:"version"`
	Type                 string `json:"type"`
	ActionRef            string `json:"actionRef"`
	Side                 string `json:"side"`
	OwnerID              string `json:"ownerId"`
	LotID                string `json:"lotId"`
	LotVersionBefore     int64  `json:"lotVersionBefore"`
	LotVersionAfter      *int64 `json:"lotVersionAfter"`
	Terminal             bool   `json:"terminal"`
	QtyBeforeRaw         int64  `json:"qtyBeforeRaw"`
	QtyClosedRaw         int64  `json:"qtyClosedRaw"`
	QtyAfterRaw          int64  `json:"qtyAfterRaw"`
	BasisBeforeRaw       int64  `json:"basisBeforeRaw"`
	BasisReleasedRaw     int64  `json:"basisReleasedRaw"`
	BasisAfterRaw        int64  `json:"basisAfterRaw"`
	RiskBeforeRaw        int64  `json:"riskBeforeRaw"`
	RiskReleasedRaw      int64  `json:"riskReleasedRaw"`
	RiskAfterRaw         int64  `json:"riskAfterRaw"`
	FeeBeforeRaw         int64  `json:"feeBeforeRaw"`
	FeeReleasedRaw       int64  `json:"feeReleasedRaw"`
	FeeAfterRaw          int64  `json:"feeAfterRaw"`
	PnLRaw               int64  `json:"pnlRaw"`
	CustodyRef           string `json:"custodyRef"`
	CustodyVersionBefore int64  `json:"custodyVersionBefore"`
	CustodyVersionAfter  int64  `json:"custodyVersionAfter"`
	CustodySHA256Before  string `json:"custodySha256Before"`
	CustodySHA256After   string `json:"custodySha256After"`
	TotalBeforeRaw       string `json:"totalBeforeRaw"`
	TotalAfterRaw        string `json:"totalAfterRaw"`
	HeldBeforeRaw        string `json:"heldBeforeRaw"`
	HeldAfterRaw         string `json:"heldAfterRaw"`
	NativeTxID           string `json:"nativeTxID"`
}

type StockUnequalReceiptV1 struct {
	Version             int             `json:"version"`
	Type                string          `json:"type"`
	Kind                string          `json:"kind"`
	ActionRef           string          `json:"actionRef"`
	EffectID            string          `json:"effectId"`
	PlanSHA256          string          `json:"planSha256"`
	Status              string          `json:"status"`
	WriterGeneration    int64           `json:"writerGeneration"`
	DecisionUnix        int64           `json:"decisionUnix"`
	QtyRaw              int64           `json:"qtyRaw"`
	LongLotID           string          `json:"longLotId"`
	ShortLotID          string          `json:"shortLotId"`
	TradeID             string          `json:"tradeId"`
	PriceRaw            int64           `json:"priceRaw"`
	LongPnLRaw          int64           `json:"longPnlRaw"`
	ShortPnLRaw         int64           `json:"shortPnlRaw"`
	LongHeldReleased    int64           `json:"longHeldReleased"`
	ShortHeldReleased   int64           `json:"shortHeldReleased"`
	PoolPrincipalBefore int64           `json:"poolPrincipalBefore"`
	PoolPrincipalAfter  int64           `json:"poolPrincipalAfter"`
	PoolSurplusBefore   int64           `json:"poolSurplusBefore"`
	PoolSurplusAfter    int64           `json:"poolSurplusAfter"`
	PoolVersionBefore   int64           `json:"poolVersionBefore"`
	PoolVersionAfter    int64           `json:"poolVersionAfter"`
	ExecutionFeeRaw     int64           `json:"executionFeeRaw"`
	LongLeg             json.RawMessage `json:"longLeg"`
	ShortLeg            json.RawMessage `json:"shortLeg"`
	LongLegSHA256       string          `json:"longLegSha256"`
	ShortLegSHA256      string          `json:"shortLegSha256"`
	NativeTxID          string          `json:"nativeTxID"`
}

func unequalDecimalV1(s string, maxDigits int) (*big.Int, bool) {
	if len(s) == 0 || len(s) > maxDigits || len(s) > 1 && s[0] == '0' {
		return nil, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return nil, false
		}
	}
	x, ok := new(big.Int).SetString(s, 10)
	return x, ok
}
func decodeUnequalLegV1(raw []byte, p StockUnequalPairedPlanV1, l AtomicV3ExitLeg, a StockUnequalLegAllocationV1, tx string) (StockUnequalLegOriginalV1, bool) {
	var x StockUnequalLegOriginalV1
	if !rnDecodeV1(raw, &x, 16384) ||
		x.Version != 1 || x.Type != "STOCK_UNEQUAL_PAIRED_LEG_V1" || x.ActionRef != p.ActionRef || x.Side != l.Side || x.OwnerID != l.OwnerID || x.LotID != l.LotID ||
		x.LotVersionBefore != a.VersionBefore || !reflect.DeepEqual(x.LotVersionAfter, a.VersionAfter) || x.Terminal != a.Terminal ||
		x.QtyBeforeRaw != a.QtyBefore || x.QtyClosedRaw != a.QtyClosed || x.QtyAfterRaw != a.QtyAfter ||
		x.BasisBeforeRaw != a.BasisBefore || x.BasisReleasedRaw != a.BasisReleased || x.BasisAfterRaw != a.BasisAfter ||
		x.RiskBeforeRaw != a.RiskBefore || x.RiskReleasedRaw != a.RiskReleased || x.RiskAfterRaw != a.RiskAfter ||
		x.FeeBeforeRaw != a.FeeBefore || x.FeeReleasedRaw != a.FeeReleased || x.FeeAfterRaw != a.FeeAfter || x.PnLRaw != a.PnLRaw ||
		x.CustodyRef != l.CustodyRef || x.CustodyVersionBefore != l.CustodyVersion || x.CustodyVersionAfter != l.CustodyVersion+1 || x.CustodySHA256Before != l.CustodySHA256 ||
		!atomicV3ExitDigest(x.CustodySHA256After) || x.CustodySHA256After == x.CustodySHA256Before || x.NativeTxID != tx {
		return StockUnequalLegOriginalV1{}, false
	}
	tb, ok := unequalDecimalV1(x.TotalBeforeRaw, 38)
	if !ok {
		return StockUnequalLegOriginalV1{}, false
	}
	ta, ok := unequalDecimalV1(x.TotalAfterRaw, 38)
	if !ok {
		return StockUnequalLegOriginalV1{}, false
	}
	hb, ok := unequalDecimalV1(x.HeldBeforeRaw, 38)
	if !ok {
		return StockUnequalLegOriginalV1{}, false
	}
	ha, ok := unequalDecimalV1(x.HeldAfterRaw, 38)
	if !ok {
		return StockUnequalLegOriginalV1{}, false
	}
	if hb.Cmp(tb) > 0 || ha.Cmp(ta) > 0 || new(big.Int).Sub(ta, tb).Cmp(big.NewInt(a.PnLRaw)) != 0 || new(big.Int).Sub(hb, ha).Cmp(new(big.Int).Add(big.NewInt(a.RiskReleased), big.NewInt(a.FeeReleased))) != 0 {
		return StockUnequalLegOriginalV1{}, false
	}
	return x, true
}

// Compare independently obtained actual stored original bytes, not a
// reserialized substitute. This proves arithmetic and exact original
// byte linkage only; actual signatures, physical current/post-image,
// same-XID/outbox and approval remain independently verified native
// producer prerequisites. No signed recovery authority is minted here.
func DecodeStockUnequalPairedOriginalV1(planRaw, receiptRaw, longRaw, shortRaw []byte) (StockUnequalReceiptV1, error) {
	var z StockUnequalReceiptV1
	if len(planRaw) == 0 || len(planRaw) > 16384 || len(receiptRaw) == 0 || len(receiptRaw) > 8192 || len(longRaw) == 0 || len(longRaw) > 16384 || len(shortRaw) == 0 || len(shortRaw) > 16384 {
		return z, ErrOwnerModeInvalidV3
	}
	planRaw, receiptRaw, longRaw, shortRaw = bytes.Clone(planRaw), bytes.Clone(receiptRaw), bytes.Clone(longRaw), bytes.Clone(shortRaw)
	p, e := DecodeStockUnequalPairedPlanV1(planRaw)
	if e != nil {
		return z, e
	}
	m, e := CalculateStockUnequalPairedV1(p)
	if e != nil {
		return z, e
	}
	var r StockUnequalReceiptV1
	if !ownerModeReadObjectV3(receiptRaw, &r, "version", "type", "kind", "actionRef", "effectId", "planSha256", "status", "writerGeneration", "decisionUnix", "qtyRaw", "longLotId", "shortLotId", "tradeId", "priceRaw", "longPnlRaw", "shortPnlRaw", "longHeldReleased", "shortHeldReleased", "poolPrincipalBefore", "poolPrincipalAfter", "poolSurplusBefore", "poolSurplusAfter", "poolVersionBefore", "poolVersionAfter", "executionFeeRaw", "longLeg", "shortLeg", "longLegSha256", "shortLegSha256", "nativeTxID") ||
		r.Version != 1 || r.Type != StockUnequalPairedTypeV1 || r.Kind != p.Kind || r.ActionRef != p.ActionRef || r.EffectID != p.EffectID || r.PlanSHA256 != ownerModeDigestV3(planRaw) || r.Status != "COMMITTED" ||
		r.WriterGeneration != p.WriterGeneration || r.DecisionUnix < p.ObservedUnix || r.DecisionUnix >= p.ExpiresUnix || r.QtyRaw != p.CloseQtyRaw || r.LongLotID != p.First.LotID || r.ShortLotID != p.Second.LotID || r.TradeID != p.TradeID || r.PriceRaw != p.PriceRaw ||
		r.LongPnLRaw != m.Long.PnLRaw || r.ShortPnLRaw != m.Short.PnLRaw || r.LongHeldReleased != m.Long.RiskReleased+m.Long.FeeReleased || r.ShortHeldReleased != m.Short.RiskReleased+m.Short.FeeReleased ||
		r.PoolPrincipalBefore != p.Clearing.PrincipalRaw || r.PoolPrincipalAfter != m.PoolPrincipalAfter || r.PoolSurplusBefore != p.Clearing.SurplusRaw || r.PoolSurplusAfter != m.PoolSurplusAfter || r.PoolVersionBefore != p.Clearing.Version || r.PoolVersionAfter != p.Clearing.Version+1 || r.ExecutionFeeRaw != 0 ||
		r.LongLegSHA256 != ownerModeDigestV3(longRaw) || r.ShortLegSHA256 != ownerModeDigestV3(shortRaw) {
		return z, ErrOwnerModeInvalidV3
	}
	tx, ok := unequalDecimalV1(r.NativeTxID, 20)
	if !ok || tx.Sign() <= 0 || tx.BitLen() > 64 {
		return z, ErrOwnerModeInvalidV3
	}
	l, ok := decodeUnequalLegV1(longRaw, p, p.First, m.Long, r.NativeTxID)
	if !ok {
		return z, ErrOwnerModeInvalidV3
	}
	s, ok := decodeUnequalLegV1(shortRaw, p, p.Second, m.Short, r.NativeTxID)
	if !ok {
		return z, ErrOwnerModeInvalidV3
	}
	le, ok := decodeUnequalLegV1(r.LongLeg, p, p.First, m.Long, r.NativeTxID)
	if !ok || !reflect.DeepEqual(l, le) {
		return z, ErrOwnerModeInvalidV3
	}
	se, ok := decodeUnequalLegV1(r.ShortLeg, p, p.Second, m.Short, r.NativeTxID)
	if !ok || !reflect.DeepEqual(s, se) {
		return z, ErrOwnerModeInvalidV3
	}
	return r, nil
}
