package futuresv2wallet

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
)

// Owner mode V3 is a separate closed, canonical transport contract for a
// future independently authorized atomic wallet plan. Existing Command V2
// and ordinary GTC admission remain unchanged. These codecs verify wire
// identity and arithmetic, never custody, authority, fees, a Book head or
// an actual database commit.
const (
	OwnerModeVersionV3         = 3
	OwnerModeMaxFillsV3        = 64
	ownerModeMaxIntentBytesV3  = 8192
	ownerModeMaxPlanBytesV3    = 128 << 10
	ownerModeMaxOutcomeBytesV3 = 512 << 10
	ownerModeMaxReceiptBytesV3 = 4096
)

var (
	ErrOwnerModeInvalidV3 = errors.New("invalid independent Futures owner mode plan or outcome")
	ownerModeIDV3         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,119}$`)
	ownerModeClientV3     = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
)

type OwnerModeIntentV3 struct {
	Version             int    `json:"version"`
	Symbol              string `json:"symbol"`
	ReleaseRef          string `json:"releaseRef"`
	ReleaseEpoch        int64  `json:"releaseEpoch"`
	OwnerID             string `json:"ownerId"`
	ClientID            string `json:"clientId"`
	OrderID             string `json:"orderId"`
	IntentRef           string `json:"intentRef"`
	PolicyRef           string `json:"policyRef"`
	PolicySHA256        string `json:"policySha256"`
	CustodyRef          string `json:"custodyRef"`
	CustodyVersion      int64  `json:"custodyVersion"`
	CustodySHA256       string `json:"custodySha256"`
	Side                string `json:"side"`
	OrderType           string `json:"orderType"`
	TimeInForce         string `json:"timeInForce"`
	MarginMode          string `json:"marginMode"`
	QtyRaw              int64  `json:"qtyRaw"`
	Leverage            int64  `json:"leverage"`
	LimitPriceRaw       int64  `json:"limitPriceRaw"`
	MarketWorstPriceRaw int64  `json:"marketWorstPriceRaw"`
	MaxPriceRaw         int64  `json:"maxPriceRaw"`
	PostOnly            bool   `json:"postOnly"`
	ReduceOnly          bool   `json:"reduceOnly"`
	LotID               string `json:"lotId"`
	LotVersion          int64  `json:"lotVersion"`
	LotSide             string `json:"lotSide"`
	LotQtyRaw           int64  `json:"lotQtyRaw"`
	NotBeforeUnix       int64  `json:"notBeforeUnix"`
	ExpiresUnix         int64  `json:"expiresUnix"`
}

// Effect references are preallocated and independently bound by the
// authoritative plan, not synthesized from a mirror or missing records.
type OwnerModeEffectV3 struct {
	EffectID      string `json:"effectId"`
	CommandSHA256 string `json:"commandSha256"`
}
type OwnerModeFillV3 struct {
	MakerOrderID         string            `json:"makerOrderId"`
	MakerOwnerID         string            `json:"makerOwnerId"`
	MakerOrderVersion    int64             `json:"makerOrderVersion"`
	MakerCustodyVersion  int64             `json:"makerCustodyVersion"`
	MakerCustodySHA256   string            `json:"makerCustodySha256"`
	MakerPolicySHA256    string            `json:"makerPolicySha256"`
	MakerSide            string            `json:"makerSide"`
	MakerAvailableQtyRaw int64             `json:"makerAvailableQtyRaw"`
	TradeID              string            `json:"tradeId"`
	EvidenceID           string            `json:"evidenceId"`
	EvidenceSHA256       string            `json:"evidenceSha256"`
	Effect               OwnerModeEffectV3 `json:"effect"`
	PriceRaw             int64             `json:"priceRaw"`
	QtyRaw               int64             `json:"qtyRaw"`
}
type OwnerModePlanV3 struct {
	Version            int               `json:"version"`
	PlanRef            string            `json:"planRef"`
	Intent             OwnerModeIntentV3 `json:"intent"`
	IntentSHA256       string            `json:"intentSha256"`
	ApprovalRef        string            `json:"approvalRef"`
	ApprovalSHA256     string            `json:"approvalSha256"`
	WriterID           string            `json:"writerId"`
	WriterGeneration   int64             `json:"writerGeneration"`
	CheckpointRef      string            `json:"checkpointRef"`
	CheckpointSequence int64             `json:"checkpointSequence"`
	SourceHeadSHA256   string            `json:"sourceHeadSha256"`
	BookHeadSHA256     string            `json:"bookHeadSha256"`
	BookSequence       int64             `json:"bookSequence"`
	ObservedUnix       int64             `json:"observedUnix"`
	ExpiresUnix        int64             `json:"expiresUnix"`
	// BestOpposingPriceRaw is used only by post-only. Zero represents an
	// actually observed absent best level, not missing Book evidence.
	BestOpposingPriceRaw int64              `json:"bestOpposingPriceRaw"`
	MatchableQtyRaw      int64              `json:"matchableQtyRaw"`
	RefusalReason        string             `json:"refusalReason"`
	Reserve              *OwnerModeEffectV3 `json:"reserve"`
	Fills                []OwnerModeFillV3  `json:"fills"`
	Remainder            *OwnerModeEffectV3 `json:"remainder"`
}

// OwnerModeStoredReceiptV3 is the explicit new native storage schema.
// Neither repository's package-local V2 Receipt has this contract. A future
// atomic V3 executor must persist these exact original bytes from its own
// actual effect; never synthesize them from older V2 receipts or outer
// transport metadata.
type OwnerModeStoredReceiptV3 struct {
	Version            int    `json:"version"`
	EffectID           string `json:"effectId"`
	Kind               string `json:"kind"`
	Symbol             string `json:"symbol"`
	EvidenceID         string `json:"evidenceId"`
	PlanSHA256         string `json:"planSha256"`
	CommandSHA256      string `json:"commandSha256"`
	WriterGeneration   int64  `json:"writerGeneration"`
	QtyRaw             int64  `json:"qtyRaw"`
	ReceiptVersion     int64  `json:"receiptVersion"`
	Status             string `json:"status"`
	Replayed           bool   `json:"replayed"`
	RevenueRaw         int64  `json:"revenueRaw"`
	RecoveredProfitRaw int64  `json:"recoveredProfitRaw"`
	TreasuryRaw        int64  `json:"treasuryRaw"`
	UnfundedRaw        int64  `json:"unfundedRaw"`
}

// ReceiptBytes are original canonical OwnerModeStoredReceiptV3 bytes,
// not a newly reconstructed receipt. Digest checks cannot authenticate storage.
type OwnerModeReceiptV3 struct {
	Effect           OwnerModeEffectV3 `json:"effect"`
	ReceiptBytes     []byte            `json:"receiptBytes"`
	ReceiptSHA256    string            `json:"receiptSha256"`
	WriterGeneration int64             `json:"writerGeneration"`
	QtyRaw           int64             `json:"qtyRaw"`
}
type OwnerModeLotOutcomeV3 struct {
	LotID        string `json:"lotId"`
	VersionAfter int64  `json:"versionAfter"`
	SideAfter    string `json:"sideAfter"`
	QtyAfterRaw  int64  `json:"qtyAfterRaw"`
}
type OwnerModeOutcomeV3 struct {
	Version          int                    `json:"version"`
	PlanSHA256       string                 `json:"planSha256"`
	Outcome          string                 `json:"outcome"`
	RefusalReason    string                 `json:"refusalReason"`
	DecisionUnix     int64                  `json:"decisionUnix"`
	WriterGeneration int64                  `json:"writerGeneration"`
	FilledRaw        int64                  `json:"filledRaw"`
	CanceledRaw      int64                  `json:"canceledRaw"`
	RestingRaw       int64                  `json:"restingRaw"`
	Reserve          *OwnerModeReceiptV3    `json:"reserve"`
	Fills            []OwnerModeReceiptV3   `json:"fills"`
	Remainder        *OwnerModeReceiptV3    `json:"remainder"`
	Lot              *OwnerModeLotOutcomeV3 `json:"lot"`
	// Same-transaction custody/receipt evidence must be independently
	// verified against actual storage. A reference is not that proof.
	AtomicCommitRef        string `json:"atomicCommitRef"`
	DecisionEvidenceSHA256 string `json:"decisionEvidenceSha256"`
}

func ownerModeDigestV3(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}
func ownerModeValidDigestV3(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == sha256.Size && hex.EncodeToString(b) == s && s != strings.Repeat("0", 64)
}
func ownerModeIDsV3(ids ...string) bool {
	for _, id := range ids {
		if !ownerModeIDV3.MatchString(id) {
			return false
		}
	}
	return true
}
func ownerModeDigestsV3(ds ...string) bool {
	for _, d := range ds {
		if !ownerModeValidDigestV3(d) {
			return false
		}
	}
	return true
}
func ownerModeStockV3(s string) bool {
	switch s {
	case "ADA-BI2XUSD", "AVAX-BI2XUSD", "BTC-BI2XUSD", "DOGE-BI2XUSD", "ETH-BI2XUSD", "LINK-BI2XUSD", "SOL-BI2XUSD", "TAO-BI2XUSD", "XRP-BI2XUSD":
		return true
	default:
		return false
	}
}

// Private closed selector: public stock V3 methods remain stock-only.
type ownerModeScopeV3 uint8

const (
	ownerModeStockScopeV3 ownerModeScopeV3 = 1
	ownerModeBI2XScopeV1  ownerModeScopeV3 = 2
)
const bi2xAtomicInnerVersion = 4
const BI2XAtomicCustodyLaneV1 = "BI2X_ONLY"
const bi2xAtomicSymbol = "BI2X-BI2XUSD"

func ownerModeScopeVersionV3(scope ownerModeScopeV3) int {
	switch scope {
	case ownerModeStockScopeV3:
		return OwnerModeVersionV3
	case ownerModeBI2XScopeV1:
		return bi2xAtomicInnerVersion
	default:
		return 0
	}
}
func ownerModeScopeSymbolV3(scope ownerModeScopeV3, symbol string) bool {
	switch scope {
	case ownerModeStockScopeV3:
		return ownerModeStockV3(symbol)
	case ownerModeBI2XScopeV1:
		return symbol == bi2xAtomicSymbol
	default:
		return false
	}
}
func ownerModeRestingInScopeV3(scope ownerModeScopeV3, i OwnerModeIntentV3) bool {
	return i.PostOnly || (scope == ownerModeBI2XScopeV1 && i.TimeInForce == "GTC")
}
func ownerModeSideV3(s string) bool { return s == "LONG" || s == "SHORT" }

// OwnerModeOrderIDV3 preserves the existing owned-order V2 identity
// namespace. The real V3 executor must still check and reject an existing
// incompatible V2 or V3 consent/effect, not assume availability from this hash.
func OwnerModeOrderIDV3(symbol, release, owner, client string) string {
	raw, _ := json.Marshal([4]string{symbol, release, owner, client})
	return "v2-" + ownerModeDigestV3(raw)
}
func (i OwnerModeIntentV3) ValidateEnvelope() error {
	return i.validateEnvelopeInScopeV3(ownerModeStockScopeV3)
}
func (i OwnerModeIntentV3) validateEnvelopeInScopeV3(scope ownerModeScopeV3) error {
	if i.Version != ownerModeScopeVersionV3(scope) || !ownerModeScopeSymbolV3(scope, i.Symbol) || i.ReleaseEpoch < 1 ||
		!ownerModeIDsV3(i.ReleaseRef, i.OwnerID, i.OrderID, i.IntentRef, i.PolicyRef, i.CustodyRef) ||
		!ownerModeClientV3.MatchString(i.ClientID) || i.OrderID != OwnerModeOrderIDV3(i.Symbol, i.ReleaseRef, i.OwnerID, i.ClientID) ||
		!ownerModeDigestsV3(i.PolicySHA256, i.CustodySHA256) ||
		i.CustodyVersion < 1 || !ownerModeSideV3(i.Side) || i.MarginMode != "ISOLATED" || i.QtyRaw < 1 ||
		i.Leverage < 1 || i.Leverage > 100 || i.MaxPriceRaw < 1 || i.NotBeforeUnix < 1 || i.ExpiresUnix <= i.NotBeforeUnix {
		return ErrOwnerModeInvalidV3
	}
	if scope == ownerModeBI2XScopeV1 && (i.ReduceOnly || i.Leverage > 50) {
		return ErrOwnerModeInvalidV3
	}
	switch i.OrderType {
	case "LIMIT":
		if i.LimitPriceRaw < 1 || i.MarketWorstPriceRaw != 0 || i.MaxPriceRaw < i.LimitPriceRaw ||
			(i.Side == "LONG" && i.MaxPriceRaw != i.LimitPriceRaw) {
			return ErrOwnerModeInvalidV3
		}
	case "MARKET":
		if i.TimeInForce != "IOC" || i.PostOnly || i.LimitPriceRaw != 0 || i.MarketWorstPriceRaw < 1 ||
			i.MaxPriceRaw < i.MarketWorstPriceRaw || (i.Side == "LONG" && i.MaxPriceRaw != i.MarketWorstPriceRaw) {
			return ErrOwnerModeInvalidV3
		}
	default:
		return ErrOwnerModeInvalidV3
	}
	if i.PostOnly {
		if i.OrderType != "LIMIT" || i.TimeInForce != "GTC" || i.ReduceOnly {
			return ErrOwnerModeInvalidV3
		}
	} else if scope == ownerModeBI2XScopeV1 && i.TimeInForce == "GTC" {
		if i.OrderType != "LIMIT" || i.ReduceOnly {
			return ErrOwnerModeInvalidV3
		}
	} else if i.TimeInForce != "IOC" && i.TimeInForce != "FOK" {
		return ErrOwnerModeInvalidV3
	}
	if i.ReduceOnly {
		if !ownerModeIDsV3(i.LotID) || i.LotVersion < 1 || !ownerModeSideV3(i.LotSide) ||
			i.LotSide == i.Side || i.LotQtyRaw < i.QtyRaw {
			return ErrOwnerModeInvalidV3
		}
	} else if i.LotID != "" || i.LotVersion != 0 || i.LotSide != "" || i.LotQtyRaw != 0 {
		return ErrOwnerModeInvalidV3
	}
	return nil
}
func EncodeOwnerModeIntentV3(i OwnerModeIntentV3) ([]byte, error) {
	if e := i.ValidateEnvelope(); e != nil {
		return nil, e
	}
	raw, e := json.Marshal(i)
	if e != nil || len(raw) > ownerModeMaxIntentBytesV3 {
		return nil, ErrOwnerModeInvalidV3
	}
	return raw, nil
}
func DecodeOwnerModeIntentV3(raw []byte) (OwnerModeIntentV3, error) {
	var i OwnerModeIntentV3
	if !ownerModeDecodeV3(raw, &i, ownerModeMaxIntentBytesV3) || i.ValidateEnvelope() != nil {
		return OwnerModeIntentV3{}, ErrOwnerModeInvalidV3
	}
	return i, nil
}
func OwnerModeIntentDigestV3(i OwnerModeIntentV3) (string, error) {
	raw, e := EncodeOwnerModeIntentV3(i)
	if e != nil {
		return "", e
	}
	return ownerModeDigestV3(raw), nil
}
func ownerModeIntentDigestInScopeV3(i OwnerModeIntentV3, scope ownerModeScopeV3) (string, error) {
	if e := i.validateEnvelopeInScopeV3(scope); e != nil {
		return "", e
	}
	raw, e := json.Marshal(i)
	if e != nil || len(raw) > ownerModeMaxIntentBytesV3 {
		return "", ErrOwnerModeInvalidV3
	}
	return ownerModeDigestV3(raw), nil
}
func (i OwnerModeIntentV3) acceptsPriceV3(price int64) bool {
	if price < 1 || price > i.MaxPriceRaw {
		return false
	}
	bound := i.LimitPriceRaw
	if i.OrderType == "MARKET" {
		bound = i.MarketWorstPriceRaw
	}
	if i.Side == "LONG" {
		return price <= bound
	}
	return price >= bound
}
func (p OwnerModePlanV3) ValidateEnvelope() error {
	return p.validateEnvelopeInScopeV3(ownerModeStockScopeV3)
}
func (p OwnerModePlanV3) validateEnvelopeInScopeV3(scope ownerModeScopeV3) error {
	i := p.Intent
	d, e := ownerModeIntentDigestInScopeV3(i, scope)
	if e != nil || p.Version != ownerModeScopeVersionV3(scope) || d != p.IntentSHA256 ||
		!ownerModeIDsV3(p.PlanRef, p.ApprovalRef, p.WriterID, p.CheckpointRef) ||
		!ownerModeDigestsV3(p.ApprovalSHA256, p.SourceHeadSHA256, p.BookHeadSHA256) ||
		p.WriterGeneration < 1 || p.CheckpointSequence < 1 || p.BookSequence < 1 ||
		p.ObservedUnix < i.NotBeforeUnix || p.ExpiresUnix <= p.ObservedUnix || p.ExpiresUnix > i.ExpiresUnix ||
		p.BestOpposingPriceRaw < 0 || p.MatchableQtyRaw < 0 || p.MatchableQtyRaw > i.QtyRaw ||
		p.Fills == nil || len(p.Fills) > OwnerModeMaxFillsV3 {
		return ErrOwnerModeInvalidV3
	}
	cross := p.BestOpposingPriceRaw > 0 && ((i.Side == "LONG" && p.BestOpposingPriceRaw <= i.LimitPriceRaw) ||
		(i.Side == "SHORT" && p.BestOpposingPriceRaw >= i.LimitPriceRaw))
	if p.RefusalReason != "" {
		if len(p.Fills) != 0 || p.Reserve != nil || p.Remainder != nil {
			return ErrOwnerModeInvalidV3
		}
		switch p.RefusalReason {
		case "FOK_UNFILLABLE":
			if i.TimeInForce != "FOK" || p.MatchableQtyRaw >= i.QtyRaw || p.BestOpposingPriceRaw != 0 {
				return ErrOwnerModeInvalidV3
			}
		case "POST_ONLY_CROSS":
			if !i.PostOnly || !cross || p.MatchableQtyRaw != 0 {
				return ErrOwnerModeInvalidV3
			}
		default:
			return ErrOwnerModeInvalidV3
		}
		return nil
	}
	// Opening reserves and exact terminal remainder dispositions are
	// specified by the approved plan. Reduce-only never opens new margin.
	if (p.Reserve == nil) != i.ReduceOnly {
		return ErrOwnerModeInvalidV3
	}
	usedEffects := map[string]bool{}
	add := func(x *OwnerModeEffectV3) bool {
		if x == nil || !ownerModeIDsV3(x.EffectID) || !ownerModeValidDigestV3(x.CommandSHA256) || usedEffects[x.EffectID] {
			return false
		}
		usedEffects[x.EffectID] = true
		return true
	}
	if p.Reserve != nil && !add(p.Reserve) {
		return ErrOwnerModeInvalidV3
	}
	remaining := i.QtyRaw
	seenMaker, seenTrade, seenEvidence := map[string]bool{}, map[string]bool{}, map[string]bool{}
	var previousPrice int64
	for n, f := range p.Fills {
		if !ownerModeIDsV3(f.MakerOrderID, f.MakerOwnerID, f.TradeID, f.EvidenceID) ||
			f.MakerOrderID == i.OrderID || f.MakerOwnerID == i.OwnerID || seenMaker[f.MakerOrderID] ||
			seenTrade[f.TradeID] || seenEvidence[f.EvidenceID] || !add(&f.Effect) ||
			!ownerModeDigestsV3(f.MakerCustodySHA256, f.MakerPolicySHA256, f.EvidenceSHA256) ||
			f.MakerOrderVersion < 1 || f.MakerCustodyVersion < 1 || !ownerModeSideV3(f.MakerSide) || f.MakerSide == i.Side ||
			f.QtyRaw < 1 || f.QtyRaw != min(remaining, f.MakerAvailableQtyRaw) || !i.acceptsPriceV3(f.PriceRaw) ||
			(n > 0 && ((i.Side == "LONG" && f.PriceRaw < previousPrice) || (i.Side == "SHORT" && f.PriceRaw > previousPrice))) {
			return ErrOwnerModeInvalidV3
		}
		remaining -= f.QtyRaw
		previousPrice = f.PriceRaw
		seenMaker[f.MakerOrderID] = true
		seenTrade[f.TradeID] = true
		seenEvidence[f.EvidenceID] = true
	}
	if ownerModeRestingInScopeV3(scope, i) {
		if cross || remaining != i.QtyRaw || p.MatchableQtyRaw != 0 || p.Remainder != nil {
			return ErrOwnerModeInvalidV3
		}
		return nil
	}
	if p.BestOpposingPriceRaw != 0 || p.MatchableQtyRaw != i.QtyRaw-remaining {
		return ErrOwnerModeInvalidV3
	}
	if i.TimeInForce == "FOK" {
		if remaining != 0 || p.Remainder != nil {
			return ErrOwnerModeInvalidV3
		}
	} else if remaining == 0 {
		if p.Remainder != nil {
			return ErrOwnerModeInvalidV3
		}
	} else if !add(p.Remainder) {
		return ErrOwnerModeInvalidV3
	}
	return nil
}
func EncodeOwnerModePlanV3(p OwnerModePlanV3) ([]byte, error) {
	if e := p.ValidateEnvelope(); e != nil {
		return nil, e
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > ownerModeMaxPlanBytesV3 {
		return nil, ErrOwnerModeInvalidV3
	}
	return raw, nil
}
func OwnerModePlanDigestV3(p OwnerModePlanV3) (string, error) {
	raw, e := EncodeOwnerModePlanV3(p)
	if e != nil {
		return "", e
	}
	return ownerModeDigestV3(raw), nil
}
func ownerModeDecodeV3(raw []byte, out any, max int) bool {
	if len(raw) == 0 || len(raw) > max {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		return false
	}
	b, e := json.Marshal(out)
	return e == nil && bytes.Equal(b, raw)
}
func DecodeOwnerModePlanV3(raw []byte) (OwnerModePlanV3, error) {
	var p OwnerModePlanV3
	if !ownerModeDecodeV3(raw, &p, ownerModeMaxPlanBytesV3) || p.ValidateEnvelope() != nil {
		return OwnerModePlanV3{}, ErrOwnerModeInvalidV3
	}
	return p, nil
}
func (r OwnerModeStoredReceiptV3) ValidateEnvelope() error {
	return r.validateEnvelopeInScopeV3(ownerModeStockScopeV3)
}
func (r OwnerModeStoredReceiptV3) validateEnvelopeInScopeV3(scope ownerModeScopeV3) error {
	if r.Version != ownerModeScopeVersionV3(scope) || !ownerModeIDsV3(r.EffectID) || !ownerModeScopeSymbolV3(scope, r.Symbol) ||
		!ownerModeDigestsV3(r.PlanSHA256, r.CommandSHA256) || r.WriterGeneration < 1 || r.QtyRaw < 1 || r.ReceiptVersion < 1 ||
		r.Status != "applied" || r.Replayed || r.RevenueRaw < 0 || r.RecoveredProfitRaw < 0 || r.TreasuryRaw < 0 || r.UnfundedRaw != 0 {
		return ErrOwnerModeInvalidV3
	}
	if scope == ownerModeBI2XScopeV1 && (r.RevenueRaw != 0 || r.RecoveredProfitRaw != 0 || r.TreasuryRaw != 0 || r.UnfundedRaw != 0) {
		return ErrOwnerModeInvalidV3
	}
	switch r.Kind {
	case "execute":
		if !ownerModeIDsV3(r.EvidenceID) {
			return ErrOwnerModeInvalidV3
		}
	case "reserve", "cancel":
		if r.EvidenceID != "" || r.RevenueRaw != 0 || r.RecoveredProfitRaw != 0 || r.TreasuryRaw != 0 {
			return ErrOwnerModeInvalidV3
		}
	default:
		return ErrOwnerModeInvalidV3
	}
	return nil
}
func EncodeOwnerModeStoredReceiptV3(r OwnerModeStoredReceiptV3) ([]byte, error) {
	if e := r.ValidateEnvelope(); e != nil {
		return nil, e
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > ownerModeMaxReceiptBytesV3 {
		return nil, ErrOwnerModeInvalidV3
	}
	return raw, nil
}
func DecodeOwnerModeStoredReceiptV3(raw []byte) (OwnerModeStoredReceiptV3, error) {
	var r OwnerModeStoredReceiptV3
	if !ownerModeDecodeV3(raw, &r, ownerModeMaxReceiptBytesV3) || r.ValidateEnvelope() != nil {
		return OwnerModeStoredReceiptV3{}, ErrOwnerModeInvalidV3
	}
	return r, nil
}
func decodeOwnerModeStoredReceiptInScopeV3(raw []byte, scope ownerModeScopeV3) (OwnerModeStoredReceiptV3, error) {
	var r OwnerModeStoredReceiptV3
	if !ownerModeDecodeV3(raw, &r, ownerModeMaxReceiptBytesV3) || r.validateEnvelopeInScopeV3(scope) != nil {
		return OwnerModeStoredReceiptV3{}, ErrOwnerModeInvalidV3
	}
	return r, nil
}
func ownerModeReceiptMatchesInScopeV3(r *OwnerModeReceiptV3, spec *OwnerModeEffectV3, p OwnerModePlanV3, planSHA, kind, evidence string, qty int64, scope ownerModeScopeV3) bool {
	if spec == nil {
		return r == nil
	}
	if r == nil || len(r.ReceiptBytes) == 0 || len(r.ReceiptBytes) > ownerModeMaxReceiptBytesV3 ||
		r.Effect != *spec || r.WriterGeneration != p.WriterGeneration || r.QtyRaw != qty ||
		r.ReceiptSHA256 != ownerModeDigestV3(r.ReceiptBytes) {
		return false
	}
	receipt, e := decodeOwnerModeStoredReceiptInScopeV3(r.ReceiptBytes, scope)
	return e == nil && receipt.EffectID == spec.EffectID && receipt.Kind == kind && receipt.Symbol == p.Intent.Symbol &&
		receipt.EvidenceID == evidence && receipt.PlanSHA256 == planSHA && receipt.CommandSHA256 == spec.CommandSHA256 &&
		receipt.WriterGeneration == p.WriterGeneration && receipt.QtyRaw == qty
}
func (o OwnerModeOutcomeV3) ValidateEnvelope(p OwnerModePlanV3) error {
	d, e := OwnerModePlanDigestV3(p)
	if e != nil {
		return ErrOwnerModeInvalidV3
	}
	return o.validateEnvelopeInScopeV3(p, d, ownerModeStockScopeV3)
}
func (o OwnerModeOutcomeV3) validateEnvelopeInScopeV3(p OwnerModePlanV3, d string, scope ownerModeScopeV3) error {
	i := p.Intent
	if o.Version != ownerModeScopeVersionV3(scope) || d != o.PlanSHA256 ||
		o.DecisionUnix < p.ObservedUnix || o.DecisionUnix >= p.ExpiresUnix || o.WriterGeneration != p.WriterGeneration ||
		!ownerModeValidDigestV3(o.DecisionEvidenceSHA256) || o.Fills == nil ||
		o.FilledRaw < 0 || o.CanceledRaw < 0 || o.RestingRaw < 0 {
		return ErrOwnerModeInvalidV3
	}
	if p.RefusalReason != "" {
		if o.Outcome != "REFUSED" || o.RefusalReason != p.RefusalReason || o.AtomicCommitRef != "" ||
			o.Reserve != nil || len(o.Fills) != 0 || o.Remainder != nil || o.FilledRaw != 0 || o.CanceledRaw != 0 || o.RestingRaw != 0 {
			return ErrOwnerModeInvalidV3
		}
	} else {
		if o.Outcome != "COMMITTED" || o.RefusalReason != "" || !ownerModeIDsV3(o.AtomicCommitRef) ||
			len(o.Fills) != len(p.Fills) || !ownerModeReceiptMatchesInScopeV3(o.Reserve, p.Reserve, p, d, "reserve", "", i.QtyRaw, scope) {
			return ErrOwnerModeInvalidV3
		}
		remaining := i.QtyRaw
		for j, f := range p.Fills {
			if !ownerModeReceiptMatchesInScopeV3(&o.Fills[j], &f.Effect, p, d, "execute", f.EvidenceID, f.QtyRaw, scope) {
				return ErrOwnerModeInvalidV3
			}
			remaining -= f.QtyRaw
		}
		if o.FilledRaw != i.QtyRaw-remaining {
			return ErrOwnerModeInvalidV3
		}
		if ownerModeRestingInScopeV3(scope, i) {
			if o.RestingRaw != remaining || o.CanceledRaw != 0 || o.Remainder != nil {
				return ErrOwnerModeInvalidV3
			}
		} else if o.RestingRaw != 0 || o.CanceledRaw != remaining ||
			!ownerModeReceiptMatchesInScopeV3(o.Remainder, p.Remainder, p, d, "cancel", "", remaining, scope) {
			return ErrOwnerModeInvalidV3
		}
	}
	if i.ReduceOnly {
		if o.Lot == nil || o.Lot.LotID != i.LotID || o.Lot.QtyAfterRaw != i.LotQtyRaw-o.FilledRaw ||
			(o.Lot.QtyAfterRaw > 0 && o.Lot.SideAfter != i.LotSide) || (o.Lot.QtyAfterRaw == 0 && o.Lot.SideAfter != "") ||
			(o.FilledRaw == 0 && o.Lot.VersionAfter != i.LotVersion) || (o.FilledRaw > 0 && o.Lot.VersionAfter <= i.LotVersion) {
			return ErrOwnerModeInvalidV3
		}
	} else if o.Lot != nil {
		return ErrOwnerModeInvalidV3
	}
	return nil
}
func EncodeOwnerModeOutcomeV3(o OwnerModeOutcomeV3, p OwnerModePlanV3) ([]byte, error) {
	if e := o.ValidateEnvelope(p); e != nil {
		return nil, e
	}
	raw, e := json.Marshal(o)
	if e != nil || len(raw) > ownerModeMaxOutcomeBytesV3 {
		return nil, ErrOwnerModeInvalidV3
	}
	return raw, nil
}
func DecodeOwnerModeOutcomeV3(raw []byte, p OwnerModePlanV3) (OwnerModeOutcomeV3, error) {
	var o OwnerModeOutcomeV3
	if !ownerModeDecodeV3(raw, &o, ownerModeMaxOutcomeBytesV3) || o.ValidateEnvelope(p) != nil {
		return OwnerModeOutcomeV3{}, ErrOwnerModeInvalidV3
	}
	return o, nil
}
