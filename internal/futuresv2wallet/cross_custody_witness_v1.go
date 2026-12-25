package futuresv2wallet

// Fresh Cross account witness and reserve/cancel checks only. No authority,
// SQL, wallet mutation, ordinary/forced close or generic fee-settlement API.
// Native constructors must independently verify current full account roster,
// exact source, policy, custody, original receipt and signed proofs, then
// bind the pins below. A self-computed digest is not an authorization.
import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"math/big"
	"reflect"
	"sort"
)

var ErrCrossCustodyV1 = errors.New("Cross custody, complete roster or original transition not verified")

const crossMaxV1 = 4096
const crossBytesV1 = 4 << 20
const crossRateV1 int64 = 100000000
const crossDenV1 int64 = 10000000000
const crossAgeV1 int64 = 4000

type CrossScopeV1 struct {
	ReleaseRef, Lane, Asset, OwnerID, CustodyRef, FundingEvidenceRef string
	FundingEvidenceSHA256, CustodySourceSHA256                       string
	ReleaseEpoch                                                     int64
}
type CrossSymbolHeadV1 struct {
	Symbol, WriterID, CheckpointRef, SourceSHA256, BookSHA256, LeaseSHA256 string
	MarkFrameSHA256, MarkProofSHA256, PolicyRef, PolicySHA256              string
	ReleaseAuthorityRef                                                    string `json:"ReleaseAuthorityRef,omitempty"`
	ReleaseAuthoritySHA256                                                 string `json:"ReleaseAuthoritySHA256,omitempty"`
	WriterGeneration, SourceSequence, BookSequence, CustodyRevision        int64
	PriceRaw, MaintenanceRateRaw8, SourceMS, ObservedMS, ExpiresMS         int64
}
type CrossOrderHoldV1 struct {
	OrderID, Symbol, Side, Mode, PolicyRef, PolicySHA256, FeeTermsSHA256                string
	Version, RemainingRaw, CeilingRaw, Leverage, RiskRaw, PositionFeeRaw, OpeningFeeRaw int64
}
type CrossLotHoldV1 struct {
	LotID, OriginOrderID, Symbol, Side, Mode, PolicyRef, PolicySHA256, LotSHA256 string
	Version, QtyRaw, RiskRaw, PositionFeeRaw                                     int64
	EntryNotionalRaw                                                             string
}

// Only actual separate encumbrance rows authenticated by the full native
// custody roster proof. No synthetic zero row; explicit empty [] needs that
// same complete proof. Nonspendable treasury/clearing/other wallets excluded.
type CrossFundingHoldV1 struct {
	Ref, EvidenceSHA256 string
	Version             int64
	AmountRaw           string
}
type CrossCustodyWitnessV1 struct {
	Version                             int
	Scope                               CrossScopeV1
	CustodySHA256, CompleteRosterSHA256 string
	Revision, ObservedMS, ExpiresMS     int64
	TotalRaw, HeldRaw                   string
	Sources                             []CrossSymbolHeadV1
	Orders                              []CrossOrderHoldV1
	Lots                                []CrossLotHoldV1
	FundingHolds                        []CrossFundingHoldV1
}
type CrossWitnessPinV1 struct {
	// Independently verified EXACT canonical witness; produced only by trusted
	// complete account-wide readback, not a symbol-local partial source image.
	// ExpiresMS MUST be the independently verified minimum of EVERY required
	// current lease, approval, checkpoint and authority horizon across all
	// admitted heads and custody. It is not a caller-selected TTL or estimate.
	SnapshotSHA256, CompleteRosterSHA256, CustodySHA256 string
	Scope                                               CrossScopeV1
	Revision, ExpiresMS                                 int64
}
type CrossEquityV1 struct {
	FreeRaw, CrossRiskRaw, CrossEquityRaw, MaintenanceRaw string
	HasCrossLots, Trigger                                 bool
	FirstSymbol, FirstLotID                               string
}

func crossAmtV1(s string) (*big.Int, bool) {
	if len(s) < 1 || len(s) > 38 || (len(s) > 1 && s[0] == '0') {
		return nil, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return nil, false
		}
	}
	return new(big.Int).SetString(s, 10)
}
func crossI(n int64) *big.Int         { return big.NewInt(n) }
func crossAdd(a, b *big.Int) *big.Int { return new(big.Int).Add(a, b) }
func crossSub(a, b *big.Int) *big.Int { return new(big.Int).Sub(a, b) }
func crossFloor(a, b *big.Int, d int64) *big.Int {
	return new(big.Int).Quo(new(big.Int).Mul(a, b), crossI(d))
}
func crossCeil(a, b *big.Int, d int64) *big.Int {
	x := new(big.Int).Mul(a, b)
	q, r := new(big.Int), new(big.Int)
	q.QuoRem(x, crossI(d), r)
	if r.Sign() > 0 {
		q.Add(q, crossI(1))
	}
	return q
}
func crossScopeValidV1(s CrossScopeV1) bool {
	return s.ReleaseEpoch > 0 && s.Asset == "BI2XUSD" && (s.Lane == "STOCK_NINE" || s.Lane == "BI2X_ONLY") &&
		ownerModeIDsV3(s.ReleaseRef, s.OwnerID, s.CustodyRef, s.FundingEvidenceRef) &&
		ownerModeDigestsV3(s.FundingEvidenceSHA256, s.CustodySourceSHA256)
}
func crossMaxLeverageV1(l string) int64 {
	if l == "BI2X_ONLY" {
		return 50
	}
	return 100
}
func crossSymbolsV1(l string) []string {
	if l == "BI2X_ONLY" {
		return []string{"BI2X-BI2XUSD"}
	}
	return []string{"ADA-BI2XUSD", "AVAX-BI2XUSD", "BTC-BI2XUSD", "DOGE-BI2XUSD", "ETH-BI2XUSD", "LINK-BI2XUSD", "SOL-BI2XUSD", "TAO-BI2XUSD", "XRP-BI2XUSD"}
}
func crossModeV1(m string) bool { return m == "CROSS" || m == "ISOLATED" }
func crossSideV1(s string) bool { return s == "LONG" || s == "SHORT" }
func crossHeadValidV1(m CrossSymbolHeadV1, rev, observed, expiry, now int64, withMarket, releaseOnly bool) bool {
	if m.CustodyRevision != rev || !ownerModeIDsV3(m.WriterID, m.CheckpointRef) || !ownerModeDigestsV3(m.SourceSHA256, m.BookSHA256, m.LeaseSHA256) || m.WriterGeneration <= 0 || m.SourceSequence <= 0 || m.BookSequence <= 0 {
		return false
	}
	// Version2 release-only authority is not a current trading policy. Actual
	// independent current release/lease/head proof is mandatory in its own domain.
	if releaseOnly {
		if withMarket || m.PolicyRef != "" || m.PolicySHA256 != "" || !ownerModeIDsV3(m.ReleaseAuthorityRef) || !ownerModeDigestsV3(m.ReleaseAuthoritySHA256) {
			return false
		}
	} else if m.ReleaseAuthorityRef != "" || m.ReleaseAuthoritySHA256 != "" || !ownerModeIDsV3(m.PolicyRef) || !ownerModeDigestsV3(m.PolicySHA256) {
		return false
	}
	// Safety cancellation needs current custody, scope and owner/lease proofs,
	// not market input. Mark-free projection explicitly omits all mark fields.
	empty := m.MarkFrameSHA256 == "" && m.MarkProofSHA256 == "" && m.PriceRaw == 0 && m.MaintenanceRateRaw8 == 0 && m.SourceMS == 0 && m.ObservedMS == 0 && m.ExpiresMS == 0
	if !withMarket || empty {
		return empty
	}
	return ownerModeDigestsV3(m.MarkFrameSHA256, m.MarkProofSHA256) && m.PriceRaw > 0 && m.MaintenanceRateRaw8 > 0 && m.MaintenanceRateRaw8 < crossRateV1 &&
		m.SourceMS > 0 && m.SourceMS <= m.ObservedMS && m.ObservedMS <= observed && now-m.SourceMS < crossAgeV1 &&
		m.ExpiresMS > now && m.ExpiresMS-m.SourceMS <= crossAgeV1 && expiry <= m.ExpiresMS
}
func crossPolicyV1(ref, digest string, m CrossSymbolHeadV1) bool {
	return ref == m.PolicyRef && digest == m.PolicySHA256
}
func crossPnlV1(side string, marked, entry *big.Int) *big.Int {
	if side == "LONG" {
		return crossSub(marked, entry)
	}
	return crossSub(entry, marked)
}

type crossGroupV1 struct {
	qty, entry, risk *big.Int
	mark             CrossSymbolHeadV1
	side             string
}

// Evaluate exactly complete current native account-wide witness, no fee
// balance or isolated risk is added to Cross equity. Group one current tier
// per symbol+side and round maintenance once (same existing risk evaluator).
func VerifyCrossCustodyWitnessV1(raw []byte, p CrossWitnessPinV1, now int64) (CrossCustodyWitnessV1, CrossEquityV1, error) {
	return verifyCrossCustodyWitnessV1(raw, p, now, true, false)
}

// Explicit V2 release-only custody proof; never produces risk/trading output.
func VerifyCrossReleaseCustodyWitnessV2(raw []byte, p CrossWitnessPinV1, now int64) (CrossCustodyWitnessV1, error) {
	w, _, e := verifyCrossCustodyWitnessV1(raw, p, now, false, true)
	return w, e
}
func verifyCrossCustodyWitnessV1(raw []byte, p CrossWitnessPinV1, now int64, withMarket, releaseOnly bool) (CrossCustodyWitnessV1, CrossEquityV1, error) {
	var zero CrossCustodyWitnessV1
	var no CrossEquityV1
	fail := func() (CrossCustodyWitnessV1, CrossEquityV1, error) { return zero, no, ErrCrossCustodyV1 }
	if len(raw) == 0 || len(raw) > crossBytesV1 {
		return fail()
	}
	// Validate an immutable bounded snapshot, not a borrowed mutable input.
	raw = bytes.Clone(raw)
	if now <= 0 || p.ExpiresMS <= now || p.Revision <= 0 ||
		!crossScopeValidV1(p.Scope) || !ownerModeDigestsV3(p.SnapshotSHA256, p.CompleteRosterSHA256, p.CustodySHA256) || ownerModeDigestV3(raw) != p.SnapshotSHA256 {
		return fail()
	}
	var w CrossCustodyWitnessV1
	if json.Unmarshal(raw, &w) != nil {
		return fail()
	}
	exact, e := json.Marshal(w)
	wantVersion := 1
	if releaseOnly {
		wantVersion = 2
	}
	if e != nil || !bytes.Equal(exact, raw) || w.Version != wantVersion || w.Scope != p.Scope || w.Revision != p.Revision ||
		w.CustodySHA256 != p.CustodySHA256 || w.CompleteRosterSHA256 != p.CompleteRosterSHA256 ||
		w.ObservedMS <= 0 || w.ObservedMS > now || now-w.ObservedMS >= crossAgeV1 || w.ExpiresMS <= now || w.ExpiresMS > p.ExpiresMS || w.ExpiresMS-w.ObservedMS > crossAgeV1 ||
		w.Orders == nil || w.Lots == nil || w.FundingHolds == nil || len(w.Orders) > crossMaxV1 || len(w.Lots) > crossMaxV1 || len(w.FundingHolds) > crossMaxV1 {
		return fail()
	}
	t, ok := crossAmtV1(w.TotalRaw)
	h, hok := crossAmtV1(w.HeldRaw)
	if !ok || !hok || h.Cmp(t) > 0 {
		return fail()
	}
	want := crossSymbolsV1(w.Scope.Lane)
	if len(w.Sources) != len(want) {
		return fail()
	}
	marks := map[string]CrossSymbolHeadV1{}
	for n, m := range w.Sources {
		if m.Symbol != want[n] || !crossHeadValidV1(m, w.Revision, w.ObservedMS, w.ExpiresMS, now, withMarket, releaseOnly) {
			return fail()
		}
		marks[m.Symbol] = m
	}
	known := crossI(0)
	last := ""
	for _, f := range w.FundingHolds {
		a, ok := crossAmtV1(f.AmountRaw)
		if !ok || a.Sign() <= 0 || !ownerModeIDsV3(f.Ref) || f.Ref <= last || !ownerModeDigestsV3(f.EvidenceSHA256) || f.Version <= 0 || f.Ref == w.Scope.CustodyRef || f.Ref == w.Scope.FundingEvidenceRef {
			return fail()
		}
		last = f.Ref
		known.Add(known, a)
	}
	last = ""
	for _, o := range w.Orders {
		m, found := marks[o.Symbol]
		if !found || (!releaseOnly && !crossPolicyV1(o.PolicyRef, o.PolicySHA256, m)) || !ownerModeIDsV3(o.OrderID, o.PolicyRef) || !ownerModeDigestsV3(o.PolicySHA256) || o.OrderID <= last ||
			!crossModeV1(o.Mode) || !crossSideV1(o.Side) || o.Version <= 0 || o.RemainingRaw <= 0 || o.CeilingRaw <= 0 || o.Leverage <= 0 || o.Leverage > crossMaxLeverageV1(w.Scope.Lane) ||
			o.RiskRaw <= 0 || o.PositionFeeRaw < 0 || o.OpeningFeeRaw < 0 || (o.FeeTermsSHA256 == "" && o.OpeningFeeRaw != 0) ||
			(o.FeeTermsSHA256 != "" && (!ownerModeDigestsV3(o.FeeTermsSHA256) || w.Scope.Lane != "STOCK_NINE")) {
			return fail()
		}
		last = o.OrderID
		known.Add(known, crossI(o.RiskRaw))
		known.Add(known, crossI(o.PositionFeeRaw))
		known.Add(known, crossI(o.OpeningFeeRaw))
	}
	last = ""
	groups := map[string]*crossGroupV1{}
	crossRisk := crossI(0)
	var worst *big.Int
	firstSymbol, firstLot := "", ""
	for _, l := range w.Lots {
		m, found := marks[l.Symbol]
		entry, ok := crossAmtV1(l.EntryNotionalRaw)
		if !found || !ok || entry.Sign() <= 0 || (!releaseOnly && !crossPolicyV1(l.PolicyRef, l.PolicySHA256, m)) || !ownerModeIDsV3(l.LotID, l.OriginOrderID, l.PolicyRef) || !ownerModeDigestsV3(l.PolicySHA256) || l.LotID <= last ||
			!ownerModeDigestsV3(l.LotSHA256) || !crossSideV1(l.Side) || !crossModeV1(l.Mode) || l.Version <= 0 || l.QtyRaw <= 0 || l.RiskRaw <= 0 || l.PositionFeeRaw < 0 {
			return fail()
		}
		last = l.LotID
		known.Add(known, crossI(l.RiskRaw))
		known.Add(known, crossI(l.PositionFeeRaw))
		if l.Mode != "CROSS" || !withMarket {
			continue
		}
		if m.PriceRaw <= 0 {
			return fail()
		}
		marked := crossFloor(crossI(l.QtyRaw), crossI(m.PriceRaw), crossDenV1)
		if marked.Sign() <= 0 {
			return fail()
		}
		pnl := crossPnlV1(l.Side, marked, entry)
		if worst == nil || pnl.Cmp(worst) < 0 || pnl.Cmp(worst) == 0 && (l.Symbol < firstSymbol || l.Symbol == firstSymbol && l.LotID < firstLot) {
			worst = pnl
			firstSymbol = l.Symbol
			firstLot = l.LotID
		}
		key := l.Symbol + "\x00" + l.Side
		g := groups[key]
		if g == nil {
			g = &crossGroupV1{crossI(0), crossI(0), crossI(0), m, l.Side}
			groups[key] = g
		}
		g.qty.Add(g.qty, crossI(l.QtyRaw))
		g.entry.Add(g.entry, entry)
		g.risk.Add(g.risk, crossI(l.RiskRaw))
		crossRisk.Add(crossRisk, crossI(l.RiskRaw))
	}
	if known.Cmp(h) != 0 {
		return fail()
	}
	free := crossSub(t, h)
	equity := new(big.Int).Set(free)
	mmr := crossI(0)
	for _, g := range groups {
		n := crossFloor(g.qty, crossI(g.mark.PriceRaw), crossDenV1)
		if n.Sign() <= 0 {
			return fail()
		}
		equity.Add(equity, crossAdd(g.risk, crossPnlV1(g.side, n, g.entry)))
		mmr.Add(mmr, crossCeil(n, crossI(g.mark.MaintenanceRateRaw8), crossRateV1))
	}
	out := CrossEquityV1{FreeRaw: free.String(), CrossRiskRaw: crossRisk.String(), CrossEquityRaw: equity.String(), MaintenanceRaw: mmr.String(), HasCrossLots: worst != nil}
	out.Trigger = out.HasCrossLots && equity.Cmp(mmr) < 0
	if out.Trigger {
		out.FirstSymbol = firstSymbol
		out.FirstLotID = firstLot
	}
	return w, out, nil
}

// Reserve/cancel only, never trade or risk execution. Actual externally
// signed owner-plan and current policy/fee terms proof supplied separately.
// Fee-bearing BI2X is not defined here. No implicit zero-fee fallback.
// Version2 historical release-only authorization. The current protected
// adapter independently verifies the exact owner/role/lease and distinct
// grant over this historical custody partition, native original policy/fee
// terms, original reserve receipt and current stored hold. No new trade.
type CrossHistoricalReleaseV1 struct {
	GrantRef                     string `json:"grantRef"`
	GrantSHA256                  string `json:"grantSha256"`
	OriginalPolicyRef            string `json:"originalPolicyRef"`
	OriginalPolicySHA256         string `json:"originalPolicySha256"`
	OriginalFeeTermsSHA256       string `json:"originalFeeTermsSha256"`
	OriginalReserveReceiptSHA256 string `json:"originalReserveReceiptSha256"`
	ExactHoldSHA256              string `json:"exactHoldSha256"`
}
type CrossReserveCancelPlanV1 struct {
	Version                                                                                            int
	Scope                                                                                              CrossScopeV1
	ActionRef, Kind, Symbol, PlanSHA256, PolicyRef, PolicySHA256                                       string
	FeeKind, FeeTermsSHA256, OwnerProofSHA256, PolicyProofSHA256, FeeProofSHA256                       string
	CurrentRevision, MaxLeverage, ReserveRateRaw8, MakerRateRaw8, TakerRateRaw8, ObservedMS, ExpiresMS int64
	Order                                                                                              CrossOrderHoldV1
	HistoricalRelease                                                                                  *CrossHistoricalReleaseV1 `json:"HistoricalRelease,omitempty"`
}
type CrossTransitionPinV1 struct {
	// Exact plan SHA independent of the inner plan reference in the action.
	// Original SHA binds exact persisted native receipt bytes. Producer must
	// verify original same-tx receipt/outbox and independently signed source.
	PlanSHA256, OriginalReceiptSHA256, OwnerProofSHA256, PolicyProofSHA256, FeeProofSHA256 string
	Scope                                                                                  CrossScopeV1
	HistoricalRelease                                                                      *CrossHistoricalReleaseV1
}
type CrossReserveCancelReceiptV1 struct {
	Version              int                       `json:"version"`
	Lane                 string                    `json:"lane"`
	ReleaseRef           string                    `json:"releaseRef"`
	ReleaseEpoch         int64                     `json:"releaseEpoch"`
	OwnerID              string                    `json:"ownerId"`
	Asset                string                    `json:"asset"`
	CustodyRef           string                    `json:"custodyRef"`
	ActionRef            string                    `json:"actionRef"`
	PlanSHA256           string                    `json:"planSha256"`
	Kind                 string                    `json:"kind"`
	Symbol               string                    `json:"symbol"`
	OrderID              string                    `json:"orderId"`
	OrderVersionBefore   int64                     `json:"orderVersionBefore"`
	OrderVersionAfter    int64                     `json:"orderVersionAfter"`
	CustodyVersionBefore int64                     `json:"custodyVersionBefore"`
	CustodyVersionAfter  int64                     `json:"custodyVersionAfter"`
	CustodySHA256Before  string                    `json:"custodySha256Before"`
	CustodySHA256After   string                    `json:"custodySha256After"`
	TotalBeforeRaw       string                    `json:"totalBeforeRaw"`
	TotalAfterRaw        string                    `json:"totalAfterRaw"`
	HeldBeforeRaw        string                    `json:"heldBeforeRaw"`
	HeldAfterRaw         string                    `json:"heldAfterRaw"`
	QuantityRaw          int64                     `json:"quantityRaw"`
	RiskRaw              int64                     `json:"riskRaw"`
	PositionFeeRaw       int64                     `json:"positionFeeRaw"`
	OpeningFeeRaw        int64                     `json:"openingFeeRaw"`
	RevenueRaw           int64                     `json:"revenueRaw"`
	HistoricalRelease    *CrossHistoricalReleaseV1 `json:"historicalRelease,omitempty"`
}

// Native original JSONB::text is not remarshaled for hashing. Exact flat
// field roster; duplicate/unknown/missing/trailing content is rejected.
func crossReceiptV1(raw []byte) (CrossReserveCancelReceiptV1, bool) {
	var r CrossReserveCancelReceiptV1
	if len(raw) == 0 || len(raw) > 16384 {
		return r, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return r, false
	}
	seen := map[string]bool{}
	var historicalRaw []byte
	for d.More() {
		k, e := d.Token()
		name, ok := k.(string)
		if e != nil || !ok || seen[name] {
			return r, false
		}
		seen[name] = true
		var x json.RawMessage
		if d.Decode(&x) != nil || bytes.Equal(x, []byte("null")) {
			return r, false
		}
		if name == "historicalRelease" {
			historicalRaw = x
		}
	}
	tok, e = d.Token()
	if e != nil || tok != json.Delim('}') {
		return r, false
	}
	if _, e = d.Token(); e != io.EOF {
		return r, false
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil {
		return r, false
	}
	template, _ := json.Marshal(r)
	var fields map[string]json.RawMessage
	if json.Unmarshal(template, &fields) != nil || len(fields) != len(seen) {
		return r, false
	}
	for k := range fields {
		if !seen[k] {
			return r, false
		}
	}
	if r.HistoricalRelease != nil && !crossHistoricalObjectV1(historicalRaw, *r.HistoricalRelease) {
		return r, false
	}
	return r, true
}
func crossHistoricalObjectV1(raw []byte, w CrossHistoricalReleaseV1) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	v, e := d.Token()
	if e != nil || v != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for d.More() {
		k, e := d.Token()
		name, ok := k.(string)
		if e != nil || !ok || seen[name] {
			return false
		}
		seen[name] = true
		x, e := d.Token()
		if e != nil {
			return false
		}
		if _, ok = x.(string); !ok {
			return false
		}
	}
	v, e = d.Token()
	if e != nil || v != json.Delim('}') {
		return false
	}
	if _, e = d.Token(); e != io.EOF {
		return false
	}
	canon, _ := json.Marshal(w)
	var fields map[string]json.RawMessage
	if json.Unmarshal(canon, &fields) != nil || len(fields) != len(seen) {
		return false
	}
	for k := range fields {
		if !seen[k] {
			return false
		}
	}
	return true
}
func crossHistoricalValidV1(p CrossReserveCancelPlanV1, pin CrossTransitionPinV1) bool {
	h := p.HistoricalRelease
	if p.Version == 1 {
		return h == nil && pin.HistoricalRelease == nil
	}
	if p.Version != 2 || p.Kind != "CANCEL" || h == nil || pin.HistoricalRelease == nil || *h != *pin.HistoricalRelease ||
		!ownerModeIDsV3(h.GrantRef, h.OriginalPolicyRef) || !ownerModeDigestsV3(h.GrantSHA256, h.OriginalPolicySHA256, h.OriginalReserveReceiptSHA256, h.ExactHoldSHA256) ||
		h.GrantRef != p.PolicyRef || h.GrantSHA256 != p.PolicySHA256 || h.GrantSHA256 == p.OwnerProofSHA256 || h.GrantRef == h.OriginalPolicyRef || h.GrantSHA256 == h.OriginalPolicySHA256 ||
		h.OriginalPolicyRef != p.Order.PolicyRef || h.OriginalPolicySHA256 != p.Order.PolicySHA256 || h.OriginalFeeTermsSHA256 != p.Order.FeeTermsSHA256 ||
		p.MaxLeverage != 0 || p.ReserveRateRaw8 != 0 || p.MakerRateRaw8 != 0 || p.TakerRateRaw8 != 0 {
		return false
	}
	raw, e := json.Marshal(p.Order)
	return e == nil && ownerModeDigestV3(raw) == h.ExactHoldSHA256
}
func crossHoldV1(o CrossOrderHoldV1) *big.Int {
	return crossAdd(crossAdd(crossI(o.RiskRaw), crossI(o.PositionFeeRaw)), crossI(o.OpeningFeeRaw))
}
func boolIntCrossV1(v bool) int64 {
	if v {
		return 1
	}
	return 0
}
func crossPlanTermsV1(p CrossReserveCancelPlanV1, terms []byte, pin CrossTransitionPinV1, now int64) bool {
	o := p.Order
	if p.FeeKind == "EXACT_ZERO" {
		return len(terms) == 0 && p.FeeTermsSHA256 == "" && pin.FeeProofSHA256 == "" && o.FeeTermsSHA256 == "" && o.OpeningFeeRaw == 0 && p.MakerRateRaw8 == 0 && p.TakerRateRaw8 == 0
	}
	if p.FeeKind != "STOCK_FEE_V1" || p.Scope.Lane != "STOCK_NINE" || !ownerModeDigestsV3(p.FeeTermsSHA256, pin.FeeProofSHA256) ||
		ownerModeDigestV3(terms) != p.FeeTermsSHA256 || o.FeeTermsSHA256 != p.FeeTermsSHA256 {
		return false
	}
	t, e := DecodeOwnerFeeTermsV1(terms)
	if e != nil || t.ReleaseRef != p.Scope.ReleaseRef || t.ReleaseEpoch != p.Scope.ReleaseEpoch || t.OwnerID != p.Scope.OwnerID || t.Symbol != p.Symbol {
		return false
	}
	// Version2: only independently verified immutable original terms. Never
	// recompute current or historic rates to authorize release; recorded holds
	// are released exactly (no fee, reserve, new position or exposure).
	if p.Version == 2 {
		return p.HistoricalRelease != nil && t.PolicyRef == p.HistoricalRelease.OriginalPolicyRef && t.PolicySHA256 == p.HistoricalRelease.OriginalPolicySHA256
	}
	if t.PolicyRef != p.PolicyRef || t.PolicySHA256 != p.PolicySHA256 {
		return false
	}
	// Reserve requires live admitted terms. Cancel releases actual existing
	// components, not a recalculation/rerating; old original terms retained.
	m, k, ok := t.EffectiveRates()
	if !ok || m != p.MakerRateRaw8 || k != p.TakerRateRaw8 {
		return false
	}
	if p.Kind == "CANCEL" {
		return true
	}
	if t.ObservedUnix > now/1000 || t.ExpiresUnix <= now/1000 || t.ExpiresUnix < p.ExpiresMS/1000+boolIntCrossV1(p.ExpiresMS%1000 != 0) {
		return false
	}
	amount, ok := t.OpeningFeeReserve(o.RemainingRaw, o.CeilingRaw)
	return ok && amount == o.OpeningFeeRaw
}
func crossSameOtherRowsV1(a, b CrossCustodyWitnessV1, p CrossReserveCancelPlanV1) bool {
	if !reflect.DeepEqual(a.Lots, b.Lots) || !reflect.DeepEqual(a.FundingHolds, b.FundingHolds) {
		return false
	}
	ao, bo := append([]CrossOrderHoldV1{}, a.Orders...), append([]CrossOrderHoldV1{}, b.Orders...)
	idx := func(xs []CrossOrderHoldV1) (int, bool) {
		n := sort.Search(len(xs), func(n int) bool { return xs[n].OrderID >= p.Order.OrderID })
		return n, n < len(xs) && xs[n].OrderID == p.Order.OrderID
	}
	i, found := idx(ao)
	j, foundB := idx(bo)
	if p.Kind == "RESERVE" {
		if found || !foundB || bo[j] != p.Order {
			return false
		}
		bo = append(bo[:j], bo[j+1:]...)
	} else {
		if !found || foundB || ao[i] != p.Order {
			return false
		}
		ao = append(ao[:i], ao[i+1:]...)
	}
	return reflect.DeepEqual(ao, bo)
}
func ValidateCrossReserveCancelV1(plan, terms, before, after, original []byte, pin CrossTransitionPinV1, ap, bp CrossWitnessPinV1, now int64) error {
	fail := ErrCrossCustodyV1
	if now <= 0 || len(plan) == 0 || len(plan) > 16384 || len(terms) > 8192 || len(original) == 0 || len(original) > 16384 || len(before) == 0 || len(before) > crossBytesV1 || len(after) == 0 || len(after) > crossBytesV1 {
		return fail
	}
	// Take bounded private snapshots before hashing/decoding ANY input.
	plan, terms, before, after, original = bytes.Clone(plan), bytes.Clone(terms), bytes.Clone(before), bytes.Clone(after), bytes.Clone(original)
	if pin.HistoricalRelease != nil {
		h := *pin.HistoricalRelease
		pin.HistoricalRelease = &h
	}
	if !ownerModeDigestsV3(pin.PlanSHA256, pin.OriginalReceiptSHA256, pin.OwnerProofSHA256, pin.PolicyProofSHA256) ||
		ownerModeDigestV3(plan) != pin.PlanSHA256 || ownerModeDigestV3(original) != pin.OriginalReceiptSHA256 {
		return fail
	}
	var p CrossReserveCancelPlanV1
	if json.Unmarshal(plan, &p) != nil {
		return fail
	}
	raw, e := json.Marshal(p)
	if e != nil || !bytes.Equal(raw, plan) || !crossHistoricalValidV1(p, pin) || p.Scope != pin.Scope || p.OwnerProofSHA256 != pin.OwnerProofSHA256 || p.PolicyProofSHA256 != pin.PolicyProofSHA256 || p.FeeProofSHA256 != pin.FeeProofSHA256 || !ownerModeIDsV3(p.ActionRef, p.PolicyRef) || !ownerModeDigestsV3(p.PlanSHA256, p.PolicySHA256) ||
		p.CurrentRevision <= 0 || p.CurrentRevision == math.MaxInt64 || p.ObservedMS <= 0 || p.ObservedMS > now || now-p.ObservedMS >= crossAgeV1 || p.ExpiresMS <= now || p.ExpiresMS-p.ObservedMS > crossAgeV1 ||
		(p.Version == 1 && (p.MaxLeverage < 1 || p.MaxLeverage > crossMaxLeverageV1(p.Scope.Lane) || p.ReserveRateRaw8 < 0 || p.ReserveRateRaw8 > crossRateV1)) ||
		(p.Kind != "RESERVE" && p.Kind != "CANCEL") || p.Order.Mode != "CROSS" || p.Order.Symbol != p.Symbol || (p.Version == 1 && (p.Order.PolicyRef != p.PolicyRef || p.Order.PolicySHA256 != p.PolicySHA256)) ||
		(p.Kind == "RESERVE" && p.Order.Leverage > p.MaxLeverage) || p.Order.Version < 1 || p.Order.Version == math.MaxInt64 || !crossPlanTermsV1(p, terms, pin, now) {
		return fail
	}
	a, aa, e := verifyCrossCustodyWitnessV1(before, ap, now, p.Kind == "RESERVE", p.Version == 2)
	if e != nil {
		return fail
	}
	b, bb, e := verifyCrossCustodyWitnessV1(after, bp, now, p.Kind == "RESERVE", p.Version == 2)
	if e != nil {
		return fail
	}
	if a.Scope != p.Scope || b.Scope != p.Scope || a.Revision != p.CurrentRevision || b.Revision != a.Revision+1 || a.CustodySHA256 == b.CustodySHA256 ||
		a.CompleteRosterSHA256 == b.CompleteRosterSHA256 || a.TotalRaw != b.TotalRaw || b.ObservedMS < a.ObservedMS || p.ObservedMS < a.ObservedMS || p.ExpiresMS > a.ExpiresMS || p.ExpiresMS > b.ExpiresMS ||
		!crossSameOtherRowsV1(a, b, p) {
		return fail
	}
	// A custody write changes the account revision observed by ALL symbols.
	// Native producer must refresh the complete signed head/affected checkpoint
	// proof after mutation; never regard an old other-symbol custody head as
	// current. Target Book/source advances; unrelated Book states unchanged.
	target := false
	for n, x := range a.Sources {
		y := b.Sources[n]
		if x.Symbol != y.Symbol || x.WriterID != y.WriterID || x.WriterGeneration != y.WriterGeneration || x.LeaseSHA256 != y.LeaseSHA256 ||
			x.PolicyRef != y.PolicyRef || x.PolicySHA256 != y.PolicySHA256 || x.ReleaseAuthorityRef != y.ReleaseAuthorityRef || x.ReleaseAuthoritySHA256 != y.ReleaseAuthoritySHA256 || x.MarkFrameSHA256 != y.MarkFrameSHA256 || x.MarkProofSHA256 != y.MarkProofSHA256 ||
			x.PriceRaw != y.PriceRaw || x.SourceMS != y.SourceMS || x.ObservedMS != y.ObservedMS || x.ExpiresMS != y.ExpiresMS || x.MaintenanceRateRaw8 != y.MaintenanceRateRaw8 || y.SourceSequence <= x.SourceSequence || x.CheckpointRef == y.CheckpointRef ||
			x.SourceSHA256 == y.SourceSHA256 {
			return fail
		}
		if p.Version == 2 && (x.ReleaseAuthorityRef != p.HistoricalRelease.GrantRef || x.ReleaseAuthoritySHA256 != p.HistoricalRelease.GrantSHA256) {
			return fail
		}
		if x.Symbol == p.Symbol {
			target = true
			if p.Kind == "RESERVE" && (x.PriceRaw <= 0 || y.PriceRaw <= 0) {
				return fail
			}
			if y.SourceSequence <= x.SourceSequence || y.BookSequence <= x.BookSequence || x.BookSHA256 == y.BookSHA256 || (p.Version == 1 && (x.PolicyRef != p.PolicyRef || x.PolicySHA256 != p.PolicySHA256)) {
				return fail
			}
		} else if x.BookSequence != y.BookSequence || x.BookSHA256 != y.BookSHA256 {
			return fail
		}
	}
	if !target {
		return fail
	}
	o := p.Order
	hold := crossHoldV1(o)
	h, _ := crossAmtV1(a.HeldRaw)
	expected := crossAdd(h, hold)
	ob, oe := int64(0), o.Version
	if p.Kind == "RESERVE" {
		if o.Version != 1 {
			return fail
		}
		// Native existing ceil cap-notional, risk and separate position fee.
		n := crossCeil(crossI(o.RemainingRaw), crossI(o.CeilingRaw), crossDenV1)
		if !n.IsInt64() || n.Sign() <= 0 || crossCeil(n, crossI(1), o.Leverage).Cmp(crossI(o.RiskRaw)) != 0 ||
			crossCeil(n, crossI(p.ReserveRateRaw8), crossRateV1).Cmp(crossI(o.PositionFeeRaw)) != 0 {
			return fail
		}
		free, _ := crossAmtV1(aa.FreeRaw)
		// Free cash only: neither Cross equity nor unrealized profit funds order.
		if hold.Cmp(free) > 0 || aa.Trigger || bb.Trigger {
			return fail
		}
	} else {
		expected = crossSub(h, hold)
		ob = o.Version
		oe = o.Version + 1
	}
	if expected.Sign() < 0 || expected.String() != b.HeldRaw {
		return fail
	}
	receipt, ok := crossReceiptV1(original)
	if !ok {
		return fail
	}
	want := CrossReserveCancelReceiptV1{p.Version, p.Scope.Lane, p.Scope.ReleaseRef, p.Scope.ReleaseEpoch, p.Scope.OwnerID, p.Scope.Asset, p.Scope.CustodyRef, p.ActionRef, pin.PlanSHA256, p.Kind, p.Symbol, o.OrderID, ob, oe, a.Revision, b.Revision, a.CustodySHA256, b.CustodySHA256,
		a.TotalRaw, b.TotalRaw, a.HeldRaw, b.HeldRaw, o.RemainingRaw, o.RiskRaw, o.PositionFeeRaw, o.OpeningFeeRaw, 0, p.HistoricalRelease}
	if !reflect.DeepEqual(receipt, want) {
		return fail
	}
	return nil
}
