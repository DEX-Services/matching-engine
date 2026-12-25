package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"math"
	"reflect"
	"sort"
	"strconv"
)

// Native V6 logical Book is independently pinned by the complete actual
// all-nine witness. The existing roster/head read does not supply Book
// bytes: the caller must separately obtain those exact original native
// image bytes from an admitted producer. Never reconstruct them.
type CrossNativeTradeCurrentV6 struct {
	witness          CrossCustodyWitnessV1
	witnessRaw, book []byte
	pin              CrossWitnessPinV1
	target           string
	head             CrossSymbolHeadV1
	rows             []CrossMatchableOrderV1
	expiry           int64
	closeOnly        bool
	valid            bool
}

func VerifyCrossNativeTradeCurrentV6(raw CrossNativeReadbackV6, witness, book []byte, pin CrossWitnessPinV1, target string, nowMS int64) (CrossNativeTradeCurrentV6, error) {
	return verifyCrossNativeTradeCurrentModeV6(raw, witness, book, pin, target, nowMS, false)
}

// Close-only native review preserves existing isolated rows in the signed
// logical Book, but never uses them or any Cross rows as a matching source.
func VerifyCrossNativeTradeCloseCurrentV6(raw CrossNativeReadbackV6, witness, book []byte, pin CrossWitnessPinV1, target string, nowMS int64) (CrossNativeTradeCurrentV6, error) {
	return verifyCrossNativeTradeCurrentModeV6(raw, witness, book, pin, target, nowMS, true)
}

type crossTradeIsolatedBookV6 struct {
	OrderID        string `json:"orderId"`
	Kind           string `json:"kind"`
	OwnerID        string `json:"ownerId"`
	ClientID       string `json:"clientId"`
	Side           string `json:"side"`
	MarginMode     string `json:"marginMode"`
	QtyRaw         int64  `json:"qtyRaw"`
	RemainingRaw   int64  `json:"remainingRaw"`
	LimitRaw       int64  `json:"limitRaw"`
	CeilingRaw     int64  `json:"ceilingRaw"`
	CreatedNS      int64  `json:"createdNS"`
	RiskRaw        int64  `json:"riskRaw"`
	PositionFeeRaw int64  `json:"positionFeeRaw"`
	OpeningFeeRaw  int64  `json:"openingFeeRaw"`
	Version        int64  `json:"version"`
	PolicyRef      string `json:"policyRef"`
	PolicySHA256   string `json:"policySha256"`
	FeeTermsSHA256 string `json:"feeTermsSha256"`
}

func verifyCrossNativeTradeCurrentModeV6(raw CrossNativeReadbackV6, witness, book []byte, pin CrossWitnessPinV1, target string, nowMS int64, closeOnly bool) (CrossNativeTradeCurrentV6, error) {
	var z CrossNativeTradeCurrentV6
	if len(witness) == 0 || len(witness) > crossBytesV1 || len(book) == 0 || len(book) > 524288 {
		return z, ErrCrossCustodyV1
	}
	witness, book = bytes.Clone(witness), bytes.Clone(book)
	verified, e := VerifyCrossNativeCurrentReadbackV6(raw, witness, pin, target, CrossNativeReservePurposeV6, nowMS)
	if e != nil {
		return z, e
	}
	w, ok := verified.Witness()
	h, expiry, e := CrossNativeExpectedTargetV6(witness, pin, target, CrossNativeReservePurposeV6, nowMS)
	if !ok || e != nil {
		return z, ErrCrossCustodyV1
	}
	var rows []CrossMatchableOrderV1
	if !closeOnly {
		rows, ok = cxTradeBookV1(book, w.Scope, target, h.BookSHA256, h.BookSequence)
		if !ok {
			return z, ErrCrossCustodyV1
		}
	}
	// The complete independently pinned owner roster must correlate its
	// actual target orders to the exact native Book row kind and bytes.
	var b CrossTradeBookV1
	if !rnDecodeV1(book, &b, 524288) || ownerModeDigestV3(book) != h.BookSHA256 || b.Version != 6 || b.Lane != "STOCK_CROSS_V1" || b.ReleaseRef != w.Scope.ReleaseRef || b.ReleaseEpoch != w.Scope.ReleaseEpoch || b.Symbol != target || b.BookSequence != h.BookSequence || b.Orders == nil || len(b.Orders) > 512 {
		return z, ErrCrossCustodyV1
	}
	owned := map[string]CrossOrderHoldV1{}
	for _, o := range w.Orders {
		if o.Symbol == target {
			owned[o.OrderID] = o
		}
	}
	seen := map[string]bool{}
	for _, x := range b.Orders {
		var k struct {
			OrderID string `json:"orderId"`
			Kind    string `json:"kind"`
			OwnerID string `json:"ownerId"`
		}
		if json.Unmarshal(x, &k) != nil || !ownerModeIDsV3(k.OrderID, k.OwnerID) || seen[k.OrderID] || k.Kind != "CROSS_RESERVED_ONLY" && k.Kind != "CROSS_MATCHABLE" && (!closeOnly || k.Kind != "ISOLATED_RESTING") {
			return z, ErrCrossCustodyV1
		}
		seen[k.OrderID] = true
		if k.OwnerID != w.Scope.OwnerID {
			continue
		}
		o, found := owned[k.OrderID]
		if !found {
			return z, ErrCrossCustodyV1
		}
		switch k.Kind {
		case "CROSS_RESERVED_ONLY":
			if !cxExactReservedBookV1(book, o, w.Scope.OwnerID) {
				return z, ErrCrossCustodyV1
			}
		case "CROSS_MATCHABLE":
			var r CrossMatchableOrderV1
			if !rnDecodeV1(x, &r, 16384) || r.OwnerID != w.Scope.OwnerID || r.Side != o.Side || r.MarginMode != o.Mode || r.RemainingRaw != o.RemainingRaw || r.CeilingRaw != o.CeilingRaw || r.Version != o.Version || r.RiskRaw != o.RiskRaw || r.PositionFeeRaw != o.PositionFeeRaw || r.OpeningFeeRaw != o.OpeningFeeRaw || r.PolicyRef != o.PolicyRef || r.PolicySHA256 != o.PolicySHA256 || r.FeeTermsSHA256 != o.FeeTermsSHA256 {
				return z, ErrCrossCustodyV1
			}
		case "ISOLATED_RESTING":
			var r crossTradeIsolatedBookV6
			if !closeOnly || !ownerModeReadObjectV3(x, &r, "orderId", "kind", "ownerId", "clientId", "side", "marginMode", "qtyRaw", "remainingRaw", "limitRaw", "ceilingRaw", "createdNS", "riskRaw", "positionFeeRaw", "openingFeeRaw", "version", "policyRef", "policySha256", "feeTermsSha256") || r.MarginMode != "ISOLATED" || o.Mode != "ISOLATED" || r.Side != o.Side || r.QtyRaw < r.RemainingRaw || r.RemainingRaw != o.RemainingRaw || r.LimitRaw <= 0 || r.CeilingRaw != o.CeilingRaw || r.CeilingRaw < r.LimitRaw || r.CreatedNS <= 0 || r.RiskRaw != o.RiskRaw || r.PositionFeeRaw != o.PositionFeeRaw || r.OpeningFeeRaw != o.OpeningFeeRaw || r.Version != o.Version || r.PolicyRef != o.PolicyRef || r.PolicySHA256 != o.PolicySHA256 || r.FeeTermsSHA256 != o.FeeTermsSHA256 || r.OrderID != OwnerModeOrderIDV3(target, w.Scope.ReleaseRef, r.OwnerID, r.ClientID) {
				return z, ErrCrossCustodyV1
			}
		default:
			return z, ErrCrossCustodyV1
		}
		delete(owned, k.OrderID)
	}
	if len(owned) != 0 {
		return z, ErrCrossCustodyV1
	}
	return CrossNativeTradeCurrentV6{witness: w, witnessRaw: witness, book: book, pin: pin, target: target, head: h, rows: CrossSortMatchableBookV1(rows), expiry: expiry, valid: true, closeOnly: closeOnly}, nil
}
func (v CrossNativeTradeCurrentV6) fresh(nowMS int64) bool {
	return v.valid && nowMS >= v.witness.ObservedMS && nowMS < v.expiry
}
func (v CrossNativeTradeCurrentV6) Matchable(nowMS int64) ([]CrossMatchableOrderV1, bool) {
	if !v.fresh(nowMS) || v.closeOnly {
		return nil, false
	}
	return append([]CrossMatchableOrderV1{}, v.rows...), true
}
func crossTradeCurrentPairV6(a, b CrossNativeTradeCurrentV6, nowMS int64) bool {
	return a.fresh(nowMS) && b.fresh(nowMS) && a.target == b.target && a.witness.Scope.ReleaseRef == b.witness.Scope.ReleaseRef && a.witness.Scope.ReleaseEpoch == b.witness.Scope.ReleaseEpoch && a.witness.Scope.OwnerID != b.witness.Scope.OwnerID && a.head.BookSHA256 == b.head.BookSHA256 && a.head.BookSequence == b.head.BookSequence && bytes.Equal(a.book, b.book)
}

type CrossNativePreparedTradeV6 struct {
	kind, action, effect, planSHA string
	before                        []CrossNativeTradeCurrentV6
	admission                     CrossMatchAdmissionV1
	admissionProposal             CrossMatchAdmissionProposalV1
	openPlan                      CrossFullOpenPlanV1
	openAtoms                     CrossFullOpenAtomsV1
	closePlan                     CrossPairedClosePlanV1
	closeAtoms                    CrossPairedCloseAtomsV1
	valid                         bool
}

func PrepareCrossNativeGTCV6(current CrossNativeTradeCurrentV6, raw []byte, pin CrossMatchAdmissionPinV1, nowMS int64) (CrossNativePreparedTradeV6, error) {
	var z CrossNativePreparedTradeV6
	if _, ok := current.Matchable(nowMS); !ok || len(raw) == 0 || len(raw) > 16384 || pin.DecisionMS > nowMS || pin.ExpiresMS <= nowMS || pin.Scope != current.witness.Scope || pin.Symbol != current.target {
		return z, ErrCrossCustodyV1
	}
	raw = bytes.Clone(raw)
	p, e := VerifyCrossMatchableAdmissionV1(raw, current.witnessRaw, current.book, current.pin, pin)
	if e != nil {
		return z, e
	}
	var a CrossMatchAdmissionV1
	if !rnDecodeV1(raw, &a, 16384) || a.ExpiresMS <= nowMS {
		return z, ErrCrossCustodyV1
	}
	return CrossNativePreparedTradeV6{kind: "ADMIT_GTC", action: a.ActionRef, effect: cxTradeEffectV1(a.ActionRef), planSHA: pin.OriginalSHA256, before: []CrossNativeTradeCurrentV6{current}, admission: a, admissionProposal: p, valid: true}, nil
}
func PrepareCrossNativeFullOpenV6(taker, maker CrossNativeTradeCurrentV6, raw, admission []byte, admissionPin CrossMatchAdmissionPinV1, pin CrossFullOpenPinV1, nowMS int64) (CrossNativePreparedTradeV6, error) {
	var z CrossNativePreparedTradeV6
	if taker.closeOnly || maker.closeOnly || !crossTradeCurrentPairV6(taker, maker, nowMS) || len(raw) == 0 || len(raw) > 16384 || len(admission) == 0 || len(admission) > 16384 || admissionPin.DecisionMS > nowMS || admissionPin.ExpiresMS <= nowMS || admissionPin.Scope != taker.witness.Scope || admissionPin.Symbol != taker.target {
		return z, ErrCrossCustodyV1
	}
	raw, admission = bytes.Clone(raw), bytes.Clone(admission)
	atoms, e := CalculateCrossFullOpeningV1(raw, admission, taker.witnessRaw, maker.witnessRaw, taker.book, taker.pin, maker.pin, admissionPin, pin)
	if e != nil {
		return z, e
	}
	var p CrossFullOpenPlanV1
	var a CrossMatchAdmissionV1
	if !rnDecodeV1(raw, &p, 16384) || !rnDecodeV1(admission, &a, 16384) || a.ExpiresMS <= nowMS {
		return z, ErrCrossCustodyV1
	}
	return CrossNativePreparedTradeV6{kind: "MATCH_FULL_OPEN", action: p.ActionRef, effect: p.EffectID, planSHA: pin.OriginalSHA256, before: []CrossNativeTradeCurrentV6{taker, maker}, admission: a, openPlan: p, openAtoms: atoms, valid: true}, nil
}
func PrepareCrossNativeCloseV6(long, short CrossNativeTradeCurrentV6, raw []byte, pin CrossPairedClosePinV1, nowMS int64) (CrossNativePreparedTradeV6, error) {
	var z CrossNativePreparedTradeV6
	if !crossTradeCurrentPairV6(long, short, nowMS) || len(raw) == 0 || len(raw) > 16384 || pin.DecisionMS > nowMS || pin.ExpiresMS <= nowMS {
		return z, ErrCrossCustodyV1
	}
	raw = bytes.Clone(raw)
	atoms, e := CalculateCrossPairedCloseV1(raw, long.witnessRaw, short.witnessRaw, long.pin, short.pin, pin)
	if e != nil {
		return z, e
	}
	var p CrossPairedClosePlanV1
	if !rnDecodeV1(raw, &p, 16384) || p.ExpiresMS <= nowMS || p.Symbol != long.target {
		return z, ErrCrossCustodyV1
	}
	return CrossNativePreparedTradeV6{kind: p.Kind, action: p.ActionRef, effect: p.EffectID, planSHA: pin.OriginalPlanSHA256, before: []CrossNativeTradeCurrentV6{long, short}, closePlan: p, closeAtoms: atoms, valid: true}, nil
}
func (v CrossNativePreparedTradeV6) PlanIdentity() (kind, action, effect, planSHA string, ok bool) {
	return v.kind, v.action, v.effect, v.planSHA, v.valid
}

// Native trade read_atomic_cross_trade_v1_original is NOT the existing
// reserve/cancel read: both rosters are actual ordered account arrays.
// The expected digests and same-XID proof must be independently authenticated.
type CrossNativeTradeOriginalReadV6 struct{ OriginalBytes, BeforeRosters, AfterRosters, BeforeHeads, AfterHeads []byte }
type CrossNativeTradeOriginalPinV6 struct {
	OriginalSHA256, BeforeRostersSHA256, AfterRostersSHA256, BeforeHeadsSHA256, AfterHeadsSHA256, SameXIDProofSHA256, NativeTxID string
	// Ordinary paired close must separately authenticate actual clearing
	// source head, not infer funding from owner rosters.
	ClearingAfterSHA256 string
}
type crossTradeOriginalEnvelopeV6 struct {
	Version            int             `json:"version"`
	Lane               string          `json:"lane"`
	Kind               string          `json:"kind"`
	ActionRef          string          `json:"actionRef"`
	EffectID           string          `json:"effectId"`
	ReleaseRef         string          `json:"releaseRef"`
	ReleaseEpoch       int64           `json:"releaseEpoch"`
	Symbol             string          `json:"symbol"`
	PlanSHA256         string          `json:"planSha256"`
	NativeTxID         string          `json:"nativeTxID"`
	ActualResult       json.RawMessage `json:"actualResult"`
	BeforeRosterSHA256 string          `json:"beforeRosterSha256"`
	AfterRosterSHA256  string          `json:"afterRosterSha256"`
	BeforeHeadsSHA256  string          `json:"beforeHeadsSha256"`
}
type crossTradeAdmissionActualV6 struct {
	OrderID         string `json:"orderId"`
	AdmissionSHA256 string `json:"admissionSha256"`
	Nonce           string `json:"nonce"`
	FIFOSequence    int64  `json:"fifoSequence"`
	OwnerID         string `json:"ownerId"`
	Kind            string `json:"kind"`
	TIF             string `json:"tif"`
	LimitRaw        int64  `json:"limitRaw"`
	CeilingRaw      int64  `json:"ceilingRaw"`
	PostOnly        bool   `json:"postOnly"`
}

func decodeCrossTradeAdmissionActualV6(raw []byte, a CrossMatchAdmissionV1, sha string) (crossTradeAdmissionActualV6, bool) {
	var r crossTradeAdmissionActualV6
	ok := ownerModeReadObjectV3(raw, &r, "orderId", "admissionSha256", "nonce", "fifoSequence", "ownerId", "kind", "tif", "limitRaw", "ceilingRaw", "postOnly") && r.OrderID == a.OrderID && r.AdmissionSHA256 == sha && r.Nonce == a.AdmissionNonce && r.FIFOSequence == a.ExpectedBookSequence+1 && r.OwnerID == a.Scope.OwnerID && r.Kind == a.OrderType && r.TIF == a.TimeInForce && r.LimitRaw == a.LimitRaw && r.CeilingRaw == a.CeilingRaw && r.PostOnly == a.PostOnly
	return r, ok
}

// Native logical rows are flat JSONB objects; compare exact field values
// independent of JSONB field ordering, not a re-created economic order.
func crossTradeBookRowsV6(v CrossNativeTradeCurrentV6) (map[string]map[string]json.RawMessage, bool) {
	var book CrossTradeBookV1
	if !rnDecodeV1(v.book, &book, 524288) || book.Orders == nil || len(book.Orders) > 512 {
		return nil, false
	}
	out := map[string]map[string]json.RawMessage{}
	for _, raw := range book.Orders {
		var row map[string]json.RawMessage
		var id string
		if !rnDecodeV1(raw, &row, 16384) || json.Unmarshal(row["orderId"], &id) != nil || !ownerModeIDsV3(id) || out[id] != nil {
			return nil, false
		}
		out[id] = row
	}
	return out, true
}
func crossTradeRawFieldsEqualV6(a, b map[string]json.RawMessage) bool {
	if len(a) != len(b) {
		return false
	}
	for k, x := range a {
		y, ok := b[k]
		if !ok || !bytes.Equal(bytes.TrimSpace(x), bytes.TrimSpace(y)) {
			return false
		}
	}
	return true
}
func crossTradeExactBookDeltaV6(before, after CrossNativeTradeCurrentV6, p CrossNativePreparedTradeV6) bool {
	if p.kind == "WHOLE_PAIRED_CLOSE" || p.kind == "PARTIAL_PAIRED_CLOSE" {
		return bytes.Equal(before.book, after.book)
	}
	b, ok := crossTradeBookRowsV6(before)
	a, good := crossTradeBookRowsV6(after)
	if !ok || !good {
		return false
	}
	if p.kind == "ADMIT_GTC" {
		id := p.admission.OrderID
		old, had := b[id]
		next, has := a[id]
		var kind1, kind2 string
		if !had || !has || json.Unmarshal(old["kind"], &kind1) != nil || json.Unmarshal(next["kind"], &kind2) != nil || kind1 != "CROSS_RESERVED_ONLY" || kind2 != "CROSS_MATCHABLE" {
			return false
		}
		for k, x := range old {
			if k == "kind" {
				continue
			}
			y, ok := next[k]
			if !ok || !bytes.Equal(bytes.TrimSpace(x), bytes.TrimSpace(y)) {
				return false
			}
		}
		delete(b, id)
		delete(a, id)
	} else if p.kind == "MATCH_FULL_OPEN" {
		for _, id := range []string{p.openPlan.MakerOrderID, p.openPlan.TakerOrderID} {
			if _, ok := b[id]; !ok {
				return false
			}
			if _, ok := a[id]; ok {
				return false
			}
			delete(b, id)
		}
	} else {
		return false
	}
	if len(a) != len(b) {
		return false
	}
	for id, row := range b {
		if !crossTradeRawFieldsEqualV6(row, a[id]) {
			return false
		}
	}
	return true
}
func crossTradeBookHasOrderV6(v CrossNativeTradeCurrentV6, id string) bool {
	var b CrossTradeBookV1
	if !rnDecodeV1(v.book, &b, 524288) {
		return true
	}
	for _, x := range b.Orders {
		var k struct {
			OrderID string `json:"orderId"`
		}
		if json.Unmarshal(x, &k) != nil || k.OrderID == id {
			return true
		}
	}
	return false
}
func crossTradeBeforeAfterV6(b, a CrossNativeTradeCurrentV6, kind string) bool {
	if b.witness.Scope != a.witness.Scope || b.target != a.target || len(b.witness.Sources) != 9 || len(a.witness.Sources) != 9 {
		return false
	}
	for j, x := range b.witness.Sources {
		y := a.witness.Sources[j]
		delta := int64(0)
		if x.Symbol == b.target && (kind == "ADMIT_GTC" || kind == "MATCH_FULL_OPEN") {
			delta = 1
		}
		if x.Symbol != y.Symbol || x.WriterID != y.WriterID || x.WriterGeneration != y.WriterGeneration || x.LeaseSHA256 != y.LeaseSHA256 || x.SourceSequence == math.MaxInt64 || y.SourceSequence != x.SourceSequence+1 || x.SourceSHA256 == y.SourceSHA256 || delta == 1 && x.BookSequence == math.MaxInt64 || y.BookSequence != x.BookSequence+delta || (delta == 0) != (x.BookSHA256 == y.BookSHA256) {
			return false
		}
	}
	return true
}
func crossTradeNativeRostersV6(raw, heads []byte, cs []CrossNativeTradeCurrentV6, nowMS int64) bool {
	var rows []json.RawMessage
	if !rnDecodeV1(raw, &rows, 8<<20) || len(rows) != len(cs) {
		return false
	}
	for j, v := range cs {
		if !v.fresh(nowMS) {
			return false
		}
		if _, e := VerifyCrossNativeCurrentReadbackV6(CrossNativeReadbackV6{RosterBytes: rows[j], HeadBytes: heads}, v.witnessRaw, v.pin, v.target, CrossNativeReservePurposeV6, nowMS); e != nil {
			return false
		}
	}
	return true
}

type CrossNativeVerifiedTradeOriginalV6 struct {
	original     []byte
	kind, action string
}

func (v CrossNativeVerifiedTradeOriginalV6) Original() ([]byte, bool) {
	if len(v.original) == 0 {
		return nil, false
	}
	return bytes.Clone(v.original), true
}
func VerifyCrossNativeTradeOriginalV6(p CrossNativePreparedTradeV6, raw CrossNativeTradeOriginalReadV6, after []CrossNativeTradeCurrentV6, pin CrossNativeTradeOriginalPinV6, nowMS int64) (CrossNativeVerifiedTradeOriginalV6, error) {
	var z CrossNativeVerifiedTradeOriginalV6
	fail := ErrCrossCustodyV1
	if !p.valid || len(p.before) < 1 || len(p.before) > 2 || len(after) != len(p.before) || len(raw.OriginalBytes) == 0 || len(raw.OriginalBytes) > 131072 || len(raw.BeforeRosters) == 0 || len(raw.BeforeRosters) > 8<<20 || len(raw.AfterRosters) == 0 || len(raw.AfterRosters) > 8<<20 || len(raw.BeforeHeads) == 0 || len(raw.BeforeHeads) > 65536 || len(raw.AfterHeads) == 0 || len(raw.AfterHeads) > 65536 || !ownerModeDigestsV3(pin.OriginalSHA256, pin.BeforeRostersSHA256, pin.AfterRostersSHA256, pin.BeforeHeadsSHA256, pin.AfterHeadsSHA256, pin.SameXIDProofSHA256) {
		return z, fail
	}
	raw = CrossNativeTradeOriginalReadV6{bytes.Clone(raw.OriginalBytes), bytes.Clone(raw.BeforeRosters), bytes.Clone(raw.AfterRosters), bytes.Clone(raw.BeforeHeads), bytes.Clone(raw.AfterHeads)}
	if ownerModeDigestV3(raw.OriginalBytes) != pin.OriginalSHA256 || ownerModeDigestV3(raw.BeforeRosters) != pin.BeforeRostersSHA256 || ownerModeDigestV3(raw.AfterRosters) != pin.AfterRostersSHA256 || ownerModeDigestV3(raw.BeforeHeads) != pin.BeforeHeadsSHA256 || ownerModeDigestV3(raw.AfterHeads) != pin.AfterHeadsSHA256 {
		return z, fail
	}
	x, e := strconv.ParseUint(pin.NativeTxID, 10, 64)
	if e != nil || x == 0 || strconv.FormatUint(x, 10) != pin.NativeTxID {
		return z, fail
	}
	b, a := append([]CrossNativeTradeCurrentV6{}, p.before...), append([]CrossNativeTradeCurrentV6{}, after...)
	sort.Slice(b, func(i, j int) bool { return b[i].witness.Scope.OwnerID < b[j].witness.Scope.OwnerID })
	sort.Slice(a, func(i, j int) bool { return a[i].witness.Scope.OwnerID < a[j].witness.Scope.OwnerID })
	if len(b) == 2 && (b[0].witness.Scope.OwnerID == b[1].witness.Scope.OwnerID || !crossTradeCurrentPairV6(b[0], b[1], nowMS) || !crossTradeCurrentPairV6(a[0], a[1], nowMS)) {
		return z, fail
	}
	for j := range b {
		if !crossTradeBeforeAfterV6(b[j], a[j], p.kind) {
			return z, fail
		}
	}
	if !crossTradeExactBookDeltaV6(b[0], a[0], p) || !crossTradeNativeRostersV6(raw.BeforeRosters, raw.BeforeHeads, b, nowMS) || !crossTradeNativeRostersV6(raw.AfterRosters, raw.AfterHeads, a, nowMS) {
		return z, fail
	}
	var r crossTradeOriginalEnvelopeV6
	scope := b[0].witness.Scope
	if !ownerModeReadObjectV3(raw.OriginalBytes, &r, "version", "lane", "kind", "actionRef", "effectId", "releaseRef", "releaseEpoch", "symbol", "planSha256", "nativeTxID", "actualResult", "beforeRosterSha256", "afterRosterSha256", "beforeHeadsSha256") || r.Version != 6 || r.Lane != "STOCK_CROSS_V1" || r.Kind != p.kind || r.ActionRef != p.action || r.EffectID != p.effect || r.PlanSHA256 != p.planSHA || r.ReleaseRef != scope.ReleaseRef || r.ReleaseEpoch != scope.ReleaseEpoch || r.Symbol != b[0].target || r.NativeTxID != pin.NativeTxID || r.BeforeRosterSHA256 != pin.BeforeRostersSHA256 || r.AfterRosterSHA256 != pin.AfterRostersSHA256 || r.BeforeHeadsSHA256 != pin.BeforeHeadsSHA256 {
		return z, fail
	}
	switch p.kind {
	case "ADMIT_GTC":
		ad, ok := decodeCrossTradeAdmissionActualV6(r.ActualResult, p.admission, p.planSHA)
		if !ok || len(b) != 1 || a[0].closeOnly || pin.ClearingAfterSHA256 != "" || !bytes.Equal(raw.BeforeRosters, raw.AfterRosters) {
			return z, fail
		}
		found := false
		for _, m := range a[0].rows {
			if m.OrderID == ad.OrderID && m.OwnerID == ad.OwnerID && m.AdmissionAction == p.action && m.AdmissionNonce == ad.Nonce && m.AdmissionSHA256 == pin.OriginalSHA256 && m.FIFOSequence == ad.FIFOSequence && m.LimitRaw == ad.LimitRaw && m.CeilingRaw == ad.CeilingRaw && m.PostOnly == ad.PostOnly && m.CreatedNS == p.admission.CreatedNS {
				found = true
			}
		}
		if !found {
			return z, fail
		}
	case "MATCH_FULL_OPEN":
		if len(b) != 2 || a[0].closeOnly || a[1].closeOnly || pin.ClearingAfterSHA256 != "" || !verifyCrossFullOpenActualV6(p, r, b, a) {
			return z, fail
		}
	case "WHOLE_PAIRED_CLOSE", "PARTIAL_PAIRED_CLOSE":
		if len(b) != 2 || !ownerModeDigestsV3(pin.ClearingAfterSHA256) || !verifyCrossCloseActualV6(p, r, b, a, pin.ClearingAfterSHA256) {
			return z, fail
		}
	default:
		return z, fail
	}
	return CrossNativeVerifiedTradeOriginalV6{bytes.Clone(raw.OriginalBytes), p.kind, p.action}, nil
}
func crossTradeOwnerV6(b, a []CrossNativeTradeCurrentV6, owner string) (CrossNativeTradeCurrentV6, CrossNativeTradeCurrentV6, bool) {
	for j, x := range b {
		if x.witness.Scope.OwnerID == owner && a[j].witness.Scope.OwnerID == owner {
			return x, a[j], true
		}
	}
	return CrossNativeTradeCurrentV6{}, CrossNativeTradeCurrentV6{}, false
}
func crossTradeActualCustodyV6(b, a CrossCustodyWitnessV1, br, ar int64, bsha, asha, bt, at, bh, ah string) bool {
	return b.Revision == br && a.Revision == ar && br < math.MaxInt64 && ar == br+1 && b.CustodySHA256 == bsha && a.CustodySHA256 == asha && bsha != asha && b.TotalRaw == bt && a.TotalRaw == at && b.HeldRaw == bh && a.HeldRaw == ah && reflect.DeepEqual(b.FundingHolds, a.FundingHolds)
}

// The native Cross receipt stores entryNotionalRaw as exact decimal
// text, unlike the stock native Book/source numeric field. Keep that
// distinction private to this receipt decoder, never widen the old parser.
func crossTradeReceiptObjectV6(raw []byte, out any, keys ...string) bool {
	var fields map[string]json.RawMessage
	if !rnDecodeV1(raw, &fields, 32768) || len(fields) != len(keys) {
		return false
	}
	for _, k := range keys {
		v, ok := fields[k]
		if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return false
		}
	}
	return rnDecodeV1(raw, out, 32768)
}

type crossTradeOpenLegActualV6 struct {
	ActionRef              string `json:"actionRef"`
	Role                   string `json:"role"`
	OwnerID                string `json:"ownerId"`
	OrderID                string `json:"orderId"`
	LotID                  string `json:"lotId"`
	QtyRaw                 int64  `json:"qtyRaw"`
	PriceRaw               int64  `json:"priceRaw"`
	EntryNotionalRaw       string `json:"entryNotionalRaw"`
	RiskRaw                int64  `json:"riskRaw"`
	PositionFeeRaw         int64  `json:"positionFeeRaw"`
	OriginalRiskRaw        int64  `json:"originalRiskRaw"`
	OriginalPositionFeeRaw int64  `json:"originalPositionFeeRaw"`
	ReleasedExcessRaw      string `json:"releasedExcessRaw"`
	FeeRaw                 string `json:"feeRaw"`
	CustodyBeforeSHA256    string `json:"custodyBeforeSHA256"`
	CustodyAfterSHA256     string `json:"custodyAfterSHA256"`
	BeforeRevision         int64  `json:"beforeRevision"`
	AfterRevision          int64  `json:"afterRevision"`
	BeforeTotalRaw         string `json:"beforeTotalRaw"`
	AfterTotalRaw          string `json:"afterTotalRaw"`
	BeforeHeldRaw          string `json:"beforeHeldRaw"`
	AfterHeldRaw           string `json:"afterHeldRaw"`
	NativeTxID             string `json:"nativeTxID"`
}

func verifyCrossFullOpenActualV6(p CrossNativePreparedTradeV6, r crossTradeOriginalEnvelopeV6, b, a []CrossNativeTradeCurrentV6) bool {
	var x struct {
		Kind      string          `json:"kind"`
		QtyRaw    int64           `json:"qtyRaw"`
		PriceRaw  int64           `json:"priceRaw"`
		Maker     json.RawMessage `json:"maker"`
		Taker     json.RawMessage `json:"taker"`
		Admission json.RawMessage `json:"actualTakerAdmission"`
	}
	o := p.openPlan
	if !ownerModeReadObjectV3(r.ActualResult, &x, "kind", "qtyRaw", "priceRaw", "maker", "taker", "actualTakerAdmission") || x.Kind != p.kind || x.QtyRaw != o.QuantityRaw || x.PriceRaw != o.ExecutionPriceRaw {
		return false
	}
	if _, ok := decodeCrossTradeAdmissionActualV6(x.Admission, p.admission, o.TakerAdmissionSHA256); !ok {
		return false
	}
	verify := func(raw []byte, role string, w CrossFullOpenLegV1) bool {
		var l crossTradeOpenLegActualV6
		if !crossTradeReceiptObjectV6(raw, &l, "actionRef", "role", "ownerId", "orderId", "lotId", "qtyRaw", "priceRaw", "entryNotionalRaw", "riskRaw", "positionFeeRaw", "originalRiskRaw", "originalPositionFeeRaw", "releasedExcessRaw", "feeRaw", "custodyBeforeSHA256", "custodyAfterSHA256", "beforeRevision", "afterRevision", "beforeTotalRaw", "afterTotalRaw", "beforeHeldRaw", "afterHeldRaw", "nativeTxID") || l.ActionRef != p.action || l.Role != role || l.OwnerID != w.OwnerID || l.OrderID != w.OrderID || l.NativeTxID != r.NativeTxID || l.LotID != "cross-lot-v6-"+ownerModeDigestV3([]byte("BITDX_CROSS_V6_OPEN_LOT_V1\n"+p.effect+"\n"+role)) || l.QtyRaw != o.QuantityRaw || l.PriceRaw != o.ExecutionPriceRaw || l.EntryNotionalRaw != w.ExecutedNotionalRaw || l.RiskRaw != w.ActualRiskRaw || l.PositionFeeRaw != w.ActualPositionFeeRaw || l.OriginalRiskRaw != w.OldRiskRaw || l.OriginalPositionFeeRaw != w.OldPositionFeeRaw || l.ReleasedExcessRaw != strconv.FormatInt(w.ReleasedExcessRaw, 10) || l.FeeRaw != "0" || l.BeforeRevision != w.BeforeCustodyRevision || l.AfterRevision != w.AfterCustodyRevision || l.AfterTotalRaw != w.AfterTotalRaw || l.AfterHeldRaw != w.AfterHeldRaw {
			return false
		}
		before, after, ok := crossTradeOwnerV6(b, a, w.OwnerID)
		if !ok || !crossTradeActualCustodyV6(before.witness, after.witness, l.BeforeRevision, l.AfterRevision, l.CustodyBeforeSHA256, l.CustodyAfterSHA256, l.BeforeTotalRaw, l.AfterTotalRaw, l.BeforeHeldRaw, l.AfterHeldRaw) || crossTradeBookHasOrderV6(after, l.OrderID) {
			return false
		}
		var order CrossOrderHoldV1
		oldOrders := []CrossOrderHoldV1{}
		for _, z := range before.witness.Orders {
			if z.OrderID == l.OrderID {
				order = z
			} else {
				oldOrders = append(oldOrders, z)
			}
		}
		if order.OrderID == "" || !reflect.DeepEqual(oldOrders, after.witness.Orders) {
			return false
		}
		oldLots := []CrossLotHoldV1{}
		found := false
		for _, z := range after.witness.Lots {
			if z.LotID == l.LotID {
				found = z.OriginOrderID == l.OrderID && z.Symbol == before.target && z.Side == order.Side && z.Mode == "CROSS" && z.PolicyRef == order.PolicyRef && z.PolicySHA256 == order.PolicySHA256 && z.Version == 1 && z.QtyRaw == l.QtyRaw && z.EntryNotionalRaw == l.EntryNotionalRaw && z.RiskRaw == l.RiskRaw && z.PositionFeeRaw == l.PositionFeeRaw
			} else {
				oldLots = append(oldLots, z)
			}
		}
		return found && reflect.DeepEqual(oldLots, before.witness.Lots)
	}
	return verify(x.Maker, "MAKER", p.openAtoms.Maker) && verify(x.Taker, "TAKER", p.openAtoms.Taker)
}

type crossTradeCloseLegActualV6 struct {
	ActionRef              string `json:"actionRef"`
	Role                   string `json:"role"`
	OwnerID                string `json:"ownerId"`
	LotID                  string `json:"lotId"`
	QtyRaw                 int64  `json:"qtyRaw"`
	PriceRaw               int64  `json:"priceRaw"`
	EntryReleasedRaw       string `json:"entryReleasedRaw"`
	RiskReleasedRaw        int64  `json:"riskReleasedRaw"`
	PositionFeeReleasedRaw int64  `json:"positionFeeReleasedRaw"`
	RealizedPnLRaw         string `json:"realizedPnLRaw"`
	FeeRaw                 string `json:"feeRaw"`
	LotVersionBefore       int64  `json:"lotVersionBefore"`
	LotVersionAfter        int64  `json:"lotVersionAfter"`
	AfterQtyRaw            int64  `json:"afterQtyRaw"`
	AfterEntryRaw          string `json:"afterEntryRaw"`
	AfterRiskRaw           int64  `json:"afterRiskRaw"`
	AfterPositionFeeRaw    int64  `json:"afterPositionFeeRaw"`
	CustodyBeforeSHA256    string `json:"custodyBeforeSHA256"`
	CustodyAfterSHA256     string `json:"custodyAfterSHA256"`
	BeforeRevision         int64  `json:"beforeRevision"`
	AfterRevision          int64  `json:"afterRevision"`
	BeforeTotalRaw         string `json:"beforeTotalRaw"`
	AfterTotalRaw          string `json:"afterTotalRaw"`
	BeforeHeldRaw          string `json:"beforeHeldRaw"`
	AfterHeldRaw           string `json:"afterHeldRaw"`
	NativeTxID             string `json:"nativeTxID"`
}

func verifyCrossCloseActualV6(p CrossNativePreparedTradeV6, r crossTradeOriginalEnvelopeV6, b, a []CrossNativeTradeCurrentV6, clearingAfter string) bool {
	var x struct {
		Kind                       string          `json:"kind"`
		QtyRaw                     int64           `json:"qtyRaw"`
		PriceRaw                   int64           `json:"priceRaw"`
		Long                       json.RawMessage `json:"long"`
		Short                      json.RawMessage `json:"short"`
		OrdinaryTimingNetRaw       string          `json:"ordinaryTimingNetRaw"`
		ClearingBeforeSHA256       string          `json:"clearingBeforeSHA256"`
		ClearingAfterSHA256        string          `json:"clearingAfterSHA256"`
		ClearingBeforeVersion      int64           `json:"clearingBeforeVersion"`
		ClearingAfterVersion       int64           `json:"clearingAfterVersion"`
		ClearingPrincipalBeforeRaw string          `json:"clearingPrincipalBeforeRaw"`
		ClearingPrincipalAfterRaw  string          `json:"clearingPrincipalAfterRaw"`
		ClearingSurplusBeforeRaw   string          `json:"clearingSurplusBeforeRaw"`
		ClearingSurplusAfterRaw    string          `json:"clearingSurplusAfterRaw"`
	}
	o, w := p.closePlan, p.closeAtoms
	if !ownerModeReadObjectV3(r.ActualResult, &x, "kind", "qtyRaw", "priceRaw", "long", "short", "ordinaryTimingNetRaw", "clearingBeforeSHA256", "clearingAfterSHA256", "clearingBeforeVersion", "clearingAfterVersion", "clearingPrincipalBeforeRaw", "clearingPrincipalAfterRaw", "clearingSurplusBeforeRaw", "clearingSurplusAfterRaw") || x.Kind != p.kind || x.QtyRaw != o.QuantityRaw || x.PriceRaw != o.ExecutionPriceRaw || x.OrdinaryTimingNetRaw != w.OrdinaryTimingNetRaw || x.ClearingBeforeSHA256 != o.Clearing.CustodySHA256 || x.ClearingAfterSHA256 != clearingAfter || x.ClearingAfterSHA256 == x.ClearingBeforeSHA256 || x.ClearingBeforeVersion != o.Clearing.Version || x.ClearingAfterVersion != w.ClearingAfterVersion || x.ClearingPrincipalBeforeRaw != o.Clearing.PrincipalRaw || x.ClearingPrincipalAfterRaw != w.ClearingPrincipalAfterRaw || x.ClearingSurplusBeforeRaw != o.Clearing.SurplusRaw || x.ClearingSurplusAfterRaw != w.ClearingSurplusAfterRaw {
		return false
	}
	verify := func(raw []byte, role string, w CrossPairedCloseLegV1) bool {
		var l crossTradeCloseLegActualV6
		if !ownerModeReadObjectV3(raw, &l, "actionRef", "role", "ownerId", "lotId", "qtyRaw", "priceRaw", "entryReleasedRaw", "riskReleasedRaw", "positionFeeReleasedRaw", "realizedPnLRaw", "feeRaw", "lotVersionBefore", "lotVersionAfter", "afterQtyRaw", "afterEntryRaw", "afterRiskRaw", "afterPositionFeeRaw", "custodyBeforeSHA256", "custodyAfterSHA256", "beforeRevision", "afterRevision", "beforeTotalRaw", "afterTotalRaw", "beforeHeldRaw", "afterHeldRaw", "nativeTxID") || l.ActionRef != p.action || l.Role != role || l.OwnerID != w.OwnerID || l.LotID != w.LotID || l.NativeTxID != r.NativeTxID || l.QtyRaw != w.QuantityRaw || l.PriceRaw != o.ExecutionPriceRaw || l.EntryReleasedRaw != w.EntryReleasedRaw || l.RiskReleasedRaw != w.RiskReleasedRaw || l.PositionFeeReleasedRaw != w.PositionFeeReleasedRaw || l.RealizedPnLRaw != w.RealizedPnLRaw || l.FeeRaw != "0" || l.LotVersionBefore != w.BeforeLotVersion || l.LotVersionAfter != w.AfterLotVersion || l.AfterQtyRaw != w.AfterQtyRaw || l.AfterEntryRaw != w.AfterEntryRaw || l.AfterRiskRaw != w.AfterRiskRaw || l.AfterPositionFeeRaw != w.AfterPositionFeeRaw || l.BeforeRevision != w.BeforeCustodyVersion || l.AfterRevision != w.AfterCustodyVersion || l.AfterTotalRaw != w.AfterTotalRaw || l.AfterHeldRaw != w.AfterHeldRaw {
			return false
		}
		before, after, ok := crossTradeOwnerV6(b, a, w.OwnerID)
		if !ok || !crossTradeActualCustodyV6(before.witness, after.witness, l.BeforeRevision, l.AfterRevision, l.CustodyBeforeSHA256, l.CustodyAfterSHA256, l.BeforeTotalRaw, l.AfterTotalRaw, l.BeforeHeldRaw, l.AfterHeldRaw) || !reflect.DeepEqual(before.witness.Orders, after.witness.Orders) {
			return false
		}
		oldLots, newLots := []CrossLotHoldV1{}, []CrossLotHoldV1{}
		var old CrossLotHoldV1
		for _, z := range before.witness.Lots {
			if z.LotID == l.LotID {
				old = z
			} else {
				oldLots = append(oldLots, z)
			}
		}
		found := false
		for _, z := range after.witness.Lots {
			if z.LotID == l.LotID {
				if l.AfterQtyRaw == 0 || z.OriginOrderID != old.OriginOrderID || z.Symbol != old.Symbol || z.Side != old.Side || z.Mode != old.Mode || z.PolicyRef != old.PolicyRef || z.PolicySHA256 != old.PolicySHA256 || z.Version != l.LotVersionAfter || z.QtyRaw != l.AfterQtyRaw || z.EntryNotionalRaw != l.AfterEntryRaw || z.RiskRaw != l.AfterRiskRaw || z.PositionFeeRaw != l.AfterPositionFeeRaw {
					return false
				}
				found = true
			} else {
				newLots = append(newLots, z)
			}
		}
		return old.LotID != "" && found == (l.AfterQtyRaw > 0) && reflect.DeepEqual(oldLots, newLots)
	}
	return verify(x.Long, "LONG", w.Long) && verify(x.Short, "SHORT", w.Short)
}
