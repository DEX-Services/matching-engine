package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"sort"
)

// Separate exact native Book version. Never accepted by the old V3 Book
// decoder or returned as a native ordinary OPEN row.
const StockConditionalCombinedBookTypeV1 = "STOCK_CONDITIONAL_COMBINED_BOOK_V1"

type StockConditionalBookRowV1 struct {
	Kind         string `json:"kind"`
	ID           string `json:"id"`
	OwnerID      string `json:"ownerId"`
	Side         string `json:"side"`
	PriceRaw     int64  `json:"priceRaw"`
	RemainingRaw int64  `json:"remainingRaw"`
	CreatedNS    int64  `json:"createdNS"`
	OrderVersion int64  `json:"orderVersion"`
	GroupRef     string `json:"groupRef"`
	LotID        string `json:"lotId"`
	LotVersion   int64  `json:"lotVersion"`
	RiskReducing bool   `json:"riskReducing"`
}

type stockConditionalBookImageV1 struct {
	Version             int               `json:"version"`
	Type                string            `json:"type"`
	ReleaseRef          string            `json:"releaseRef"`
	ReleaseEpoch        int64             `json:"releaseEpoch"`
	Symbol              string            `json:"symbol"`
	WriterID            string            `json:"writerId"`
	WriterGeneration    int64             `json:"writerGeneration"`
	BaseSourceSequence  int64             `json:"baseSourceSequence"`
	BaseBookSequence    int64             `json:"baseBookSequence"`
	BaseSourceSHA256    string            `json:"baseSourceSha256"`
	BaseBookSHA256      string            `json:"baseBookSha256"`
	ConditionalSequence int64             `json:"conditionalSequence"`
	Orders              []json.RawMessage `json:"orders"`
}

// This private comparison helper does not verify an independent combined
// checkpoint signature, original group signatures or native authority.
// Its caller must supply the already independently authenticated exact raw
// combined digest/sequence/current horizon and complete native protective
// order roster freshly verified from that same immutable checkpoint.
// No configuration/provider or signature domain is inferred here.
type stockConditionalBookComparisonPinV1 struct {
	Head                ConditionalProtectionHeadV1
	ConditionalSequence int64
	CombinedBookSHA256  string
	ExpiresUnix         int64
}

func stockConditionalRowGoodV1(r StockConditionalBookRowV1) bool {
	if !ownerModeIDsV3(r.ID, r.OwnerID) || !ownerModeSideV3(r.Side) ||
		r.PriceRaw <= 0 || r.RemainingRaw <= 0 || r.CreatedNS <= 0 || r.OrderVersion <= 0 {
		return false
	}
	switch r.Kind {
	case "ORDINARY_OPEN":
		return !r.RiskReducing && r.GroupRef == "" && r.LotID == "" && r.LotVersion == 0
	case "REDUCE_ONLY_PROTECTION":
		return r.RiskReducing && ownerModeIDsV3(r.GroupRef, r.LotID) && r.LotVersion > 0
	default:
		return false
	}
}

func stockConditionalFIFOOrderV1(a, b StockConditionalBookRowV1) bool {
	if a.CreatedNS != b.CreatedNS {
		return a.CreatedNS < b.CreatedNS
	}
	return a.ID < b.ID
}

// Verify exact complete combined projection, retaining V3's independently
// checked opaque prestate and matching all old ordinary rows one-for-one.
// Never make a TP eligible from a zero-held ordinary row. The expected
// protection roster is separately authenticated, not parsed from the
// combined Book being checked. No signature/settlement authority returned.
func compareStockConditionalBookV1(v NativePlanVerifiedPrestateV1, raw []byte, pin stockConditionalBookComparisonPinV1, expectedProtection []StockConditionalBookRowV1, now int64) ([]StockConditionalBookRowV1, bool) {
	if !conditionalStockCurrentV1(v, now) || pin.Head != conditionalHeadV1(v) || pin.ConditionalSequence < 1 ||
		pin.ExpiresUnix <= now || pin.ExpiresUnix > min(v.pin.ExpiresUnix, v.checkpoint.ExpiresUnix) ||
		!ownerModeDigestsV3(pin.CombinedBookSHA256) || len(raw) == 0 || len(raw) > 524288 ||
		len(v.currentRows) > 512 || len(expectedProtection) > 512-len(v.currentRows) || expectedProtection == nil {
		return nil, false
	}
	raw = bytes.Clone(raw)
	expectedProtection = append([]StockConditionalBookRowV1{}, expectedProtection...)
	if ownerModeDigestV3(raw) != pin.CombinedBookSHA256 {
		return nil, false
	}
	var d stockConditionalBookImageV1
	if !ownerModeReadObjectV3(raw, &d, "version", "type", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "baseSourceSequence", "baseBookSequence", "baseSourceSha256", "baseBookSha256", "conditionalSequence", "orders") ||
		d.Version != 1 || d.Type != StockConditionalCombinedBookTypeV1 ||
		d.ReleaseRef != pin.Head.ReleaseRef || d.ReleaseEpoch != pin.Head.ReleaseEpoch || d.Symbol != pin.Head.Symbol ||
		d.WriterID != pin.Head.WriterID || d.WriterGeneration != pin.Head.WriterGeneration || d.BaseSourceSequence != pin.Head.SourceSequence ||
		d.BaseBookSequence != pin.Head.BookSequence || d.BaseSourceSHA256 != pin.Head.SourceSHA256 || d.BaseBookSHA256 != pin.Head.BookSHA256 ||
		d.ConditionalSequence != pin.ConditionalSequence || d.Orders == nil || len(d.Orders) != len(v.currentRows)+len(expectedProtection) {
		return nil, false
	}
	want := make([]StockConditionalBookRowV1, 0, len(d.Orders))
	for _, r := range v.currentRows {
		want = append(want, StockConditionalBookRowV1{
			Kind: "ORDINARY_OPEN", ID: r.ID, OwnerID: r.Account, Side: r.Side, PriceRaw: r.PriceRaw,
			RemainingRaw: r.RemainingRaw, CreatedNS: r.CreatedNS, OrderVersion: r.Version,
		})
	}
	groups, lots := map[string]bool{}, map[string]bool{}
	for _, r := range expectedProtection {
		l, ok := v.lots[r.LotID]
		if r.Kind != "REDUCE_ONLY_PROTECTION" || !stockConditionalRowGoodV1(r) || groups[r.GroupRef] || lots[r.LotID] ||
			!ok || l.ID != r.LotID || l.Account != r.OwnerID || l.Version != r.LotVersion || l.QtyRaw < r.RemainingRaw ||
			!ownerModeSideV3(l.Side) || l.Side == r.Side {
			return nil, false
		}
		groups[r.GroupRef], lots[r.LotID] = true, true
		want = append(want, r)
	}
	sort.Slice(want, func(a, b int) bool { return stockConditionalFIFOOrderV1(want[a], want[b]) })
	seen := map[string]bool{}
	for j, original := range d.Orders {
		var r StockConditionalBookRowV1
		if !ownerModeReadObjectV3(original, &r, "kind", "id", "ownerId", "side", "priceRaw", "remainingRaw", "createdNS", "orderVersion", "groupRef", "lotId", "lotVersion", "riskReducing") ||
			!stockConditionalRowGoodV1(r) || seen[r.ID] || r != want[j] {
			return nil, false
		}
		seen[r.ID] = true
	}
	return want, true
}

// Select absolute first marketable opposite row by existing price/FIFO
// (price then CreatedNS then ID). Ordinary (or other protective) first
// blocks this requested TP; never skip. Proposal only, actual native
// paired close+current approval and same-XID receipt still mandatory.
func firstCombinedTPV1(rows []StockConditionalBookRowV1, tpID, takerID, takerSide string, takerLimit, requestedQty int64) (StockConditionalBookRowV1, int64, bool) {
	var z StockConditionalBookRowV1
	if len(rows) == 0 || len(rows) > 512 || !ownerModeIDsV3(tpID, takerID) || !ownerModeSideV3(takerSide) || takerLimit <= 0 || requestedQty <= 0 {
		return z, 0, false
	}
	var first StockConditionalBookRowV1
	seen := map[string]bool{}
	for _, r := range rows {
		if !stockConditionalRowGoodV1(r) || seen[r.ID] {
			return z, 0, false
		}
		seen[r.ID] = true
		if r.Side == takerSide || takerSide == "LONG" && r.PriceRaw > takerLimit || takerSide == "SHORT" && r.PriceRaw < takerLimit {
			continue
		}
		if first.ID == "" || takerSide == "LONG" && r.PriceRaw < first.PriceRaw || takerSide == "SHORT" && r.PriceRaw > first.PriceRaw ||
			r.PriceRaw == first.PriceRaw && stockConditionalFIFOOrderV1(r, first) {
			first = r
		}
	}
	if first.Kind != "REDUCE_ONLY_PROTECTION" || first.ID != tpID || first.OwnerID == takerID {
		return z, 0, false
	}
	return first, min(first.RemainingRaw, requestedQty), true
}
