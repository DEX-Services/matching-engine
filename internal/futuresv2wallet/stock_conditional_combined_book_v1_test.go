package futuresv2wallet

import (
	"encoding/json"
	"sort"
	"testing"
)

func TestStockConditionalCombinedTPFirstV1(t *testing.T) {
	mk := func(id, owner, side string, price, ts, remain int64, protection bool) StockConditionalBookRowV1 {
		r := StockConditionalBookRowV1{Kind: "ORDINARY_OPEN", ID: id, OwnerID: owner, Side: side, PriceRaw: price, RemainingRaw: remain, CreatedNS: ts, OrderVersion: 1}
		if protection {
			r.Kind = "REDUCE_ONLY_PROTECTION"
			r.GroupRef = "group-" + id
			r.LotID = "lot-" + id
			r.LotVersion = 1
			r.RiskReducing = true
		}
		return r
	}
	tp := mk("tp-a", "maker", "SHORT", 100, 2, 7, true)
	cases := []struct {
		name string
		rows []StockConditionalBookRowV1
		want int64
		ok   bool
	}{
		{"actual first partial", []StockConditionalBookRowV1{tp, mk("old", "other", "SHORT", 101, 1, 9, false)}, 3, true},
		{"ordinary better no skip", []StockConditionalBookRowV1{tp, mk("old", "other", "SHORT", 99, 4, 9, false)}, 0, false},
		{"ordinary older equal no skip", []StockConditionalBookRowV1{tp, mk("old", "other", "SHORT", 100, 1, 9, false)}, 0, false},
		{"ordinary same time id first no skip", []StockConditionalBookRowV1{tp, mk("a-old", "other", "SHORT", 100, 2, 9, false)}, 0, false},
		{"other protective older no skip", []StockConditionalBookRowV1{tp, mk("other-tp", "other", "SHORT", 100, 1, 9, true)}, 0, false},
		{"later ordinary loses FIFO", []StockConditionalBookRowV1{tp, mk("old", "other", "SHORT", 100, 3, 9, false)}, 3, true},
		{"duplicate row refusal", []StockConditionalBookRowV1{tp, tp}, 0, false},
		{"ordinary cannot masquerade", []StockConditionalBookRowV1{mk("tp-a", "maker", "SHORT", 100, 2, 7, false)}, 0, false},
		{"self trade refusal", []StockConditionalBookRowV1{mk("tp-a", "taker", "SHORT", 100, 2, 7, true)}, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, q, ok := firstCombinedTPV1(tc.rows, "tp-a", "taker", "LONG", 102, 3)
			if ok != tc.ok || q != tc.want || ok && r.ID != "tp-a" {
				t.Fatalf("unexpected first, qty, acceptance: %v %d %v", r.ID, q, ok)
			}
		})
	}
	bid := mk("tp-b", "maker", "LONG", 100, 1, 2, true)
	better := mk("higher", "other", "LONG", 101, 4, 9, false)
	if _, _, ok := firstCombinedTPV1([]StockConditionalBookRowV1{bid, better}, "tp-b", "taker", "SHORT", 98, 3); ok {
		t.Fatal("skipped better bid")
	}
	if r, q, ok := firstCombinedTPV1([]StockConditionalBookRowV1{bid}, "tp-b", "taker", "SHORT", 98, 3); !ok || r.ID != "tp-b" || q != 2 {
		t.Fatal("actual remaining maker quantity not exact")
	}
}

func TestStockConditionalCombinedProjectionV1(t *testing.T) {
	f, p, _, _ := protectOpeningV1(t)
	v := protectPrestateV1(t, f.r, f.pin.CurrentCheckpointRef, 110, 115)
	h := conditionalHeadV1(v)
	l, ok := v.lots[p.Fills[0].TradeID+":LONG"]
	if !ok {
		t.Fatal("actual verified synthetic lot missing")
	}
	tp := StockConditionalBookRowV1{Kind: "REDUCE_ONLY_PROTECTION", ID: "native-tp-synthetic", OwnerID: l.Account, Side: "SHORT", PriceRaw: 11000000000, RemainingRaw: l.QtyRaw, CreatedNS: 999, OrderVersion: 1, GroupRef: "native-group-synthetic", LotID: l.ID, LotVersion: l.Version, RiskReducing: true}
	rows := []StockConditionalBookRowV1{tp}
	for _, r := range v.currentRows {
		rows = append(rows, StockConditionalBookRowV1{Kind: "ORDINARY_OPEN", ID: r.ID, OwnerID: r.Account, Side: r.Side, PriceRaw: r.PriceRaw, RemainingRaw: r.RemainingRaw, CreatedNS: r.CreatedNS, OrderVersion: r.Version})
	}
	sort.Slice(rows, func(i, j int) bool { return stockConditionalFIFOOrderV1(rows[i], rows[j]) })
	rawFor := func(rr []StockConditionalBookRowV1) ([]byte, stockConditionalBookComparisonPinV1) {
		d := stockConditionalBookImageV1{Version: 1, Type: StockConditionalCombinedBookTypeV1, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, BaseSourceSequence: h.SourceSequence, BaseBookSequence: h.BookSequence, BaseSourceSHA256: h.SourceSHA256, BaseBookSHA256: h.BookSHA256, ConditionalSequence: 1, Orders: []json.RawMessage{}}
		for _, r := range rr {
			d.Orders = append(d.Orders, recoveryJSONV3(t, r))
		}
		raw := recoveryJSONV3(t, d)
		return raw, stockConditionalBookComparisonPinV1{Head: h, ConditionalSequence: 1, CombinedBookSHA256: ownerModeDigestV3(raw), ExpiresUnix: 125}
	}
	raw, pin := rawFor(rows)
	if actual, ok := compareStockConditionalBookV1(v, raw, pin, []StockConditionalBookRowV1{tp}, 115); !ok || len(actual) != len(rows) {
		t.Fatal("exact combined projection refused")
	}
	omitted := []StockConditionalBookRowV1{}
	for _, r := range rows {
		if r.ID != tp.ID {
			omitted = append(omitted, r)
		}
	}
	raw, pin = rawFor(omitted)
	if _, ok := compareStockConditionalBookV1(v, raw, pin, []StockConditionalBookRowV1{tp}, 115); ok {
		t.Fatal("omitted protective row accepted despite independently expected roster")
	}
	bad := append([]StockConditionalBookRowV1{}, rows...)
	for j := range bad {
		if bad[j].ID == tp.ID {
			bad[j].LotVersion++
			break
		}
	}
	raw, pin = rawFor(bad)
	if _, ok := compareStockConditionalBookV1(v, raw, pin, []StockConditionalBookRowV1{tp}, 115); ok {
		t.Fatal("altered lot version accepted")
	}
	raw, pin = rawFor(rows)
	if _, ok := compareStockConditionalBookV1(v, raw, pin, []StockConditionalBookRowV1{tp}, 125); ok {
		t.Fatal("expired combined pin accepted")
	}
}
