package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"math"
	"testing"
)

// Synthetic, actual native-shaped source and 22-field sibling Book rows.
// Only hashes are inputs to this helper; independent signer authentication
// belongs to the protected archived-result consumer, not this test.
type stockFeeSiblingFixtureV5 struct {
	p                       StockFeeBotSiblingBookProofV5
	before, after           []OwnerFeeRecoveryBookRowV5
	preCustody, postCustody []ownerModeRecoveryCustodyV3
}

func stockFeeSiblingFixtureD1(t *testing.T) stockFeeSiblingFixtureV5 {
	t.Helper()
	p := StockFeeBotSiblingBookProofV5{ReleaseRef: "sibling-release", ReleaseEpoch: 2, Symbol: "ETH-BI2XUSD", TargetSymbol: "BTC-BI2XUSD", BeforeSequence: 7, AfterSequence: 8, AffectedOwners: []string{"maker", "taker"}}
	pre := []ownerModeRecoveryCustodyV3{
		{"clearing", "clearing-ref", 8, ownerModeDigestV3([]byte("clearing"))},
		{"maker", "maker-custody", 10, ownerModeDigestV3([]byte("maker-before"))},
		{"other", "other-custody", 2, ownerModeDigestV3([]byte("other"))},
		{"taker", "taker-custody", 20, ownerModeDigestV3([]byte("taker-before"))},
	}
	post := append([]ownerModeRecoveryCustodyV3(nil), pre...)
	post[1].Version++
	post[1].CustodySHA256 = ownerModeDigestV3([]byte("maker-after"))
	// Actual taker reserve/fill/remainder cancellation can advance multiple
	// native custody revisions in a single committed opening.
	post[3].Version += 3
	post[3].CustodySHA256 = ownerModeDigestV3([]byte("taker-after"))
	row := func(c ownerModeRecoveryCustodyV3, client, side string, price, created int64) OwnerFeeRecoveryBookRowV5 {
		return OwnerFeeRecoveryBookRowV5{OwnerModeRecoveryBookRowV3: OwnerModeRecoveryBookRowV3{
			ID: OwnerModeOrderIDV3(p.Symbol, p.ReleaseRef, c.OwnerID, client), Account: c.OwnerID, ClientID: client, Side: side, PriceRaw: price, MaxPriceRaw: price, QtyRaw: 100000000, FilledRaw: 20000000, RemainingRaw: 80000000, Leverage: 10, HeldRaw: json.Number("1300"), HeldRiskRaw: 1000, HeldFeeRaw: 200, CreatedNS: created, Version: 3, PolicyRef: "policy", PolicySHA256: ownerModeDigestV3([]byte("policy")), CustodyRef: c.CustodyRef, CustodyVersion: c.Version, CustodySHA256: c.CustodySHA256}, HeldOpeningFeeRaw: 100, OpeningFeeTermsSHA256: ownerModeDigestV3([]byte("fee-terms"))}
	}
	old := []OwnerFeeRecoveryBookRowV5{row(pre[1], "maker-order", "LONG", 1000000000, 1), row(pre[2], "other-order", "LONG", 900000000, 2), row(pre[3], "taker-order", "SHORT", 1100000000, 3)}
	next := append([]OwnerFeeRecoveryBookRowV5(nil), old...)
	next[0].CustodyVersion = post[1].Version
	next[0].CustodySHA256 = post[1].CustodySHA256
	next[2].CustodyVersion = post[3].Version
	next[2].CustodySHA256 = post[3].CustodySHA256
	return stockFeeSiblingFixtureV5{p, old, next, pre, post}
}
func (x stockFeeSiblingFixtureV5) raw(t *testing.T) StockFeeBotSiblingBookProofV5 {
	t.Helper()
	p := x.p
	book := func(seq int64, rows []OwnerFeeRecoveryBookRowV5) []byte {
		return feeRecoveryTestRawV5(t, map[string]any{"version": 5, "lane": OwnerFeeLaneV1, "releaseRef": p.ReleaseRef, "releaseEpoch": p.ReleaseEpoch, "symbol": p.Symbol, "bookSequence": seq, "orders": rows})
	}
	source := func(seq int64, c []ownerModeRecoveryCustodyV3, book string) []byte {
		return feeRecoveryTestRawV5(t, map[string]any{"version": 5, "lane": OwnerFeeLaneV1, "releaseRef": p.ReleaseRef, "releaseEpoch": p.ReleaseEpoch, "symbol": p.TargetSymbol, "writerId": "native-writer", "writerGeneration": 1, "sourceSequence": seq, "bookSequence": seq, "bookSha256": ownerModeDigestV3([]byte(book)), "custody": c, "positions": []any{}, "feeRecipients": []any{}, "effects": []any{}, "feePostings": []any{}, "outcomes": []any{}, "outbox": []any{}})
	}
	p.BeforeBook, p.AfterBook = book(p.BeforeSequence, x.before), book(p.AfterSequence, x.after)
	p.TargetPreSource, p.TargetPostSource = source(11, x.preCustody, "target-old-book"), source(12, x.postCustody, "target-new-book")
	p.BeforeSHA256, p.AfterSHA256 = ownerModeDigestV3(p.BeforeBook), ownerModeDigestV3(p.AfterBook)
	p.TargetPreSourceSHA256, p.TargetPostSourceSHA256 = ownerModeDigestV3(p.TargetPreSource), ownerModeDigestV3(p.TargetPostSource)
	return p
}
func TestStockFeeBotSiblingBookCustodyOnlyV5(t *testing.T) {
	x := stockFeeSiblingFixtureD1(t)
	if !MatchStockFeeBotSiblingBookCustodyOnlyV5(x.raw(t)) {
		t.Fatal("exact native-shaped sibling projection rejected")
	}
	// Both owners affected in target, only one resting on this sibling.
	x.before = x.before[:2]
	x.after = x.after[:2]
	if !MatchStockFeeBotSiblingBookCustodyOnlyV5(x.raw(t)) {
		t.Fatal("exact one affected sibling row rejected")
	}
	for name, change := range map[string]func(*stockFeeSiblingFixtureV5){
		"stale sibling sequence": func(x *stockFeeSiblingFixtureV5) { x.p.AfterSequence = x.p.BeforeSequence },
		"two increment":          func(x *stockFeeSiblingFixtureV5) { x.p.AfterSequence += 1 },
		"sequence overflow": func(x *stockFeeSiblingFixtureV5) {
			x.p.BeforeSequence = math.MaxInt64
			x.p.AfterSequence = math.MinInt64
		},
		"same symbol":                func(x *stockFeeSiblingFixtureV5) { x.p.TargetSymbol = x.p.Symbol },
		"foreign BI2X":               func(x *stockFeeSiblingFixtureV5) { x.p.Symbol = "BI2X-BI2XUSD" },
		"duplicate affected owner":   func(x *stockFeeSiblingFixtureV5) { x.p.AffectedOwners = append(x.p.AffectedOwners, "maker") },
		"unlisted affected owner":    func(x *stockFeeSiblingFixtureV5) { x.p.AffectedOwners = []string{"other", "taker"} },
		"foreign affected owner":     func(x *stockFeeSiblingFixtureV5) { x.p.AffectedOwners = append(x.p.AffectedOwners, "unknown") },
		"no changed sibling lineage": func(x *stockFeeSiblingFixtureV5) { x.before = x.before[1:2]; x.after = x.after[1:2] },
		"unrelated global custody drift": func(x *stockFeeSiblingFixtureV5) {
			x.postCustody[0].Version++
			x.postCustody[0].CustodySHA256 = ownerModeDigestV3([]byte("clearing drift"))
		},
		"unrelated Book owner drift": func(x *stockFeeSiblingFixtureV5) {
			x.postCustody[2].Version++
			x.postCustody[2].CustodySHA256 = ownerModeDigestV3([]byte("other drift"))
			x.after[1].CustodyVersion = x.postCustody[2].Version
			x.after[1].CustodySHA256 = x.postCustody[2].CustodySHA256
		},
		"new global custody": func(x *stockFeeSiblingFixtureV5) {
			x.postCustody = append(x.postCustody, ownerModeRecoveryCustodyV3{"foreign", "foreign-ref", 1, ownerModeDigestV3([]byte("foreign"))})
		},
		"removed global custody":    func(x *stockFeeSiblingFixtureV5) { x.postCustody = x.postCustody[1:] },
		"duplicate owner in source": func(x *stockFeeSiblingFixtureV5) { x.preCustody = append(x.preCustody, x.preCustody[1]) },
		"duplicate custody ref":     func(x *stockFeeSiblingFixtureV5) { x.preCustody[0].CustodyRef = x.preCustody[1].CustodyRef },
		"changed custody ref": func(x *stockFeeSiblingFixtureV5) {
			x.postCustody[1].CustodyRef = "alien-custody"
			x.after[0].CustodyRef = "alien-custody"
		},
		"native version regresses": func(x *stockFeeSiblingFixtureV5) { x.postCustody[1].Version = 9; x.after[0].CustodyVersion = 9 },
		"native version unchanged": func(x *stockFeeSiblingFixtureV5) {
			x.postCustody[1].Version = x.preCustody[1].Version
			x.after[0].CustodyVersion = x.preCustody[1].Version
		},
		"native digest unchanged": func(x *stockFeeSiblingFixtureV5) {
			x.postCustody[1].CustodySHA256 = x.preCustody[1].CustodySHA256
			x.after[0].CustodySHA256 = x.preCustody[1].CustodySHA256
		},
		"old book detached custody": func(x *stockFeeSiblingFixtureV5) { x.before[0].CustodyVersion++ },
		"new book detached custody": func(x *stockFeeSiblingFixtureV5) {
			x.after[0].CustodySHA256 = ownerModeDigestV3([]byte("unproved custody"))
		},
		"price one atom": func(x *stockFeeSiblingFixtureV5) { x.after[0].PriceRaw++; x.after[0].MaxPriceRaw++ },
		"hold one atom":  func(x *stockFeeSiblingFixtureV5) { x.after[0].HeldRiskRaw++; x.after[0].HeldRaw = json.Number("1301") },
		"malformed held total": func(x *stockFeeSiblingFixtureV5) {
			x.before[0].HeldRaw = json.Number("1301")
			x.after[0].HeldRaw = json.Number("1301")
		},
		"remaining one atom": func(x *stockFeeSiblingFixtureV5) { x.after[0].FilledRaw++; x.after[0].RemainingRaw-- },
		"row version drift":  func(x *stockFeeSiblingFixtureV5) { x.after[0].Version++ },
		"fee terms drift": func(x *stockFeeSiblingFixtureV5) {
			x.after[0].OpeningFeeTermsSHA256 = ownerModeDigestV3([]byte("different fee terms"))
		},
		"row identity drift": func(x *stockFeeSiblingFixtureV5) {
			x.after[0].ClientID = "substituted"
			x.after[0].ID = OwnerModeOrderIDV3(x.p.Symbol, x.p.ReleaseRef, "maker", x.after[0].ClientID)
		},
		"wrong ordering": func(x *stockFeeSiblingFixtureV5) { x.after[0], x.after[1] = x.after[1], x.after[0] },
		"new row": func(x *stockFeeSiblingFixtureV5) {
			r := x.after[2]
			r.ClientID = "new-order"
			r.ID = OwnerModeOrderIDV3(x.p.Symbol, x.p.ReleaseRef, "taker", r.ClientID)
			r.CreatedNS++
			x.after = append(x.after, r)
		},
		"removed row":   func(x *stockFeeSiblingFixtureV5) { x.after = x.after[:2] },
		"duplicate row": func(x *stockFeeSiblingFixtureV5) { x.after = append(x.after, x.after[2]) },
	} {
		t.Run(name, func(t *testing.T) {
			x := stockFeeSiblingFixtureD1(t)
			change(&x)
			// Intentionally recompute all raw hashes after mutation: refusal
			// must be driven by independent geometry, not merely stale digest.
			if MatchStockFeeBotSiblingBookCustodyOnlyV5(x.raw(t)) {
				t.Fatal("accepted re-pinned invalid sibling proof")
			}
		})
	}
	for name, mutate := range map[string]func(*StockFeeBotSiblingBookProofV5){
		"wrong digest": func(p *StockFeeBotSiblingBookProofV5) { p.AfterSHA256 = p.BeforeSHA256 },
		"duplicate raw field": func(p *StockFeeBotSiblingBookProofV5) {
			p.AfterBook = bytes.Replace(p.AfterBook, []byte(`"version":5`), []byte(`"version":5,"version":5`), 1)
			p.AfterSHA256 = ownerModeDigestV3(p.AfterBook)
		},
		"foreign source header": func(p *StockFeeBotSiblingBookProofV5) {
			p.TargetPostSource = bytes.Replace(p.TargetPostSource, []byte(`"symbol":"BTC-BI2XUSD"`), []byte(`"symbol":"SOL-BI2XUSD"`), 1)
			p.TargetPostSourceSHA256 = ownerModeDigestV3(p.TargetPostSource)
		},
		"bad target source sequence": func(p *StockFeeBotSiblingBookProofV5) {
			p.TargetPostSource = bytes.Replace(p.TargetPostSource, []byte(`"sourceSequence":12`), []byte(`"sourceSequence":13`), 1)
			p.TargetPostSourceSHA256 = ownerModeDigestV3(p.TargetPostSource)
		},
		"wrong book header": func(p *StockFeeBotSiblingBookProofV5) {
			p.AfterBook = bytes.Replace(p.AfterBook, []byte(`"releaseEpoch":2`), []byte(`"releaseEpoch":3`), 1)
			p.AfterSHA256 = ownerModeDigestV3(p.AfterBook)
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := stockFeeSiblingFixtureD1(t).raw(t)
			old := p
			mutate(&p)
			if name != "wrong digest" && bytes.Equal(p.AfterBook, old.AfterBook) && bytes.Equal(p.TargetPostSource, old.TargetPostSource) {
				t.Fatal("fixture mutation did not occur")
			}
			if MatchStockFeeBotSiblingBookCustodyOnlyV5(p) {
				t.Fatal("accepted malformed re-pinned original")
			}
		})
	}
}
