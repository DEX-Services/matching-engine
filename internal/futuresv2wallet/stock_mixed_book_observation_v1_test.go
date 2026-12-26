package futuresv2wallet

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"slices"
	"sort"
	"testing"
)

type stockMixedBookFixtureV1 struct {
	v NativePlanVerifiedPrestateV1
	m StockMixedCloseInstructionV1
	a StockMixedProtectionAbsenceV1
	i StockMixedProtectionInventoryV1
	p StockMixedBookPinsV1
}

func newStockMixedBookFixtureV1(t *testing.T, side, first string) stockMixedBookFixtureV1 {
	t.Helper()
	const qty = int64(100000000)
	const price = int64(10000000000)
	const tick = int64(100000000)
	intent := modeFixturePlanV3(t).Intent
	pin := NativePlanPrestatePinV1{Version: 3, Lane: NativeStockPlanLaneV1, ReleaseRef: intent.ReleaseRef, ReleaseEpoch: intent.ReleaseEpoch, Symbol: intent.Symbol, WriterID: "mixed-fixture-writer", WriterGeneration: 7, CheckpointRef: "current-mixed-fixture", SourceSequence: 9, BookSequence: 4, LeaseSHA256: rnTestHash("fixture current mixed lease"), CheckpointSignerRef: "fixture-cp", CheckpointSigner: protectPinV1(81, "fixture-cp").Key, ExpiresUnix: 129}
	closer := AtomicV3ExitLeg{OwnerID: "closer", OrderID: "actual-closer-original-entry-order", LotID: "old-closer-lot:" + side, Side: side, Version: 4, QtyRaw: qty, RiskRaw: 10000000, FeeRaw: 1000, EntryNotionalRaw: 100000000, CustodyRef: "closer-custody", CustodyVersion: 2, CustodySHA256: rnTestHash("closer exact custody"), PolicyRef: "closer-original-policy", PolicySHA256: rnTestHash("closer exact policy"), InstructionRef: "actual-closer-ioc", LimitRaw: 99 * tick}
	closeSide, worse, better := "SELL", 99*tick, 101*tick
	if side == "SHORT" {
		closeSide, worse, better, closer.LimitRaw = "BUY", 101*tick, 99*tick, 101*tick
	}
	owners := map[string]ownerModeRecoveryCustodyV3{"closer": {"closer", closer.CustodyRef, closer.CustodyVersion, closer.CustodySHA256}}
	maker := func(owner, client string, px, q, ts int64) OwnerModeRecoveryBookRowV3 {
		c, exists := owners[owner]
		if !exists {
			c = ownerModeRecoveryCustodyV3{owner, owner + "-custody", 3, rnTestHash(owner + " original custody")}
			owners[owner] = c
		}
		return OwnerModeRecoveryBookRowV3{ID: OwnerModeOrderIDV3(pin.Symbol, pin.ReleaseRef, owner, client), Account: owner, ClientID: client, Side: side, PriceRaw: px, MaxPriceRaw: px,
			QtyRaw: q, RemainingRaw: q, Leverage: 5, HeldRaw: json.Number("10000100"), HeldRiskRaw: 10000000, HeldFeeRaw: 100, CreatedNS: ts, Version: 3, PolicyRef: owner + "-policy",
			PolicySHA256: rnTestHash(owner + " original policy"), CustodyRef: c.CustodyRef, CustodyVersion: c.Version, CustodySHA256: c.CustodySHA256}
	}
	chosen := maker("exact-first-owner", "exact-first-client", price, qty, 2)
	later := maker("later-owner", "later-client", price, qty, 3)
	base := []OwnerModeRecoveryBookRowV3{chosen, later, maker("worse-owner", "worse-client", worse, qty, 1)}
	switch first {
	case "better":
		base = append(base, maker("better-owner", "better-client", better, qty, 4))
	case "older":
		base = append(base, maker("older-owner", "older-client", price, qty, 1))
	case "self":
		base = append(base, maker("closer", "self-first-client", price, qty, 1))
	case "short-quantity":
		base = append(base, maker("short-owner", "short-first-client", price, qty-1, 1))
	case "cap":
		tooGood := 131 * tick
		if side == "SHORT" {
			tooGood = 69 * tick
		}
		base = append(base, maker("cap-owner", "cap-first-client", tooGood, qty, 4))
	case "id":
		later.CreatedNS = chosen.CreatedNS
		if chosen.ID < later.ID {
			chosen, later = later, chosen
		}
		base[0], base[1] = chosen, later
	}
	sort.Slice(base, func(i, j int) bool {
		return base[i].CreatedNS < base[j].CreatedNS || base[i].CreatedNS == base[j].CreatedNS && base[i].ID < base[j].ID
	})
	cust := []ownerModeRecoveryCustodyV3{}
	for _, c := range owners {
		cust = append(cust, c)
	}
	sort.Slice(cust, func(i, j int) bool { return cust[i].OwnerID < cust[j].OwnerID })
	lots := []ownerModeRecoveryLotV3{{ID: closer.LotID, Account: closer.OwnerID, Side: side, QtyRaw: qty, EntryPriceRaw: price, EntryNotionalRaw: json.Number("100000000"), RiskRaw: closer.RiskRaw, FeeRaw: closer.FeeRaw, Version: closer.Version, OriginOrderID: closer.OrderID}}
	if first == "opposed-lot" {
		against := "SHORT"
		if side == "SHORT" {
			against = "LONG"
		}
		lots = append(lots, ownerModeRecoveryLotV3{ID: "opener-opposed:" + against, Account: chosen.Account, Side: against, QtyRaw: qty, EntryPriceRaw: price, EntryNotionalRaw: json.Number("100000000"), RiskRaw: closer.RiskRaw, FeeRaw: closer.FeeRaw, Version: 1, OriginOrderID: "independent-opener-opposed-entry"})
	}
	b := recoveryJSONV3(t, map[string]any{"version": 3, "releaseRef": pin.ReleaseRef, "releaseEpoch": pin.ReleaseEpoch, "symbol": pin.Symbol, "bookSequence": pin.BookSequence, "orders": base})
	pin.BookSHA256 = ownerModeDigestV3(b)
	s := recoveryJSONV3(t, map[string]any{"version": 3, "releaseRef": pin.ReleaseRef, "releaseEpoch": pin.ReleaseEpoch, "symbol": pin.Symbol, "writerId": pin.WriterID, "writerGeneration": pin.WriterGeneration, "sourceSequence": pin.SourceSequence, "bookSequence": pin.BookSequence, "bookSha256": pin.BookSHA256, "custody": cust, "positions": lots, "effects": []any{}, "outcomes": []any{}, "outbox": []any{}})
	pin.SourceSHA256 = ownerModeDigestV3(s)
	read := recoveryJSONV3(t, nativePlanPrestateReadV1{Version: 3, ReleaseRef: pin.ReleaseRef, ReleaseEpoch: pin.ReleaseEpoch, Symbol: pin.Symbol, WriterID: pin.WriterID, WriterGeneration: pin.WriterGeneration, SourceSequence: pin.SourceSequence, BookSequence: pin.BookSequence, SourceSHA256: pin.SourceSHA256, BookSHA256: pin.BookSHA256, SourceBytes: base64.StdEncoding.EncodeToString(s), BookBytes: base64.StdEncoding.EncodeToString(b)})
	cp := recoveryJSONV3(t, NativePlanCheckpointV1{Version: 3, CheckpointRef: pin.CheckpointRef, ReleaseRef: pin.ReleaseRef, ReleaseEpoch: pin.ReleaseEpoch, Symbol: pin.Symbol, WriterID: pin.WriterID, WriterGeneration: pin.WriterGeneration, SourceSequence: pin.SourceSequence, BookSequence: pin.BookSequence, SourceSHA256: pin.SourceSHA256, BookSHA256: pin.BookSHA256, ObservedUnix: 100, ExpiresUnix: 128})
	v, e := VerifyNativePlanPrestateV1(pin, read, cp, protectSignV1(81, nativeStockCheckpointDomainV1, cp), 110)
	if e != nil {
		t.Fatal("independently verified whole ordinary Book", e)
	}
	h := conditionalHeadV1(v)
	p := StockMixedBookPinsV1{Head: h, CloseOwnerID: closer.OwnerID, InventoryRef: "native-inventory-9", MinPriceRaw: 70 * tick, MaxPriceRaw: 130 * tick, TickRaw: tick, CloseOwner: protectPinV1(82, "fixture-owner"), ProtectionAbsenceSigner: protectPinV1(83, "fixture-inventory")}
	m := StockMixedCloseInstructionV1{Version: 1, Kind: StockMixedCloseInstructionKindV1, ActionRef: "mixed-action", EffectID: StockMixedEffectIDV1(h, closer.OwnerID, closer.InstructionRef), Head: h, SignerRef: p.CloseOwner.Ref, CloseOrderRef: closer.InstructionRef, CloseOrderSide: closeSide, OrderType: "LIMIT", TimeInForce: "IOC", ReduceOnly: true, Closer: closer, MinPriceRaw: p.MinPriceRaw, MaxPriceRaw: p.MaxPriceRaw, TickRaw: p.TickRaw, ObservedUnix: 101, ExpiresUnix: 120}
	a := StockMixedProtectionAbsenceV1{Version: 1, Kind: StockMixedProtectionAbsenceKindV1, ActionRef: m.ActionRef, EffectID: m.EffectID, Head: h, SignerRef: p.ProtectionAbsenceSigner.Ref, CloserLotID: closer.LotID, CloserLotVersion: closer.Version, OpenerOrderID: chosen.ID, OpenerOrderVersion: chosen.Version, InventoryRef: p.InventoryRef, Complete: true, ConditionalAbsent: true, BotAbsent: true, PairedAbsent: true, ObservedUnix: 102, ExpiresUnix: 119}
	i := StockMixedProtectionInventoryV1{Version: 1, Kind: StockMixedProtectionInventoryKindV1, Head: h, InventoryRef: p.InventoryRef, CloserLotID: closer.LotID, CloserLotVersion: closer.Version, OpenerOrderID: chosen.ID, OpenerOrderVersion: chosen.Version, CloserMarginMode: "ISOLATED", CloserPolicyRef: closer.PolicyRef, CloserPolicySHA256: closer.PolicySHA256, OpenerMarginMode: "ISOLATED", OpenerOrderType: "LIMIT", OpenerTimeInForce: "GTC", ExecutionFeeClass: "EXACT_ZERO", ProtectionBookRefs: []string{}, StopLossRefs: []string{}, TakeProfitRefs: []string{}, DualProtectionRefs: []string{}, BotRefs: []string{}, PairedCloseRefs: []string{}}
	return stockMixedBookFixtureV1{v, m, a, i, p}
}

func (f stockMixedBookFixtureV1) sealedBook(t *testing.T) (StockMixedBookPinsV1, [][]byte) {
	t.Helper()
	m, i := recoveryJSONV3(t, f.m), recoveryJSONV3(t, f.i)
	f.p.CloseInstructionSHA256 = ownerModeDigestV3(m)
	f.p.InventorySHA256 = ownerModeDigestV3(i)
	f.a.CloseInstructionSHA256 = f.p.CloseInstructionSHA256
	f.a.InventorySHA256 = f.p.InventorySHA256
	a := recoveryJSONV3(t, f.a)
	f.p.ProtectionAbsenceSHA256 = ownerModeDigestV3(a)
	return f.p, [][]byte{m, protectSignV1(82, StockMixedCloseInstructionDomainV1, m), a, protectSignV1(83, StockMixedProtectionAbsenceDomainV1, a), i}
}
func prepareStockMixedFixtureV1(f stockMixedBookFixtureV1, p StockMixedBookPinsV1, b [][]byte, now int64) ([]byte, error) {
	return PrepareStockMixedBookObservationV1(f.v, p, b[0], b[1], b[2], b[3], b[4], now)
}

func TestStockMixedBookObservationExactFirstV1(t *testing.T) {
	for _, side := range []string{"LONG", "SHORT"} {
		for _, who := range []string{"exact", "better", "older", "id", "self", "short-quantity", "cap", "opposed-lot"} {
			t.Run(side+"/"+who, func(t *testing.T) {
				f := newStockMixedBookFixtureV1(t, side, who)
				p, b := f.sealedBook(t)
				r, e := prepareStockMixedFixtureV1(f, p, b, 110)
				if who != "exact" {
					if e == nil || r != nil {
						t.Fatal("held first maker was skipped or opener was not truly opening")
					}
					return
				}
				var o StockMixedBookObservationV1
				if e != nil || !ownerModeDecodeV3(r, &o, 16384) || o.Head != p.Head || o.QtyRaw != 100000000 || o.PriceRaw != 10000000000 || o.Opener.ID != f.a.OpenerOrderID || o.Opener.ClientID != "exact-first-client" || o.ObservedUnix != 102 || o.ExpiresUnix != 119 || o.Closer.Side != side || o.Opener.Side != side || o.CloseOrderSide == o.OpenOrderSide {
					t.Fatal("different exact native first observation", e)
				}
				match := func(raw []byte) (StockMixedBookObservationV1, error) {
					return VerifyStockMixedBookObservationV1(raw, f.v, p, b[0], b[1], b[2], b[3], b[4], 110)
				}
				peer, e := match(r)
				if e != nil || peer != o {
					t.Fatal("exact peer observation did not verify", e)
				}
				wrong := o
				wrong.PriceRaw++
				if _, e := match(recoveryJSONV3(t, wrong)); e == nil {
					t.Fatal("different peer price accepted")
				}
				again, e := prepareStockMixedFixtureV1(f, p, b, 111)
				if e != nil || !bytes.Equal(again, r) {
					t.Fatal("stable exact observation", e)
				}
				if _, e = prepareStockMixedFixtureV1(f, p, b, 119); e == nil {
					t.Fatal("stale certified inventory accepted")
				}
			})
		}
	}
}

func TestStockMixedBookObservationRefusesMissingOrMismatchedAuthorityV1(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*stockMixedBookFixtureV1)
	}{
		{"pending protective third party", func(f *stockMixedBookFixtureV1) { f.i.TakeProfitRefs = []string{"more competitive protective order"} }},
		{"omitted stop list", func(f *stockMixedBookFixtureV1) { f.i.StopLossRefs = nil }},
		{"nonempty bot list", func(f *stockMixedBookFixtureV1) { f.i.BotRefs = []string{"first bot"} }},
		{"opaque custody policy", func(f *stockMixedBookFixtureV1) { f.i.CloserPolicySHA256 = rnTestHash("wrong same-scope policy") }},
		{"nonisolated current lot", func(f *stockMixedBookFixtureV1) { f.i.CloserMarginMode = "CROSS" }},
		{"market order", func(f *stockMixedBookFixtureV1) { f.m.OrderType = "MARKET" }},
		{"not reduce-only", func(f *stockMixedBookFixtureV1) { f.m.ReduceOnly = false }},
		{"same order side", func(f *stockMixedBookFixtureV1) { f.m.CloseOrderSide = "BUY" }},
		{"current lot version drift", func(f *stockMixedBookFixtureV1) { f.m.Closer.Version++ }},
		{"bound changed", func(f *stockMixedBookFixtureV1) { f.m.MaxPriceRaw++ }},
		{"opener expiry", func(f *stockMixedBookFixtureV1) { f.a.ExpiresUnix = 110 }},
		{"wrong current signed head", func(f *stockMixedBookFixtureV1) { f.i.Head.SourceSequence++ }},
		{"absence precedes close instruction", func(f *stockMixedBookFixtureV1) { f.a.ObservedUnix = 100 }},
		{"same action and effect identity", func(f *stockMixedBookFixtureV1) { f.m.EffectID = f.m.ActionRef; f.a.EffectID = f.m.EffectID }},
		{"wrong stable effect signed by both proofs", func(f *stockMixedBookFixtureV1) {
			f.m.EffectID = "mixed-effect-" + modeFixtureHashV3("f")
			f.a.EffectID = f.m.EffectID
		}},
		{"bare action prefix signed by both proofs", func(f *stockMixedBookFixtureV1) { f.m.ActionRef = "mixed-"; f.a.ActionRef = f.m.ActionRef }},
		{"not zero execution fee", func(f *stockMixedBookFixtureV1) { f.i.ExecutionFeeClass = "FEE_AWARE" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStockMixedBookFixtureV1(t, "LONG", "exact")
			tc.change(&f)
			p, b := f.sealedBook(t)
			if out, e := prepareStockMixedFixtureV1(f, p, b, 110); e == nil || out != nil {
				t.Fatal("nonconforming proof accepted")
			}
		})
	}
	f := newStockMixedBookFixtureV1(t, "LONG", "exact")
	p, b := f.sealedBook(t)
	b[3][0] ^= 1
	if _, e := prepareStockMixedFixtureV1(f, p, b, 110); e == nil {
		t.Fatal("altered independent signature accepted")
	}
	alias := p
	alias.ProtectionAbsenceSigner.Key = slices.Clone(f.v.pin.CheckpointSigner)
	b[3] = protectSignV1(81, StockMixedProtectionAbsenceDomainV1, b[2])
	if _, e := prepareStockMixedFixtureV1(f, alias, b, 110); e == nil {
		t.Fatal("otherwise valid proof from the shared checkpoint key accepted")
	}

	b = pinnedStockMixedNonCanonicalProofV1(t, &p, b)
	if _, e := prepareStockMixedFixtureV1(f, p, b, 110); e == nil {
		t.Fatal("different original encoding accepted")
	}
}

func pinnedStockMixedNonCanonicalProofV1(t *testing.T, p *StockMixedBookPinsV1, b [][]byte) [][]byte {
	t.Helper()
	b[2] = append(b[2], ' ')
	p.ProtectionAbsenceSHA256 = ownerModeDigestV3(b[2])
	b[3] = protectSignV1(83, StockMixedProtectionAbsenceDomainV1, b[2])
	return b
}
