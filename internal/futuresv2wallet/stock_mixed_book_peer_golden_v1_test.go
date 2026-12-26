package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
)

const mixedQtyAtom8V1 = int64(100_000_000)

type mixedObservationTestV1 struct {
	v         NativePlanVerifiedPrestateV1
	p         StockMixedBookPinsV1
	c         StockMixedCloseInstructionV1
	a         StockMixedProtectionAbsenceV1
	i         StockMixedProtectionInventoryV1
	ownerKey  ed25519.PrivateKey
	readerKey ed25519.PrivateKey
	first     OwnerModeRecoveryBookRowV3
	second    OwnerModeRecoveryBookRowV3
}

func newMixedObservationFixtureV1(t *testing.T, side string, firstQty int64, betterSecond bool) mixedObservationTestV1 {
	t.Helper()
	ci := modeFixturePlanV3(t).Intent
	cpKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	ownerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	readerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
	pin := NativePlanPrestatePinV1{Version: 3, Lane: NativeStockPlanLaneV1, ReleaseRef: ci.ReleaseRef, ReleaseEpoch: ci.ReleaseEpoch, Symbol: ci.Symbol,
		WriterID: "writer", WriterGeneration: 7, CheckpointRef: "current-checkpoint", SourceSequence: 2, BookSequence: 2, LeaseSHA256: modeFixtureHashV3("a"),
		CheckpointSignerRef: "checkpoint-signer", CheckpointSigner: cpKey.Public().(ed25519.PublicKey), ExpiresUnix: 129}
	makeRow := func(owner, client string, q, price, created int64) OwnerModeRecoveryBookRowV3 {
		return OwnerModeRecoveryBookRowV3{ID: OwnerModeOrderIDV3(ci.Symbol, ci.ReleaseRef, owner, client), Account: owner, ClientID: client, Side: side,
			PriceRaw: price, MaxPriceRaw: price, QtyRaw: q, RemainingRaw: q, Leverage: 5, HeldRaw: json.Number("21000000"), HeldRiskRaw: 20_000_000, HeldFeeRaw: 1_000_000,
			CreatedNS: created, Version: 2, PolicyRef: "maker-policy", PolicySHA256: modeFixtureHashV3("b"), CustodyRef: owner + "-cash",
			CustodyVersion: 3, CustodySHA256: modeFixtureHashV3("c")}
	}
	const price = 100 * mixedQtyAtom8V1
	secondPrice := price
	if betterSecond {
		if side == "LONG" {
			secondPrice += mixedQtyAtom8V1
		} else {
			secondPrice -= mixedQtyAtom8V1
		}
	}
	f, s := makeRow("maker-first", "maker-client-first", firstQty, price, 1), makeRow("maker-second", "maker-client-second", mixedQtyAtom8V1, secondPrice, 2)
	lc := ownerModeRecoveryCustodyV3{"close-owner", "close-wallet", 7, modeFixtureHashV3("d")}
	l := ownerModeRecoveryLotV3{ID: "old-trade:" + side, Account: lc.OwnerID, Side: side, QtyRaw: mixedQtyAtom8V1, EntryPriceRaw: 80 * mixedQtyAtom8V1,
		EntryNotionalRaw: json.Number("80000000"), RiskRaw: 10_000_000, FeeRaw: 1_000_000, Version: 3, OriginOrderID: "older-opening-order"}
	book := feeRecoveryTestRawV5(t, map[string]any{"version": 3, "releaseRef": pin.ReleaseRef, "releaseEpoch": pin.ReleaseEpoch, "symbol": pin.Symbol, "bookSequence": 2, "orders": []OwnerModeRecoveryBookRowV3{f, s}})
	pin.BookSHA256 = ownerModeDigestV3(book)
	source := feeRecoveryTestRawV5(t, map[string]any{"version": 3, "releaseRef": pin.ReleaseRef, "releaseEpoch": pin.ReleaseEpoch, "symbol": pin.Symbol, "writerId": pin.WriterID,
		"writerGeneration": 7, "sourceSequence": 2, "bookSequence": 2, "bookSha256": pin.BookSHA256, "custody": []ownerModeRecoveryCustodyV3{lc,
			{f.Account, f.CustodyRef, f.CustodyVersion, f.CustodySHA256}, {s.Account, s.CustodyRef, s.CustodyVersion, s.CustodySHA256}},
		"positions": []ownerModeRecoveryLotV3{l}, "effects": []any{}, "outcomes": []any{}, "outbox": []any{}})
	pin.SourceSHA256 = ownerModeDigestV3(source)
	read := feeRecoveryTestRawV5(t, nativePlanPrestateReadV1{Version: 3, ReleaseRef: pin.ReleaseRef, ReleaseEpoch: pin.ReleaseEpoch, Symbol: pin.Symbol,
		WriterID: pin.WriterID, WriterGeneration: 7, SourceSequence: 2, BookSequence: 2, SourceSHA256: pin.SourceSHA256, BookSHA256: pin.BookSHA256,
		SourceBytes: base64.StdEncoding.EncodeToString(source), BookBytes: base64.StdEncoding.EncodeToString(book)})
	cp := feeRecoveryTestRawV5(t, NativePlanCheckpointV1{Version: 3, CheckpointRef: pin.CheckpointRef, ReleaseRef: pin.ReleaseRef, ReleaseEpoch: pin.ReleaseEpoch,
		Symbol: pin.Symbol, WriterID: pin.WriterID, WriterGeneration: 7, SourceSequence: 2, BookSequence: 2, SourceSHA256: pin.SourceSHA256,
		BookSHA256: pin.BookSHA256, ObservedUnix: 100, ExpiresUnix: 128})
	verified, err := VerifyNativePlanPrestateV1(pin, read, cp, ed25519.Sign(cpKey, append([]byte(nativeStockCheckpointDomainV1), cp...)), 110)
	if err != nil {
		t.Fatal("synthetic signed source did not verify:", err)
	}
	h, closeOrderSide := conditionalHeadV1(verified), "SELL"
	if side == "SHORT" {
		closeOrderSide = "BUY"
	}
	c := StockMixedCloseInstructionV1{Version: 1, Kind: StockMixedCloseInstructionKindV1, ActionRef: "mixed-action", EffectID: StockMixedEffectIDV1(h, lc.OwnerID, "manual-ioc-close"), Head: h,
		SignerRef: "verified-close-owner", CloseOrderRef: "manual-ioc-close", CloseOrderSide: closeOrderSide, OrderType: "LIMIT", TimeInForce: "IOC", ReduceOnly: true,
		Closer: AtomicV3ExitLeg{OwnerID: lc.OwnerID, OrderID: l.OriginOrderID, LotID: l.ID, Side: l.Side, Version: l.Version, QtyRaw: l.QtyRaw, RiskRaw: l.RiskRaw, FeeRaw: l.FeeRaw,
			EntryNotionalRaw: 80_000_000, CustodyRef: lc.CustodyRef, CustodyVersion: lc.Version, CustodySHA256: lc.CustodySHA256,
			PolicyRef: "closer-policy", PolicySHA256: modeFixtureHashV3("e"), InstructionRef: "manual-ioc-close", LimitRaw: price},
		MinPriceRaw: 90 * mixedQtyAtom8V1, MaxPriceRaw: 110 * mixedQtyAtom8V1, TickRaw: mixedQtyAtom8V1,
		ObservedUnix: 101, ExpiresUnix: 120}
	winner := f
	if betterSecond {
		winner = s
	}
	i := StockMixedProtectionInventoryV1{Version: 1, Kind: StockMixedProtectionInventoryKindV1, Head: h, InventoryRef: "current-inventory",
		CloserLotID: l.ID, CloserLotVersion: l.Version, OpenerOrderID: winner.ID, OpenerOrderVersion: winner.Version,
		CloserMarginMode: "ISOLATED", CloserPolicyRef: c.Closer.PolicyRef, CloserPolicySHA256: c.Closer.PolicySHA256,
		OpenerMarginMode: "ISOLATED", OpenerOrderType: "LIMIT", OpenerTimeInForce: "GTC", ExecutionFeeClass: "EXACT_ZERO", ProtectionBookRefs: []string{},
		StopLossRefs: []string{}, TakeProfitRefs: []string{}, DualProtectionRefs: []string{}, BotRefs: []string{}, PairedCloseRefs: []string{}}
	a := StockMixedProtectionAbsenceV1{Version: 1, Kind: StockMixedProtectionAbsenceKindV1, ActionRef: c.ActionRef, EffectID: c.EffectID, Head: h,
		SignerRef: "independent-inventory-reader", CloserLotID: l.ID, CloserLotVersion: l.Version, OpenerOrderID: winner.ID, OpenerOrderVersion: winner.Version,
		InventoryRef: i.InventoryRef, Complete: true, ConditionalAbsent: true, BotAbsent: true, PairedAbsent: true, ObservedUnix: 102, ExpiresUnix: 119}
	p := StockMixedBookPinsV1{Head: h, CloseOwnerID: lc.OwnerID, InventoryRef: i.InventoryRef, MinPriceRaw: c.MinPriceRaw, MaxPriceRaw: c.MaxPriceRaw, TickRaw: c.TickRaw,
		CloseOwner:              OwnerFeeSignerPinV1{Ref: c.SignerRef, Key: ownerKey.Public().(ed25519.PublicKey)},
		ProtectionAbsenceSigner: OwnerFeeSignerPinV1{Ref: a.SignerRef, Key: readerKey.Public().(ed25519.PublicKey)}}
	return mixedObservationTestV1{verified, p, c, a, i, ownerKey, readerKey, f, s}
}

func (f mixedObservationTestV1) materials(t *testing.T) (StockMixedBookPinsV1, []byte, []byte, []byte, []byte, []byte) {
	t.Helper()
	i := feeRecoveryTestRawV5(t, f.i)
	c := feeRecoveryTestRawV5(t, f.c)
	p, a := f.p, f.a
	a.CloseInstructionSHA256, a.InventorySHA256 = ownerModeDigestV3(c), ownerModeDigestV3(i)
	ar := feeRecoveryTestRawV5(t, a)
	p.CloseInstructionSHA256, p.ProtectionAbsenceSHA256, p.InventorySHA256 = a.CloseInstructionSHA256, ownerModeDigestV3(ar), a.InventorySHA256
	return p, c, ed25519.Sign(f.ownerKey, append([]byte(StockMixedCloseInstructionDomainV1), c...)),
		ar, ed25519.Sign(f.readerKey, append([]byte(StockMixedProtectionAbsenceDomainV1), ar...)), i
}

// The Backend peer locks the same cross-repository golden over the same
// deterministic synthetic signed fixture (no native role or receipt).
func TestStockMixedBookObservationPeerGoldenV1(t *testing.T) {
	f := newMixedObservationFixtureV1(t, "LONG", mixedQtyAtom8V1, false)
	p, c, cs, a, as, i := f.materials(t)
	raw, e := PrepareStockMixedBookObservationV1(f.v, p, c, cs, a, as, i, 110)
	const want = "426c028a6ec577d5f65bafd30da2cc2df2eb22a15ed255d2ddbdf01d3c673d56"
	const effect = "mixed-effect-b5abe1720e1724e893d86643ff4f7d3d7f509c2ee5c06cd64bd556c935dca2c6"
	if f.c.EffectID != effect {
		t.Fatalf("effect ID differs from Backend peer: %q", f.c.EffectID)
	}
	if e != nil || ownerModeDigestV3(raw) != want {
		t.Fatalf("mixed golden differs from Backend peer: got %s, error %v", ownerModeDigestV3(raw), e)
	}
}
