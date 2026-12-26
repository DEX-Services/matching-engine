package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"math"
	"sort"
	"strconv"
	"testing"
)

type mixedOriginalFixtureV1 struct {
	p         StockMixedOriginalReviewPinsV1
	r         stockMixedOriginalReadV1
	a         StockMixedOriginalApprovalV1
	originals []StockMixedScopeRawV1
	reviewKey ed25519.PrivateKey
}

func mixedReviewJSONV1(t *testing.T, x any) []byte {
	t.Helper()
	b, e := json.Marshal(x)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func mixedReviewB64V1(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
func mixedReviewSignedDocV1(t *testing.T, p OwnerFeeSignerPinV1, x StockMixedSignedRawV1) []byte {
	return mixedReviewJSONV1(t, stockMixedOriginalSignedV1{p.Ref, ownerModeDigestV3(p.Key), mixedReviewB64V1(x.Original), mixedReviewB64V1(x.Signature)})
}
func (f *mixedOriginalFixtureV1) seal(t *testing.T) []byte {
	t.Helper()
	raw := mixedReviewJSONV1(t, f.a)
	f.r.ReviewSHA = ownerModeDigestV3(raw)
	f.p.ApprovalSHA256 = f.r.ReviewSHA
	f.r.ReviewBytes = mixedReviewB64V1(raw)
	f.r.ReviewSignature = mixedReviewB64V1(ed25519.Sign(f.reviewKey, append([]byte(StockMixedOriginalReviewDomainV1), raw...)))
	return mixedReviewJSONV1(t, f.r)
}
func newMixedOriginalFixtureV1(t *testing.T) mixedOriginalFixtureV1 {
	t.Helper()
	d := newMixedNativeIntakeFixtureV1(t, "LONG")
	proof, e := VerifyStockMixedIntakeV1(d.pins, d.raw, 110)
	if e != nil {
		t.Fatal(e)
	}
	inv, ok := proof.NativeInvocation(110)
	if !ok {
		t.Fatal("no authenticated intake")
	}
	var o StockMixedBookObservationV1
	if !ownerModeDecodeV3(d.raw.Observation, &o, 16384) {
		t.Fatal("bad observation")
	}
	var f mixedOriginalFixtureV1
	f.p.Intake = d.pins
	f.originals = d.raw.Scopes
	f.p.Reviewer, f.reviewKey = v8FixtureSigner(9, "mixed-original-reviewer")
	r := &f.r
	r.Version, r.Kind, r.ActionRef, r.EffectID, r.NativeTxID = 1, "STOCK_MIXED_V3_ORIGINAL_REVIEW", o.ActionRef, o.EffectID, "42"
	r.ReadbackOnly = true
	r.PlanSHA, r.PlanBytes = ownerModeDigestV3(d.raw.Plan.Original), mixedReviewB64V1(d.raw.Plan.Original)
	r.ObservationSHA, r.ObservationBytes = ownerModeDigestV3(d.raw.Observation), mixedReviewB64V1(d.raw.Observation)
	r.ExecutionProofRosterSHA, r.ExecutionProofRosterBytes = ownerModeDigestV3(inv.ProofRosterOriginal), mixedReviewB64V1(inv.ProofRosterOriginal)
	r.MixedPublicationSHA, r.MixedPublicationBytes = ownerModeDigestV3(d.raw.Publication.Original), mixedReviewB64V1(d.raw.Publication.Original)
	r.OriginalGrantSHA, r.OriginalGrantEpoch, r.Destination = d.pins.OriginalGrantSHA256, d.pins.OriginalGrantEpoch, d.pins.Destination
	r.DispatchNo = 1
	prefix := []byte("[]")
	r.PrefixSHA, r.PrefixBytes = ownerModeDigestV3(prefix), mixedReviewB64V1(prefix)
	r.ReviewSignerRef, r.ReviewSignerKeySHA = f.p.Reviewer.Ref, ownerModeDigestV3(f.p.Reviewer.Key)
	r.ExecutionOriginalProofs = mixedReviewJSONV1(t, stockMixedOriginalProofsV1{
		Close: mixedReviewSignedDocV1(t, d.pins.Book.CloseOwner, d.raw.Close), Absence: mixedReviewSignedDocV1(t, d.pins.Book.ProtectionAbsenceSigner, d.raw.Absence),
		Maker: mixedReviewSignedDocV1(t, d.pins.Maker, d.raw.Maker), Pool: mixedReviewSignedDocV1(t, d.pins.OrdinaryPool, d.raw.Pool),
		Publication: mixedReviewSignedDocV1(t, d.pins.Publication, d.raw.Publication), Plan: mixedReviewSignedDocV1(t, d.pins.Plan, d.raw.Plan), InventoryBytes: mixedReviewB64V1(d.raw.Inventory)})
	closeAfterSHA, openAfterSHA, poolAfterSHA := rnTestHash("fixture closed custody"), rnTestHash("fixture opened custody"), rnTestHash("fixture pool debited")
	preflight := stockMixedOriginalPreflightV1{Kind: "STOCK_MIXED_V3_LOCKED_PREFLIGHT_ONLY", ActionRef: r.ActionRef, EffectID: r.EffectID, ObservationSHA: r.ObservationSHA, Head: o.Head,
		ClosedQty: o.QtyRaw, Price: o.PriceRaw, CloserLot: o.Closer.LotID, CloserPnL: 20_000_000, CloserRiskReleased: o.Closer.RiskRaw, CloserFeeReleased: o.Closer.FeeRaw,
		OpenerOrder: o.Opener.ID, OpenerEntryNotional: 100_000_000, OpenerRiskHeld: 20_000_000, OpenerFeeHeld: 1_000_000, OpenerReserveReleased: 0,
		PoolBeforeSHA: d.pool.PoolBeforeSHA256, PoolOwner: d.pool.PoolOwnerID, PoolCustodyRef: d.pool.PoolCustodyRef, PoolFunded: 20_000_000, PoolVersionBefore: d.pool.PoolVersion, PoolPrincipalBefore: 20_000_000, PoolSurplusBefore: 0, PoolVersionAfter: d.pool.PoolVersion + 1, PoolPrincipalAfter: 0, PoolSurplusAfter: 0, NativeTxID: r.NativeTxID}
	b := mixedReviewJSONV1(t, preflight)
	r.LockedPreflightSHA, r.LockedPreflightBytes = ownerModeDigestV3(b), mixedReviewB64V1(b)
	c := stockMixedOriginalComponentV1{Version: 1, Kind: "STOCK_MIXED_V3_COMPONENT", ActionRef: r.ActionRef, EffectID: r.EffectID, LockedProjectionSHA: r.LockedPreflightSHA, PlanSHA: r.PlanSHA, SameXID: r.NativeTxID,
		CloserLot: o.Closer.LotID, CloserLotVersion: o.Closer.Version, OpenerOrder: o.Opener.ID, OpenerLot: r.EffectID + ":" + o.Closer.Side, OpenerOrderVersionAfter: o.Opener.Version + 1,
		CloserCustodyBeforeSHA: o.Closer.CustodySHA256, CloserCustodyAfterSHA: closeAfterSHA, OpenerCustodyBeforeSHA: o.Opener.CustodySHA256, OpenerCustodyAfterSHA: openAfterSHA,
		PoolBeforeSHA: d.pool.PoolBeforeSHA256, PoolAfterSHA: poolAfterSHA, PoolOwner: d.pool.PoolOwnerID, PoolCustodyRef: d.pool.PoolCustodyRef, PoolFunded: 20_000_000,
		PoolVersionBefore: d.pool.PoolVersion, PoolVersionAfter: d.pool.PoolVersion + 1, PoolPrincipalBefore: 20_000_000, PoolPrincipalAfter: 0,
		CloserPnL: 20_000_000, Qty: o.QtyRaw, Price: o.PriceRaw, CloserTotalBefore: "100000000", CloserTotalAfter: "120000000", CloserHeldBefore: "11000000", CloserHeldAfter: "0",
		CloserRevBefore: o.Closer.CustodyVersion, CloserRevAfter: o.Closer.CustodyVersion + 1, OpenerTotalBefore: "50000000", OpenerTotalAfter: "50000000", OpenerHeldBefore: "21000000", OpenerHeldAfter: "21000000",
		OpenerRevBefore: o.Opener.CustodyVersion, OpenerRevAfter: o.Opener.CustodyVersion + 1, OpenerReserveReleased: "0", MakerFilledBefore: o.Opener.FilledRaw, MakerFilledAfter: o.Opener.QtyRaw,
		CloserRiskReleased: o.Closer.RiskRaw, CloserFeeReleased: o.Closer.FeeRaw, OpenerEntryNotional: "100000000", OpenerRiskHeld: 20_000_000, OpenerFeeHeld: 1_000_000}
	b = mixedReviewJSONV1(t, c)
	r.ComponentSHA, r.ComponentBytes = ownerModeDigestV3(b), mixedReviewB64V1(b)
	mv := stockMixedOriginalPoolMovementV1{Version: 1, Kind: "STOCK_MIXED_V3_ORIGINAL_POOL_MOVEMENT", ActionRef: r.ActionRef, EffectID: r.EffectID, NativeTxID: r.NativeTxID,
		ReleaseRef: o.Head.ReleaseRef, ReleaseEpoch: o.Head.ReleaseEpoch, Symbol: o.Head.Symbol, ComponentSHA: r.ComponentSHA, PoolOwner: c.PoolOwner, PoolCustodyRef: c.PoolCustodyRef, PoolFunded: c.PoolFunded, PoolBeforeSHA: c.PoolBeforeSHA, PoolAfterSHA: c.PoolAfterSHA,
		PoolVersionBefore: c.PoolVersionBefore, PoolVersionAfter: c.PoolVersionAfter, PoolPrincipalBefore: c.PoolPrincipalBefore, PoolPrincipalAfter: c.PoolPrincipalAfter, CloserPnL: c.CloserPnL, CloserRiskReleased: c.CloserRiskReleased}
	b = mixedReviewJSONV1(t, mv)
	r.PoolMovementSHA, r.PoolMovementBytes = ownerModeDigestV3(b), mixedReviewB64V1(b)
	rec := stockMixedOriginalReceiptV1{1, "STOCK_MIXED_V3_RECEIPT", "COMMITTED", r.ActionRef, r.EffectID, d.plan.TradeID, r.PlanSHA, r.ComponentSHA, o.QtyRaw, o.PriceRaw, 110, r.NativeTxID}
	b = mixedReviewJSONV1(t, rec)
	r.ReceiptSHA, r.ReceiptBytes = ownerModeDigestV3(b), mixedReviewB64V1(b)
	ev := stockMixedOriginalEventV1{1, "STOCK_MIXED_V3_OUTCOME", r.ActionRef, r.EffectID, o.Head.ReleaseRef, o.Head.ReleaseEpoch, o.Head.Symbol, r.PlanSHA, r.ReceiptSHA, r.OriginalGrantSHA, r.MixedPublicationSHA, r.DispatchNo, r.NativeTxID}
	b = mixedReviewJSONV1(t, ev)
	r.EventSHA, r.EventBytes = ownerModeDigestV3(b), mixedReviewB64V1(b)

	// Generate the fixture native postimages from the actual synthetic signed
	// preimages. These stand-in bytes test the verifier, never native SQL.
	advances := []stockMixedOriginalAdvanceV1{}
	cps := []stockMixedOriginalScopeCheckpointV1{}
	for i, p := range d.pins.ScopeCheckpoints {
		orig := d.raw.Scopes[i]
		checkpoint := stockMixedOriginalScopeCheckpointV1{p.Symbol, p.CheckpointSignerRef, ownerModeDigestV3(p.CheckpointSigner), mixedReviewB64V1(orig.CheckpointOriginal), mixedReviewB64V1(orig.CheckpointSignature)}
		cps = append(cps, checkpoint)
		before, e := VerifyNativePlanPrestateV1(p, orig.ReaderOriginal, orig.CheckpointOriginal, orig.CheckpointSignature, 110)
		if e != nil {
			t.Fatal(e)
		}
		var sourceRead nativePlanPrestateReadV1
		if json.Unmarshal(orig.ReaderOriginal, &sourceRead) != nil {
			t.Fatal("bad pre read")
		}
		cust := []ownerModeRecoveryCustodyV3{}
		for _, row := range before.custody {
			switch row.OwnerID {
			case o.Closer.OwnerID:
				row.Version, row.CustodySHA256 = c.CloserRevAfter, c.CloserCustodyAfterSHA
			case o.Opener.Account:
				row.Version, row.CustodySHA256 = c.OpenerRevAfter, c.OpenerCustodyAfterSHA
			case c.PoolOwner:
				row.Version, row.CustodySHA256 = c.PoolVersionAfter, c.PoolAfterSHA
			}
			cust = append(cust, row)
		}
		sort.Slice(cust, func(i, j int) bool { return cust[i].OwnerID < cust[j].OwnerID })
		bookRows := []OwnerModeRecoveryBookRowV3{}
		for _, row := range before.currentRows {
			if row.ID != o.Opener.ID {
				bookRows = append(bookRows, row)
			}
		}
		bookSeq := p.BookSequence
		dispatch := int64(0)
		effects := []ownerModeRecoveryEffectV3{}
		outcomes := []ownerModeRecoveryOutcomeV3{}
		events := []ownerModeRecoveryEventV3{}
		lots := []ownerModeRecoveryLotV3{}
		target := p.Symbol == o.Head.Symbol
		if target {
			bookSeq++
			dispatch++
			effects = append(effects, ownerModeRecoveryEffectV3{r.EffectID, r.PlanSHA, r.ReceiptSHA})
			outcomes = append(outcomes, ownerModeRecoveryOutcomeV3{r.PlanSHA, r.ReceiptSHA})
			events = append(events, ownerModeRecoveryEventV3{r.PlanSHA, r.EventSHA})
			lots = append(lots, ownerModeRecoveryLotV3{ID: c.OpenerLot, Account: o.Opener.Account, Side: o.Closer.Side, QtyRaw: o.QtyRaw, EntryPriceRaw: o.PriceRaw, EntryNotionalRaw: json.Number(c.OpenerEntryNotional), RiskRaw: c.OpenerRiskHeld, FeeRaw: c.OpenerFeeHeld, Version: 1, OriginOrderID: o.Opener.ID})
		}
		book := mixedReviewJSONV1(t, map[string]any{"version": 3, "releaseRef": p.ReleaseRef, "releaseEpoch": p.ReleaseEpoch, "symbol": p.Symbol, "bookSequence": bookSeq, "orders": bookRows})
		if !target {
			book, _ = base64.StdEncoding.DecodeString(sourceRead.BookBytes)
		}
		bookSHA := ownerModeDigestV3(book)
		source := mixedReviewJSONV1(t, map[string]any{"version": 3, "releaseRef": p.ReleaseRef, "releaseEpoch": p.ReleaseEpoch, "symbol": p.Symbol, "writerId": p.WriterID, "writerGeneration": p.WriterGeneration, "sourceSequence": p.SourceSequence + 1, "bookSequence": bookSeq, "bookSha256": bookSHA,
			"custody": cust, "positions": lots, "effects": effects, "outcomes": outcomes, "outbox": events})
		sourceSHA := ownerModeDigestV3(source)
		advances = append(advances, stockMixedOriginalAdvanceV1{Symbol: p.Symbol, NativeTxID: r.NativeTxID, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, LeaseSHA: p.LeaseSHA256, CheckpointRef: p.CheckpointRef, CheckpointManifestSHA: ownerModeDigestV3(orig.CheckpointOriginal), PreSourceSequence: p.SourceSequence, PostSourceSequence: p.SourceSequence + 1, PreSourceSHA: p.SourceSHA256, PostSourceSHA: sourceSHA,
			PreBookSequence: p.BookSequence, PostBookSequence: bookSeq, PreBookSHA: p.BookSHA256, PostBookSHA: bookSHA, PreDispatchSequence: 0, PostDispatchSequence: dispatch})
		if !target {
			continue
		}
		r.OriginalCheckpoint = mixedReviewSignedDocV1(t, OwnerFeeSignerPinV1{p.CheckpointSignerRef, p.CheckpointSigner}, StockMixedSignedRawV1{orig.CheckpointOriginal, orig.CheckpointSignature})
		r.PreSourceSequence, r.PreBookSequence, r.PreSourceSHA, r.PreBookSHA = p.SourceSequence, p.BookSequence, p.SourceSHA256, p.BookSHA256
		r.PostSourceSequence, r.PostBookSequence, r.PostSourceSHA, r.PostBookSHA = p.SourceSequence+1, bookSeq, sourceSHA, bookSHA
		r.PostSourceBytes, r.PostBookBytes = mixedReviewB64V1(source), mixedReviewB64V1(book)
		r.CurrentSourceBytes, r.CurrentBookBytes = r.PostSourceBytes, r.PostBookBytes
		cpPin, cpKey := v8FixtureSigner(10, "mixed-current-reader-checkpoint")
		p.CheckpointSignerRef, p.CheckpointSigner = cpPin.Ref, cpPin.Key
		p.CheckpointRef, p.SourceSequence, p.SourceSHA256, p.BookSequence, p.BookSHA256, p.ExpiresUnix = "mixed-later-checkpoint", r.PostSourceSequence, sourceSHA, bookSeq, bookSHA, 165
		f.p.Current = p
		cp := mixedReviewJSONV1(t, NativePlanCheckpointV1{Version: 3, CheckpointRef: p.CheckpointRef, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: p.SourceSequence, BookSequence: p.BookSequence, SourceSHA256: p.SourceSHA256, BookSHA256: p.BookSHA256, ObservedUnix: 130, ExpiresUnix: 160})
		r.CurrentCheckpoint = mixedReviewSignedDocV1(t, cpPin, StockMixedSignedRawV1{cp, ed25519.Sign(cpKey, append([]byte(nativeStockCheckpointDomainV1), cp...))})
		h := stockMixedReviewHeadV1{p.ReleaseRef, p.ReleaseEpoch, p.Symbol, p.WriterID, p.WriterGeneration, p.LeaseSHA256, p.CheckpointRef, p.SourceSequence, p.BookSequence, p.SourceSHA256, p.BookSHA256, dispatch}
		f.a.CurrentHead = h
		r.CurrentHead = mixedReviewJSONV1(t, h)
	}
	r.OriginalScopeCheckpoints = mixedReviewJSONV1(t, cps)
	r.ScopeAdvances = mixedReviewJSONV1(t, advances)
	r.ScopeAdvancesSHA, r.ScopeAdvancesBytes = ownerModeDigestV3(r.ScopeAdvances), mixedReviewB64V1(r.ScopeAdvances)
	f.a = StockMixedOriginalApprovalV1{Version: 1, Kind: "STOCK_MIXED_V3_ORIGINAL_REVIEW_APPROVAL", ActionRef: r.ActionRef, EffectID: r.EffectID, CurrentHead: f.a.CurrentHead,
		ObservationSHA: r.ObservationSHA, PlanSHA: r.PlanSHA, ComponentSHA: r.ComponentSHA, ReceiptSHA: r.ReceiptSHA, EventSHA: r.EventSHA, MixedPublicationSHA: r.MixedPublicationSHA, LockedPreflightSHA: r.LockedPreflightSHA, ScopeAdvancesSHA: r.ScopeAdvancesSHA, ExecutionProofRosterSHA: r.ExecutionProofRosterSHA, PoolMovementSHA: r.PoolMovementSHA,
		OriginalGrantSHA: r.OriginalGrantSHA, OriginalGrantEpoch: r.OriginalGrantEpoch, Destination: r.Destination, PreviousDispatch: 0, PrefixSHA: r.PrefixSHA, DispatchNo: r.DispatchNo, ReaderRole: StockMixedPublicationReaderRoleV1, SignerRef: f.p.Reviewer.Ref, ApprovedUntilUnix: 155}
	return f
}
func TestStockMixedOriginalExactRetainedV1(t *testing.T) {
	f := newMixedOriginalFixtureV1(t)
	out, e := VerifyStockMixedOriginalV1(f.p, f.seal(t), f.originals, 140)
	if e != nil {
		t.Fatal("fully bound synthetic original did not verify", e)
	}
	receipt, ok := out.OriginalReceipt(141)
	original, _ := base64.StdEncoding.DecodeString(f.r.ReceiptBytes)
	if !ok || !bytes.Equal(receipt, original) {
		t.Fatal("original receipt bytes changed")
	}
	receipt[0] = 'X'
	again, ok := out.OriginalReceipt(142)
	if !ok || !bytes.Equal(again, original) {
		t.Fatal("mutable original")
	}
	if _, ok := out.OriginalReceipt(155); ok {
		t.Fatal("expired read escaped")
	}
	if _, ok := (VerifiedStockMixedOriginalV1{}).OriginalReceipt(140); ok {
		t.Fatal("forged zero original escaped")
	}
}
func TestStockMixedOriginalHoldsTamperedProofsV1(t *testing.T) {
	for _, name := range []string{"ack", "grant", "unsigned sibling digest", "signed sibling rewind", "missing original", "review alias", "expired approval", "pool one atom", "stale current", "different original role"} {
		t.Run(name, func(t *testing.T) {
			f := newMixedOriginalFixtureV1(t)
			switch name {
			case "ack":
				f.r.Acknowledged = true
			case "grant":
				f.r.OriginalGrantDigestProved = true
			case "unsigned sibling digest":
				var x []stockMixedOriginalAdvanceV1
				_ = json.Unmarshal(f.r.ScopeAdvances, &x)
				x[0].PostSourceSHA = rnTestHash("replacement")
				f.r.ScopeAdvances = mixedReviewJSONV1(t, x)
			case "signed sibling rewind":
				var x []stockMixedOriginalAdvanceV1
				_ = json.Unmarshal(f.r.ScopeAdvances, &x)
				x[0].PostSourceSequence = x[0].PreSourceSequence
				f.r.ScopeAdvances = mixedReviewJSONV1(t, x)
				f.r.ScopeAdvancesSHA, f.r.ScopeAdvancesBytes = ownerModeDigestV3(f.r.ScopeAdvances), mixedReviewB64V1(f.r.ScopeAdvances)
				f.a.ScopeAdvancesSHA = f.r.ScopeAdvancesSHA
			case "missing original":
				f.originals[0].ReaderOriginal = nil
			case "review alias":
				f.p.Reviewer, f.reviewKey = v8FixtureSigner(5, f.p.Intake.Maker.Ref)
				f.r.ReviewSignerRef, f.r.ReviewSignerKeySHA = f.p.Reviewer.Ref, ownerModeDigestV3(f.p.Reviewer.Key)
				f.a.SignerRef = f.p.Reviewer.Ref
			case "expired approval":
				f.a.ApprovedUntilUnix = 140
			case "pool one atom":
				b, _ := base64.StdEncoding.DecodeString(f.r.PoolMovementBytes)
				var m stockMixedOriginalPoolMovementV1
				_ = json.Unmarshal(b, &m)
				m.PoolPrincipalBefore--
				b = mixedReviewJSONV1(t, m)
				f.r.PoolMovementBytes, f.r.PoolMovementSHA = mixedReviewB64V1(b), ownerModeDigestV3(b)
				f.a.PoolMovementSHA = f.r.PoolMovementSHA
			case "stale current":
				f.a.CurrentHead.SourceSequence--
				f.p.Current.SourceSequence--
				f.r.CurrentHead = mixedReviewJSONV1(t, f.a.CurrentHead)
			case "different original role":
				var x []stockMixedOriginalScopeCheckpointV1
				_ = json.Unmarshal(f.r.OriginalScopeCheckpoints, &x)
				x[0].SignerRef = "replacement"
				f.r.OriginalScopeCheckpoints = mixedReviewJSONV1(t, x)
			}
			if _, e := VerifyStockMixedOriginalV1(f.p, f.seal(t), f.originals, 140); e == nil {
				t.Fatal("tampering admitted")
			}
		})
	}
}
func TestStockMixedOriginalPoolMathExactAtomsV1(t *testing.T) {
	for _, tc := range []struct {
		name                                                 string
		before, after, surplusBefore, surplusAfter, pnl, cap int64
		want                                                 bool
	}{
		{"profit exact", 20_000_000, 0, 0, 0, 20_000_000, 20_000_000, true},
		{"profit one atom", 19_999_999, 0, 0, 0, 20_000_000, 20_000_000, false},
		{"profit surplus first", 15, 12, 7, 0, 10, 15, true},
		{"profit wrong order", 15, 5, 7, 7, 10, 15, false},
		{"loss cap replenishment", 8, 10, 0, 3, -5, 10, true},
		{"loss cap bypass", 8, 13, 0, 0, -5, 10, false},
		{"loss above closer", 8, 10, 0, 9, -11, 10, false},
		{"loss already full", 10, 10, 2, 7, -5, 10, true},
		{"invalid pre surplus below cap", 8, 10, 1, 4, -5, 10, false},
		{"invalid funded zero", 0, 0, 0, 0, 0, 0, false},
		{"zero conserved", 10, 10, 5, 5, 0, 10, true},
		{"zero sum overflow", math.MaxInt64, math.MaxInt64, 1, 1, 0, math.MaxInt64, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := stockMixedOriginalPoolMovementV1{PoolFunded: tc.cap, PoolVersionBefore: 2, PoolVersionAfter: 3, PoolBeforeSHA: rnTestHash("before"), PoolAfterSHA: rnTestHash("after"), PoolPrincipalBefore: tc.before, PoolPrincipalAfter: tc.after, PoolSurplusBefore: tc.surplusBefore, PoolSurplusAfter: tc.surplusAfter, CloserPnL: tc.pnl, CloserRiskReleased: 10}
			if tc.pnl > 0 {
				m.CloserRiskReleased = 20_000_000
			}
			if tc.pnl == 0 {
				m.PoolVersionAfter = m.PoolVersionBefore
				m.PoolAfterSHA = m.PoolBeforeSHA
			}

			if stockMixedPoolMathV1(m) != tc.want {
				t.Fatal("wrong exact atom settlement", strconv.FormatInt(tc.pnl, 10))
			}
		})
	}
}

func TestStockMixedOriginalPhysicalPrefixNativeEnumV1(t *testing.T) {
	prior := ownerModeRecoveryEventV3{rnTestHash("prior plan"), rnTestHash("prior event")}
	after := ownerModeRecoveryEventV3{rnTestHash("mixed plan"), rnTestHash("mixed event")}
	source := func(events []ownerModeRecoveryEventV3) []byte {
		return mixedReviewJSONV1(t, map[string]any{"version": 3, "releaseRef": "fixture", "releaseEpoch": 1, "symbol": "BTC-BI2XUSD", "writerId": "writer", "writerGeneration": 2, "sourceSequence": 2, "bookSequence": 2, "bookSha256": rnTestHash("book"), "custody": []any{}, "positions": []any{}, "effects": []any{}, "outcomes": []any{}, "outbox": events})
	}
	before := source([]ownerModeRecoveryEventV3{prior})
	post := source([]ownerModeRecoveryEventV3{prior, after})
	valid := stockMixedOriginalPrefixV1{1, "EXIT_MIXED_CLOSE_OPEN", prior.EventSHA256, prior.PlanSHA256, "3"}
	r := stockMixedOriginalReadV1{PlanSHA: after.PlanSHA256, EventSHA: after.EventSHA256}
	a := StockMixedOriginalApprovalV1{PreviousDispatch: 1, PreviousEventSHA: prior.EventSHA256}
	verify := func(row stockMixedOriginalPrefixV1) bool {
		return stockMixedOriginalPrefixCheckV1(before, post, post, mixedReviewJSONV1(t, []stockMixedOriginalPrefixV1{row}), r, a)
	}
	if !verify(valid) {
		t.Fatal("exact native prefix did not verify")
	}
	for _, x := range []stockMixedOriginalPrefixV1{
		{1, "EXIT_UNSUPPORTED", prior.EventSHA256, prior.PlanSHA256, "3"},
		{1, "EXIT_OWNER", prior.EventSHA256, prior.PlanSHA256, "1"},
		{1, "EXIT_OWNER", prior.EventSHA256, prior.PlanSHA256, "2"},
		{2, "EXIT_OWNER", prior.EventSHA256, prior.PlanSHA256, "3"},
	} {
		if verify(x) {
			t.Fatal("invalid native prefix accepted", x)
		}
	}
	f := newMixedOriginalFixtureV1(t)
	f.r.NativeTxID = "2"
	if _, err := VerifyStockMixedOriginalV1(f.p, f.seal(t), f.originals, 140); err == nil {
		t.Fatal("special xid2 accepted")
	}
}
