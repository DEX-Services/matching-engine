package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"sort"
	"time"

	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

type manualRoundTripFuncV1 func(*http.Request) (*http.Response, error)

func (f manualRoundTripFuncV1) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestStockMixedManualReceiptVerification(t *testing.T) {
	f, p, a, k := stockMixedPreadmitFixtureV1(t, "LONG")
	signed := stockMixedPreadmitSignV1(t, &p, a, k)
	v, e := VerifyStockMixedPreadmissionV1(p, f.raw, signed, 110)
	expected, ok := v.NativeAdmission(110)
	if e != nil || !ok {
		t.Fatal("fixture", e)
	}
	var o StockMixedBookObservationV1
	if !ownerModeDecodeV3(expected.Intake.ObservationOriginal, &o, 16384) {
		t.Fatal("observation")
	}
	base := StockMixedManualPrivateReceiptV1{1, StockMixedManualReceiptKindV1, StockMixedManualReceiptStatusCommittedV1, expected.Intake.ActionRef, expected.Intake.EffectID, expected.Intake.TradeID, expected.Approval.PlanSHA256, strings.Repeat("b", 64), o.QtyRaw, o.PriceRaw, 110, "101"}
	request, _ := json.Marshal(StockMixedManualPrivateExecuteRequestV1{1, f.raw, signed})
	if ownerModeDigestV3(request) != "435c0bbbbf945d39d484340c204ced1010cef43202abc0800d50e8f0f70b003c" || len(request) != 55961 {
		t.Fatal("canonical request golden mismatch")
	}
	b, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	if ownerModeDigestV3(b) != "1e697d82980caa216ae7de4694e62beac1909b0f424fac6bfbe7ec914f589720" || len(b) != 518 {
		t.Fatalf("canonical receipt golden mismatch %s %d", ownerModeDigestV3(b), len(b))
	}
	if got, ok := VerifyStockMixedManualPrivateReceiptV1(b, expected, 110); !ok || got != base {
		t.Fatal("valid receipt rejected")
	}
	t.Run("jsonb-reordered-keys", func(t *testing.T) {
		var fields map[string]json.RawMessage
		if json.Unmarshal(b, &fields) != nil {
			t.Fatal("receipt fixture")
		}
		reversed, _ := json.Marshal(fields)
		reordered := string(reversed)

		if got, ok := VerifyStockMixedManualPrivateReceiptV1([]byte(reordered), expected, 110); !ok || got != base {
			t.Fatal("order-independent JSONB receipt rejected")
		}
	})
	t.Run("folded-nativeTxId-rejected", func(t *testing.T) {
		folded := bytes.Replace(b, []byte(`"nativeTxID"`), []byte(`"nativeTxId"`), 1)
		if _, ok := VerifyStockMixedManualPrivateReceiptV1(folded, expected, 110); ok {
			t.Fatal("wrong-case nativeTxId accepted")
		}
	})
	for name, altered := range map[string][]byte{
		"escaped-key":    bytes.Replace(b, []byte(`"nativeTxID"`), []byte(`"nativeTx\u0049D"`), 1),
		"escaped-scalar": bytes.Replace(b, []byte(`"COMMITTED"`), []byte(`"COMMITTE\u0044"`), 1),
		"null-scalar":    bytes.Replace(b, []byte(`"COMMITTED"`), []byte(`null`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(altered, b) {
				t.Fatal("fixture unchanged")
			}
			if _, ok := VerifyStockMixedManualPrivateReceiptV1(altered, expected, 110); ok {
				t.Fatal("noncanonical accepted")
			}
		})
	}
	t.Run("approval-original-mismatch", func(t *testing.T) {
		x := expected
		x.ApprovalRaw.Original = bytes.Clone(x.ApprovalRaw.Original)
		x.ApprovalRaw.Original[0] = 'X'
		if _, ok := VerifyStockMixedManualPrivateReceiptV1(b, x, 110); ok {
			t.Fatal("altered verified transfer accepted")
		}
	})
	t.Run("expired-now-rejected", func(t *testing.T) {
		if _, ok := VerifyStockMixedManualPrivateReceiptV1(b, expected, 200); ok {
			t.Fatal("expired approval clock accepted")
		}
	})
	for name, fn := range map[string]func(*StockMixedManualPrivateReceiptV1){
		"status":         func(r *StockMixedManualPrivateReceiptV1) { r.Status = "FAILED" },
		"action":         func(r *StockMixedManualPrivateReceiptV1) { r.ActionRef += "x" },
		"effect":         func(r *StockMixedManualPrivateReceiptV1) { r.EffectID += "x" },
		"trade":          func(r *StockMixedManualPrivateReceiptV1) { r.TradeID += "x" },
		"plan":           func(r *StockMixedManualPrivateReceiptV1) { r.PlanSHA256 = strings.Repeat("c", 64) },
		"component-zero": func(r *StockMixedManualPrivateReceiptV1) { r.ComponentSHA256 = strings.Repeat("0", 64) },
		"qty":            func(r *StockMixedManualPrivateReceiptV1) { r.QtyRaw = 9999999 },
		"price":          func(r *StockMixedManualPrivateReceiptV1) { r.PriceRaw = 50000001 },
		"xid-two":        func(r *StockMixedManualPrivateReceiptV1) { r.NativeTxID = "2" },
		"xid-zero":       func(r *StockMixedManualPrivateReceiptV1) { r.NativeTxID = "0" },
		"decision":       func(r *StockMixedManualPrivateReceiptV1) { r.DecisionUnix = 200 },
	} {
		t.Run(name, func(t *testing.T) {
			r := base
			fn(&r)
			mb, _ := json.Marshal(r)
			if _, ok := VerifyStockMixedManualPrivateReceiptV1(mb, expected, 110); ok {
				t.Fatalf("mutated receipt %s accepted", name)
			}
		})
	}
}

func newManualSameWorldOriginalV1(t *testing.T, current stockMixedCurrentFixtureV1, now int64) mixedOriginalFixtureV1 {
	t.Helper()
	d := mixedIntakeFixtureV1{pins: current.config.Preadmission.Intake, raw: current.raw}
	d.raw.Scopes = current.originals
	if !ownerModeDecodeV3(d.raw.Pool.Original, &d.pool, 8192) || !ownerModeDecodeV3(d.raw.Plan.Original, &d.plan, 16384) {
		t.Fatal("same world original plan and pool")
	}
	proof, e := VerifyStockMixedIntakeV1(d.pins, d.raw, now)
	if e != nil {
		t.Fatal(e)
	}
	inv, ok := proof.NativeInvocation(now)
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
	f.p.Reviewer, f.reviewKey = v8FixtureSigner(96, "mixed-original-reviewer")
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
	rec := stockMixedOriginalReceiptV1{1, "STOCK_MIXED_V3_RECEIPT", "COMMITTED", r.ActionRef, r.EffectID, d.plan.TradeID, r.PlanSHA, r.ComponentSHA, o.QtyRaw, o.PriceRaw, now, r.NativeTxID}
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
		before, e := VerifyNativePlanPrestateV1(p, orig.ReaderOriginal, orig.CheckpointOriginal, orig.CheckpointSignature, now)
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
		p.CheckpointRef, p.SourceSequence, p.SourceSHA256, p.BookSequence, p.BookSHA256, p.ExpiresUnix = "mixed-later-checkpoint", r.PostSourceSequence, sourceSHA, bookSeq, bookSHA, now+55
		f.p.Current = p
		cp := mixedReviewJSONV1(t, NativePlanCheckpointV1{Version: 3, CheckpointRef: p.CheckpointRef, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: p.SourceSequence, BookSequence: p.BookSequence, SourceSHA256: p.SourceSHA256, BookSHA256: p.BookSHA256, ObservedUnix: now, ExpiresUnix: now + 50})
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
		OriginalGrantSHA: r.OriginalGrantSHA, OriginalGrantEpoch: r.OriginalGrantEpoch, Destination: r.Destination, PreviousDispatch: 0, PrefixSHA: r.PrefixSHA, DispatchNo: r.DispatchNo, ReaderRole: StockMixedPublicationReaderRoleV1, SignerRef: f.p.Reviewer.Ref, ApprovedUntilUnix: now + 45}
	return f
}

type manualActualFixtureV1 struct {
	client            *StockMixedManualClientV1
	config            StockMixedManualClientConfigV1
	readerCfg         StockMixedOriginalClientConfigV1
	prepared          StockMixedPreparedCurrentV1
	actual            mixedOriginalFixtureV1
	receipt, original []byte
}

func manualActualFixtureTestV1(t *testing.T) manualActualFixtureV1 {
	t.Helper()
	f := newStockMixedCurrentFixtureV1(t, "LONG")
	prep, e := NewStockMixedCurrentPreparerV1(f.config)
	if e != nil {
		t.Fatal(e)
	}
	defer prep.Close()
	reads := installMixedCurrentFixtureReadsV1(t, prep, f, nil)
	prepared, e := prep.PrepareCurrent(t.Context(), f.raw, f.approval)
	if e != nil || len(*reads) != 18 {
		t.Fatal("actual prepared", e, len(*reads))
	}
	now := time.Now().UTC().Unix()
	n, ok := prepared.NativeAdmission(now)
	if !ok {
		t.Fatal("verification expired")
	}
	h := f.config.Preadmission.Intake.Book.Head
	wt, w := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/mixed/native-writer", 94, h.WriterID, h.Symbol)
	rt, r := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/mixed/independent-reader", 93, h.WriterID, h.Symbol)
	_, server := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/mixed/native-server", 95, h.WriterID, h.Symbol)
	wt.WalletURI = server.URI
	rt.WalletURI = server.URI
	cfg := StockMixedManualClientConfigV1{wt, f.config.Preadmission, server.SPKISHA256, w.CertificateSHA256, w.SPKISHA256, r.URI, r.CertificateSHA256, r.SPKISHA256}
	client, e := NewStockMixedManualClientV1(cfg)
	if e != nil {
		t.Fatal("actual constructed execution peer", e)
	}
	t.Cleanup(client.Close)
	tr := client.http.Transport.(*http.Transport)
	if !tr.DisableKeepAlives || tr.ForceAttemptHTTP2 || !tr.Protocols.HTTP1() || tr.Protocols.HTTP2() || client.http.CheckRedirect == nil {
		t.Fatal("replay protections")
	}
	actual := newManualSameWorldOriginalV1(t, f, now)
	original := actual.seal(t)
	receipt, _ := base64.StdEncoding.DecodeString(actual.r.ReceiptBytes)
	if _, ok := VerifyStockMixedOriginalV1(actual.p, original, actual.originals, now); ok != nil {
		t.Fatal("genuine signed same-world original", ok)
	}
	if _, ok := VerifyStockMixedManualPrivateReceiptV1(receipt, n, now); !ok {
		t.Fatal("exact original execution receipt")
	}
	approval, _ := base64.StdEncoding.DecodeString(actual.r.ReviewBytes)
	sig, _ := base64.StdEncoding.DecodeString(actual.r.ReviewSignature)
	rc := StockMixedOriginalClientConfigV1{rt, actual.p, approval, sig, actual.originals, server.SPKISHA256, r.CertificateSHA256, r.SPKISHA256, w.URI, w.CertificateSHA256, w.SPKISHA256}
	return manualActualFixtureV1{client, cfg, rc, prepared, actual, receipt, original}
}
func TestStockMixedManualClientActualSingleAttempt(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(map[bool]string{false: "committed", true: "lostACK"}[lost], func(t *testing.T) {
			f := manualActualFixtureTestV1(t)
			var hits, success, unknown atomic.Int32
			raw, approval, ok := f.prepared.Originals(time.Now().Unix())
			if !ok {
				t.Fatal("fixture")
			}
			expected, _ := json.Marshal(StockMixedManualPrivateExecuteRequestV1{1, raw, approval})
			f.client.http.Transport = manualRoundTripFuncV1(func(r *http.Request) (*http.Response, error) {
				hits.Add(1)
				b, e := io.ReadAll(r.Body)
				if e != nil || !bytes.Equal(b, expected) || r.GetBody != nil || r.Method != http.MethodPost || r.URL.String() != f.client.target || r.Header.Get("Content-Type") != "application/json" || len(r.Header) != 1 {
					t.Error("not exact nonreplaying prepared request")
				}
				if lost {
					return nil, errors.New("synthetic lost ACK")
				}
				return syntheticMixedHTTPReplyV1(f.receipt), nil
			})
			var wg sync.WaitGroup
			for i := 0; i < 8; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					_, b, e := f.client.ExecutePrepared(context.Background(), f.prepared)
					if e == nil {
						success.Add(1)
						if !bytes.Equal(b, f.receipt) {
							t.Error("receipt bytes")
						}
					} else if e == ErrUnknown {
						unknown.Add(1)
					}
				}()
			}
			wg.Wait()
			if hits.Load() != 1 || (!lost && success.Load() != 1) || (lost && unknown.Load() != 1) {
				t.Fatalf("one actual dispatch: hits=%d ok=%d unknown=%d", hits.Load(), success.Load(), unknown.Load())
			}
			if _, _, e := f.client.ExecutePrepared(t.Context(), f.prepared); e != ErrAuthority || hits.Load() != 1 {
				t.Fatal("retry sent")
			}
			reader, e := NewStockMixedManualRecoveryReaderV1(f.readerCfg)
			if e != nil {
				t.Fatal("actual independent reader", e)
			}
			defer reader.Close()
			reads := 0
			reader.reader.http.Transport = manualRoundTripFuncV1(func(r *http.Request) (*http.Response, error) {
				reads++
				want, _ := json.Marshal(StockMixedOriginalPrivateReadRequestV1{f.actual.a.CurrentHead.Symbol, f.actual.a.ActionRef, f.actual.p.ApprovalSHA256})
				b, e := io.ReadAll(r.Body)
				if e != nil || !bytes.Equal(b, want) || r.Method != http.MethodPost || r.GetBody != nil || r.URL.String() != reader.reader.target || len(r.Header) != 1 {
					t.Fatal("wrong actual original-read selector")
				}
				return syntheticMixedHTTPReplyV1(f.original), nil
			})
			for _, mutate := range []func() func(){
				func() func() {
					old := reader.serverSPKI
					reader.serverSPKI = strings.Repeat("a", 64)
					return func() { reader.serverSPKI = old }
				},
				func() func() {
					old := reader.readerCert
					reader.readerCert = strings.Repeat("a", 64)
					return func() { reader.readerCert = old }
				},
				func() func() {
					old := reader.writerURI
					reader.writerURI += "x"
					return func() { reader.writerURI = old }
				},
				func() func() {
					old := reader.reader.approval.ObservationSHA
					reader.reader.approval.ObservationSHA = strings.Repeat("a", 64)
					return func() { reader.reader.approval.ObservationSHA = old }
				},
				func() func() {
					old := reader.reader.approval.PlanSHA
					reader.reader.approval.PlanSHA = strings.Repeat("a", 64)
					return func() { reader.reader.approval.PlanSHA = old }
				},
				func() func() {
					old := reader.reader.approval.ExecutionProofRosterSHA
					reader.reader.approval.ExecutionProofRosterSHA = strings.Repeat("a", 64)
					return func() { reader.reader.approval.ExecutionProofRosterSHA = old }
				},
				func() func() {
					old := reader.reader.retained[8].CheckpointSignature
					reader.reader.retained[8].CheckpointSignature = append(bytes.Clone(old), 1)
					return func() { reader.reader.retained[8].CheckpointSignature = old }
				},
			} {
				restore := mutate()
				if _, e := f.client.RecoverOriginal(t.Context(), reader); e != ErrAuthority || reads != 0 {
					t.Fatal("wrong attempt escaped before I/O", e, reads)
				}
				restore()
			}
			if f.actual.a.CurrentHead.SourceSequence <= f.client.expected.Intake.Head.SourceSequence {
				t.Fatal("not advanced current head")
			}
			got, e := f.client.RecoverOriginal(t.Context(), reader)
			b, ok := got.OriginalReceipt(time.Now().Unix())
			if e != nil || !ok || reads != 2 || !bytes.Equal(b, f.receipt) || hits.Load() != 1 {
				t.Fatal("exact recovery from advanced head", e, reads, hits.Load())
			}
		})
	}
}
func TestStockMixedManualClientRefusesExpiredWrongTrustAndBeforeAttempt(t *testing.T) {
	f := manualActualFixtureTestV1(t)
	var hits int
	f.client.http.Transport = manualRoundTripFuncV1(func(*http.Request) (*http.Response, error) { hits++; return nil, errors.New("must not send") })
	reader, e := NewStockMixedManualRecoveryReaderV1(f.readerCfg)
	if e != nil {
		t.Fatal(e)
	}
	defer reader.Close()
	if _, e := f.client.RecoverOriginal(t.Context(), reader); e != ErrAuthority {
		t.Fatal("recovery before attempt")
	}
	wrong := newStockMixedCurrentFixtureV1(t, "SHORT")
	w, e := NewStockMixedCurrentPreparerV1(wrong.config)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	installMixedCurrentFixtureReadsV1(t, w, wrong, nil)
	prep, e := w.PrepareCurrent(t.Context(), wrong.raw, wrong.approval)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = f.client.ExecutePrepared(t.Context(), prep); e != ErrAuthority || f.client.attempted || hits != 0 {
		t.Fatal("wrong trust escaped")
	}
	f.client.clock = func() int64 { return f.prepared.verified.native.Approval.ExpiresUnix }
	if _, _, e = f.client.ExecutePrepared(t.Context(), f.prepared); e != ErrAuthority || f.client.attempted || hits != 0 {
		t.Fatal("expired escaped")
	}
}

func TestStockMixedManualRequestAggregateBoundV1(t *testing.T) {
	empty := []byte{}
	z := StockMixedSignedRawV1{Original: empty, Signature: empty}
	scopes := make([]StockMixedScopeRawV1, 9)
	for i := range scopes {
		scopes[i] = StockMixedScopeRawV1{ReaderOriginal: empty, CheckpointOriginal: empty, CheckpointSignature: empty}
	}
	raw := StockMixedIntakeRawV1{Observation: empty, Inventory: empty, Close: z, Absence: z, Maker: z, Pool: z, Publication: z, Plan: z, Scopes: scopes}
	frame, e := json.Marshal(StockMixedManualPrivateExecuteRequestV1{1, raw, z})
	if e != nil || len(frame) != stockMixedManualRequestFramingV1 {
		t.Fatal("canonical framing")
	}
	f := manualActualFixtureTestV1(t)
	x := f.prepared
	if !stockMixedManualRequestBoundsV1(x.original, x.approval) {
		t.Fatal("valid prepared size")
	}
	x.original.Scopes = append([]StockMixedScopeRawV1(nil), x.original.Scopes...)
	shared := make([]byte, 4<<20)
	for i := range x.original.Scopes {
		x.original.Scopes[i].ReaderOriginal = shared
	}
	if stockMixedManualRequestBoundsV1(x.original, x.approval) {
		t.Fatal("aggregate cap")
	}
	hits := 0
	f.client.http.Transport = manualRoundTripFuncV1(func(*http.Request) (*http.Response, error) { hits++; return nil, errors.New("must not send") })
	if _, _, e := f.client.ExecutePrepared(t.Context(), x); e != ErrAuthority || hits != 0 || f.client.attempted {
		t.Fatal("oversized transfer reached transport")
	}
}
