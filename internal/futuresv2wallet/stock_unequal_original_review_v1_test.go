package futuresv2wallet

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"
)

// Exact signed synthetic old prestate and separate current image. An actual
// affected resting owner's custody changes, an unrelated resting row must
// stay identical. No native DB, real issuer or actual funds.
func TestStockUnequalVerifiedOriginalAndCurrentV1(t *testing.T) {
	p := unequalPlanFixtureV1()
	p.First.LotID = "fixture-long:LONG"
	p.Second.LotID = "fixture-short:SHORT"
	oldL := ownerModeRecoveryCustodyV3{p.First.OwnerID, p.First.CustodyRef, p.First.CustodyVersion, p.First.CustodySHA256}
	oldS := ownerModeRecoveryCustodyV3{p.Second.OwnerID, p.Second.CustodyRef, p.Second.CustodyVersion, p.Second.CustodySHA256}
	oldPool := ownerModeRecoveryCustodyV3{p.Clearing.OwnerID, p.Clearing.CustodyRef, p.Clearing.Version, p.Clearing.CustodySHA256}
	other := ownerModeRecoveryCustodyV3{"other-owner", "other-custody", 2, rnTestHash("actual other custody")}
	makeRow := func(c ownerModeRecoveryCustodyV3, id string, created int64) OwnerModeRecoveryBookRowV3 {
		return OwnerModeRecoveryBookRowV3{ID: OwnerModeOrderIDV3(p.Symbol, p.ReleaseRef, c.OwnerID, id), Account: c.OwnerID, ClientID: id, Side: "LONG", PriceRaw: 9000000000, MaxPriceRaw: 9000000000, QtyRaw: 100000000, FilledRaw: 0, RemainingRaw: 100000000, Leverage: 10, HeldRaw: json.Number("100"), HeldRiskRaw: 100, CreatedNS: created, Version: 3, PolicyRef: "resting-policy", PolicySHA256: rnTestHash("resting policy"), CustodyRef: c.CustodyRef, CustodyVersion: c.Version, CustodySHA256: c.CustodySHA256}
	}
	resting, unrelated := makeRow(oldS, "fixture-resting-short", 1), makeRow(other, "fixture-unrelated", 2)
	preBook := recoveryJSONV3(t, ownerModeRecoveryBookImageV3{Version: 3, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, BookSequence: p.BookSequence, Orders: recoveryRowsV3(t, resting, unrelated)})
	p.BookSHA256 = ownerModeDigestV3(preBook)
	lot := func(x AtomicV3ExitLeg) ownerModeRecoveryLotV3 {
		return ownerModeRecoveryLotV3{ID: x.LotID, Account: x.OwnerID, Side: x.Side, QtyRaw: x.QtyRaw, EntryPriceRaw: p.PriceRaw, EntryNotionalRaw: json.Number(strconv.FormatInt(x.EntryNotionalRaw, 10)), RiskRaw: x.RiskRaw, FeeRaw: x.FeeRaw, Version: x.Version, OriginOrderID: x.OrderID}
	}
	longLot, shortLot := lot(p.First), lot(p.Second)
	oldPlan, oldReceipt, oldEvent := rnTestHash("old actual plan"), rnTestHash("old actual receipt"), rnTestHash("old actual event")
	oldEffect := ownerModeRecoveryEffectV3{"old-actual-effect", oldPlan, oldReceipt}
	oldOutcome := ownerModeRecoveryOutcomeV3{oldPlan, oldReceipt}
	oldOutbox := ownerModeRecoveryEventV3{oldPlan, oldEvent}
	preSrc := recoveryJSONV3(t, ownerModeRecoverySourceImageV3{Version: 3, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: p.SourceSequence, BookSequence: p.BookSequence, BookSHA256: p.BookSHA256, Custody: recoveryRowsV3(t, oldL, oldS, oldPool, other), Positions: recoveryRowsV3(t, longLot, shortLot), Effects: recoveryRowsV3(t, oldEffect), Outcomes: recoveryRowsV3(t, oldOutcome), Outbox: recoveryRowsV3(t, oldOutbox)})
	p.SourceSHA256 = ownerModeDigestV3(preSrc)
	plan, e := EncodeStockUnequalPairedPlanV1(p)
	if e != nil {
		t.Fatal(e)
	}
	m, e := CalculateStockUnequalPairedV1(p)
	if e != nil {
		t.Fatal(e)
	}
	actual := func(l AtomicV3ExitLeg, a StockUnequalLegAllocationV1) StockUnequalLegOriginalV1 {
		return StockUnequalLegOriginalV1{Version: 1, Type: "STOCK_UNEQUAL_PAIRED_LEG_V1", ActionRef: p.ActionRef, Side: l.Side, OwnerID: l.OwnerID, LotID: l.LotID, LotVersionBefore: a.VersionBefore, LotVersionAfter: a.VersionAfter, Terminal: a.Terminal, QtyBeforeRaw: a.QtyBefore, QtyClosedRaw: a.QtyClosed, QtyAfterRaw: a.QtyAfter, BasisBeforeRaw: a.BasisBefore, BasisReleasedRaw: a.BasisReleased, BasisAfterRaw: a.BasisAfter, RiskBeforeRaw: a.RiskBefore, RiskReleasedRaw: a.RiskReleased, RiskAfterRaw: a.RiskAfter, FeeBeforeRaw: a.FeeBefore, FeeReleasedRaw: a.FeeReleased, FeeAfterRaw: a.FeeAfter, PnLRaw: a.PnLRaw, CustodyRef: l.CustodyRef, CustodyVersionBefore: l.CustodyVersion, CustodyVersionAfter: l.CustodyVersion + 1, CustodySHA256Before: l.CustodySHA256, CustodySHA256After: rnTestHash("actual after " + l.OwnerID), TotalBeforeRaw: "100", TotalAfterRaw: strconv.FormatInt(100+a.PnLRaw, 10), HeldBeforeRaw: "20", HeldAfterRaw: strconv.FormatInt(20-a.RiskReleased-a.FeeReleased, 10), NativeTxID: "42"}
	}
	l, s := actual(p.First, m.Long), actual(p.Second, m.Short)
	lr, sr := recoveryJSONV3(t, l), recoveryJSONV3(t, s)
	receipt := StockUnequalReceiptV1{Version: 1, Type: p.Type, Kind: p.Kind, ActionRef: p.ActionRef, EffectID: p.EffectID, PlanSHA256: ownerModeDigestV3(plan), Status: "COMMITTED", WriterGeneration: p.WriterGeneration, DecisionUnix: 105, QtyRaw: p.CloseQtyRaw, LongLotID: p.First.LotID, ShortLotID: p.Second.LotID, TradeID: p.TradeID, PriceRaw: p.PriceRaw, LongPnLRaw: m.Long.PnLRaw, ShortPnLRaw: m.Short.PnLRaw, LongHeldReleased: m.Long.RiskReleased + m.Long.FeeReleased, ShortHeldReleased: m.Short.RiskReleased + m.Short.FeeReleased, PoolPrincipalBefore: p.Clearing.PrincipalRaw, PoolPrincipalAfter: m.PoolPrincipalAfter, PoolSurplusBefore: p.Clearing.SurplusRaw, PoolSurplusAfter: m.PoolSurplusAfter, PoolVersionBefore: p.Clearing.Version, PoolVersionAfter: p.Clearing.Version + 1, LongLeg: lr, ShortLeg: sr, LongLegSHA256: ownerModeDigestV3(lr), ShortLegSHA256: ownerModeDigestV3(sr), NativeTxID: "42"}
	rec := recoveryJSONV3(t, receipt)
	rs := ownerModeDigestV3(rec)
	ev := recoveryJSONV3(t, stockUnequalNativeEventV1{1, StockUnequalPairedTypeV1, "unequal-paired-outcome", p.ReleaseRef, p.ReleaseEpoch, p.Symbol, "fixture-destination", receipt.PlanSHA256, rs, p.WriterID, p.WriterGeneration, receipt.NativeTxID})
	newL := ownerModeRecoveryCustodyV3{l.OwnerID, l.CustodyRef, l.CustodyVersionAfter, l.CustodySHA256After}
	newS := ownerModeRecoveryCustodyV3{s.OwnerID, s.CustodyRef, s.CustodyVersionAfter, s.CustodySHA256After}
	newPool := ownerModeRecoveryCustodyV3{p.Clearing.OwnerID, p.Clearing.CustodyRef, receipt.PoolVersionAfter, rnTestHash("pool actual after")}
	restPost := resting
	restPost.CustodyVersion, restPost.CustodySHA256 = newS.Version, newS.CustodySHA256
	postLot := shortLot
	postLot.Version = *s.LotVersionAfter
	postLot.QtyRaw = s.QtyAfterRaw
	postLot.EntryNotionalRaw = json.Number(strconv.FormatInt(s.BasisAfterRaw, 10))
	postLot.RiskRaw = s.RiskAfterRaw
	postLot.FeeRaw = s.FeeAfterRaw
	lease := rnTestHash("actual original/current same lease")
	buildPost := func(otherRow OwnerModeRecoveryBookRowV3, seq int64) ([]byte, []byte) {
		b := recoveryJSONV3(t, ownerModeRecoveryBookImageV3{Version: 3, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, BookSequence: 2, Orders: recoveryRowsV3(t, restPost, otherRow)})
		src := recoveryJSONV3(t, ownerModeRecoverySourceImageV3{Version: 3, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: seq, BookSequence: 2, BookSHA256: ownerModeDigestV3(b), Custody: recoveryRowsV3(t, newL, newS, newPool, other), Positions: recoveryRowsV3(t, postLot), Effects: recoveryRowsV3(t, oldEffect, ownerModeRecoveryEffectV3{p.EffectID, receipt.PlanSHA256, rs}), Outcomes: recoveryRowsV3(t, oldOutcome, ownerModeRecoveryOutcomeV3{receipt.PlanSHA256, rs}), Outbox: recoveryRowsV3(t, oldOutbox, ownerModeRecoveryEventV3{receipt.PlanSHA256, ownerModeDigestV3(ev)})})
		return src, b
	}
	now := time.Now().UTC().Unix()
	makeState := func(source, book []byte, srcSeq, bookSeq, observed, expiry, at int64, cpRef string, key byte) (NativePlanVerifiedPrestateV1, []byte, []byte) {
		cp := NativePlanCheckpointV1{Version: 3, CheckpointRef: cpRef, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: srcSeq, BookSequence: bookSeq, SourceSHA256: ownerModeDigestV3(source), BookSHA256: ownerModeDigestV3(book), ObservedUnix: observed, ExpiresUnix: expiry}
		cpRaw := recoveryJSONV3(t, cp)
		signer := protectPinV1(key, "checkpoint-"+cpRef)
		pin := NativePlanPrestatePinV1{Version: 3, Lane: NativeStockPlanLaneV1, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, CheckpointRef: cpRef, SourceSequence: srcSeq, BookSequence: bookSeq, SourceSHA256: cp.SourceSHA256, BookSHA256: cp.BookSHA256, LeaseSHA256: lease, CheckpointSignerRef: signer.Ref, CheckpointSigner: signer.Key, ExpiresUnix: expiry}
		r := recoveryJSONV3(t, nativePlanPrestateReadV1{Version: 3, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: srcSeq, BookSequence: bookSeq, SourceSHA256: cp.SourceSHA256, BookSHA256: cp.BookSHA256, SourceBytes: base64.StdEncoding.EncodeToString(source), BookBytes: base64.StdEncoding.EncodeToString(book)})
		sig := protectSignV1(key, nativeStockCheckpointDomainV1, cpRaw)
		v, e := VerifyNativePlanPrestateV1(pin, r, cpRaw, sig, at)
		if e != nil {
			t.Fatal("actual signed native source", cpRef, e)
		}
		return v, cpRaw, sig
	}
	pre, oc, os := makeState(preSrc, preBook, 1, 1, 99, 120, 105, p.CheckpointRef, 1)
	source, book := buildPost(unrelated, 2)
	current, cc, cs := makeState(source, book, 2, 2, now-1, now+60, now, "current-checkpoint", 2)
	dig := func(x string) []byte {
		b, e := hex.DecodeString(x)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	party := []conditionalSLExitProofRowV1{}
	var partyPins [5]StockUnequalOriginalPartyProofPinV1
	for j, role := range []string{"LONG", "SHORT", "POLICY", "CLEARING", "MATCH"} {
		owner := []string{p.First.OwnerID, p.Second.OwnerID, "", p.Clearing.OwnerID, ""}[j]
		key := rnTestHash("actual original role " + role)
		sig := bytes.Repeat([]byte{byte(j + 10)}, 64)
		ref := "actual-original-" + role
		party = append(party, conditionalSLExitProofRowV1{Role: role, OwnerID: owner, SignerRef: ref, KeySHA256: key, Signature: sig})
		partyPins[j] = StockUnequalOriginalPartyProofPinV1{Role: role, OwnerID: owner, SignerRef: ref, KeySHA256: key, SignatureSHA256: ownerModeDigestV3(sig), IndependentProofSHA256: rnTestHash("independently authenticated actual role " + role)}
	}
	proof := recoveryJSONV3(t, party)
	makeRead := func(postSource, postBook, currentSource, currentBook []byte, cur NativePlanVerifiedPrestateV1, curCP, curSig []byte) (StockUnequalOriginalReviewPinV1, []byte) {
		scope := StockUnequalOriginalReadPinV1{Head: conditionalHeadV1(cur), ActionRef: p.ActionRef, EffectID: p.EffectID, LongOwnerID: p.First.OwnerID, ShortOwnerID: p.Second.OwnerID, PlanSHA256: receipt.PlanSHA256, ProofSHA256: ownerModeDigestV3(proof), OriginalWriterLeaseSHA256: lease, OriginalCheckpointSigner: OwnerFeeSignerPinV1{Ref: pre.pin.CheckpointSignerRef, Key: pre.pin.CheckpointSigner}, CurrentCheckpointSigner: OwnerFeeSignerPinV1{Ref: cur.pin.CheckpointSignerRef, Key: cur.pin.CheckpointSigner}, OriginalCheckpointManifestSHA256: ownerModeDigestV3(oc), CurrentCheckpointManifestSHA256: ownerModeDigestV3(curCP), ReadApprovalRef: "read-approval", ReadApprovalSignerRef: "read-signer", ReadApprovalKeySHA256: rnTestHash("actual read signer key"), ExpiresUnix: now + 50}
		h := scope.Head
		ra := recoveryJSONV3(t, stockUnequalReadApprovalV1{1, scope.ReadApprovalRef, scope.ActionRef, scope.EffectID, scope.PlanSHA256, scope.ProofSHA256, lease, h.ReleaseRef, h.ReleaseEpoch, h.Symbol, scope.LongOwnerID, scope.ShortOwnerID, h, "bitdx_futures_v2_atomic_exit_recovery_reader", scope.ExpiresUnix})
		ras := bytes.Repeat([]byte{99}, 64)
		scope.ReadApprovalSHA256 = ownerModeDigestV3(ra)
		scope.ReadApprovalSignatureSHA256 = ownerModeDigestV3(ras)
		r := StockUnequalOriginalReadbackV1{PlanOriginal: plan, IndependentProofsOriginal: proof, ReceiptOriginal: rec, LongLegOriginal: lr, ShortLegOriginal: sr, PostSourceOriginal: postSource, PostBookOriginal: postBook, EventOriginal: ev, OriginalWriterLeaseDigest: dig(lease), OriginalCheckpointBytes: oc, OriginalCheckpointSignerRef: scope.OriginalCheckpointSigner.Ref, OriginalCheckpointKeyDigest: dig(ownerModeDigestV3(scope.OriginalCheckpointSigner.Key)), OriginalCheckpointSignature: os, CurrentCheckpointBytes: curCP, CurrentCheckpointSignerRef: scope.CurrentCheckpointSigner.Ref, CurrentCheckpointKeyDigest: dig(ownerModeDigestV3(scope.CurrentCheckpointSigner.Key)), CurrentCheckpointSignature: curSig, CurrentSourceBytes: currentSource, CurrentBookBytes: currentBook, PreSourceSeq: 1, PreBookSeq: 1, PreSourceDigest: dig(p.SourceSHA256), PreBookDigest: dig(p.BookSHA256), PostSourceSeq: 2, PostBookSeq: 2, PostSourceDigest: dig(ownerModeDigestV3(postSource)), PostBookDigest: dig(ownerModeDigestV3(postBook)), ReadApprovalOriginal: ra, ReadApprovalSignerRef: scope.ReadApprovalSignerRef, ReadApprovalKeyDigest: dig(scope.ReadApprovalKeySHA256), ReadApprovalSignature: ras}
		raw, e := EncodeStockUnequalOriginalReadbackV1(r, scope, now)
		if e != nil {
			t.Fatal("thin native exact original", e)
		}
		return StockUnequalOriginalReviewPinV1{Scope: scope, OriginalReadSHA256: ownerModeDigestV3(raw), IndependentReadProofSHA256: rnTestHash("actual independently retained read"), OriginalApprovalRef: p.ApprovalRef, OriginalApprovalSHA256: p.ApprovalSHA256, IndependentOriginalAdmissionProofSHA256: rnTestHash("actual original native admission"), IndependentOriginalNoProtectionProofSHA256: rnTestHash("actual original no active protection mode"), IndependentOriginalSameXIDProofSHA256: rnTestHash("actual independent same XID"), Parties: partyPins}, raw
	}
	pin, raw := makeRead(source, book, source, book, current, cc, cs)
	v, e := VerifyStockUnequalOriginalV1(raw, pin, pre, current, now)
	if e != nil {
		t.Fatal("independent original/current/terminal and residual", e)
	}
	head, rows, ok := v.CurrentBook(now)
	if !ok || head != pin.Scope.Head || len(rows) != 2 || rows[0] != restPost || rows[1] != unrelated {
		t.Fatal("exact affected custody-only Book projection")
	}
	got, ok := v.OriginalReceipt(now)
	if !ok || !bytes.Equal(got, rec) {
		t.Fatal("exact original receipt")
	}
	calls := 0
	client := &StockUnequalOriginalClientV1{scope: pin.Scope, target: "https://127.0.0.1:443" + StockUnequalOriginalPathV1, http: &http.Client{Transport: slReadRTV1(func(req *http.Request) (*http.Response, error) {
		calls++
		b, _ := io.ReadAll(req.Body)
		want, _ := json.Marshal(StockUnequalOriginalReadRequestV1{p.Symbol, p.ActionRef})
		if req.URL.Path != StockUnequalOriginalPathV1 || req.Method != "POST" || !bytes.Equal(b, want) || req.GetBody != nil || len(req.Header) != 1 || req.Header.Get("Content-Type") != "application/json" {
			t.Fatal("exact fixed native read")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw)), ContentLength: int64(len(raw))}, nil
	})}}
	if _, e = client.ReadAndVerifyOriginal(context.Background(), pin, pre, current); e != nil || calls != 2 {
		t.Fatal("two actual fixed original reads", e, calls)
	}
	bad := pin
	bad.Parties[0].SignatureSHA256 = rnTestHash("different externally authenticated signature")
	if _, e = VerifyStockUnequalOriginalV1(raw, bad, pre, current, now); e == nil {
		t.Fatal("foreign original role")
	}
	// Later actual source decision: original stays readable, never adopt old post.
	var later ownerModeRecoverySourceImageV3
	if json.Unmarshal(source, &later) != nil {
		t.Fatal("source")
	}
	later.SourceSequence = 3
	otherPlan, otherOutcome := rnTestHash("later unrelated actual plan"), rnTestHash("later unrelated actual outcome")
	later.Outcomes = append(later.Outcomes, recoveryJSONV3(t, ownerModeRecoveryOutcomeV3{otherPlan, otherOutcome}))
	later.Outbox = append(later.Outbox, recoveryJSONV3(t, ownerModeRecoveryEventV3{otherPlan, rnTestHash("later actual event")}))
	laterRaw := recoveryJSONV3(t, later)
	laterCurrent, lcp, lcs := makeState(laterRaw, book, 3, 2, now-1, now+60, now, "later-checkpoint", 2)
	hist, hraw := makeRead(source, book, laterRaw, book, laterCurrent, lcp, lcs)
	hv, e := VerifyStockUnequalOriginalV1(hraw, hist, pre, laterCurrent, now)
	if e != nil {
		t.Fatal("historical original exact", e)
	}
	if _, _, ok := hv.CurrentBook(now); ok {
		t.Fatal("historical stale post promoted")
	}
	if _, ok := hv.OriginalReceipt(now); !ok {
		t.Fatal("valid historical original lost")
	}
	// Independently repinned post AND later current old immutable event
	// digest cannot be rewritten merely because its old ID is unchanged.
	corrupt := rnTestHash("rewritten unrelated prior event")
	badHistory := bytes.ReplaceAll(source, []byte(oldEvent), []byte(corrupt))
	bhc, bhcp, bhcs := makeState(badHistory, book, 2, 2, now-1, now+60, now, "rewritten-history-checkpoint", 2)
	bhp, bhr := makeRead(badHistory, book, badHistory, book, bhc, bhcp, bhcs)
	if _, e = VerifyStockUnequalOriginalV1(bhr, bhp, pre, bhc, now); e == nil {
		t.Fatal("repinned unrelated old event digest rewritten")
	}
	corruptLater := bytes.ReplaceAll(laterRaw, []byte(oldEvent), []byte(corrupt))
	blc, blcp, blcs := makeState(corruptLater, book, 3, 2, now-1, now+60, now, "rewritten-later-checkpoint", 2)
	blp, blr := makeRead(source, book, corruptLater, book, blc, blcp, blcs)
	if _, e = VerifyStockUnequalOriginalV1(blr, blp, pre, blc, now); e == nil {
		t.Fatal("later current rewrites prior original history")
	}
	// Independently repinned post/current with unrelated resting price
	// change can satisfy thin image membership but must not be adopted.
	changed := unrelated
	changed.PriceRaw--
	changed.MaxPriceRaw--
	bsrc, bbook := buildPost(changed, 2)
	badCurrent, bcp, bcs := makeState(bsrc, bbook, 2, 2, now-1, now+60, now, "altered-checkpoint", 2)
	badPin, braw := makeRead(bsrc, bbook, bsrc, bbook, badCurrent, bcp, bcs)
	if _, e = VerifyStockUnequalOriginalV1(braw, badPin, pre, badCurrent, now); e == nil {
		t.Fatal("unrelated Book price changed with repinned current proof")
	}
}
