package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"
)

func TestHistoricalStockOrderedReviewExactCursorV1(t *testing.T) {
	raw := func(v any) []byte {
		t.Helper()
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	d := func(v string) string { return ownerModeDigestV3([]byte(v)) }
	p := HistoricalReleasePlanV1{Version: 1, Lane: "STOCK_ZERO_V3", ActionRef: "hist-action", EffectID: "hist-effect", ReleaseRef: "old-release", ReleaseEpoch: 4, Symbol: "BTC-BI2XUSD", OwnerID: "owner-a", ClientID: "client-a", OrderVersion: 8, OriginalPlanSHA256: d("old plan"), OriginalReserveReceiptSHA256: d("old reserve"), OriginalPolicyRef: "expired-policy", OriginalPolicySHA256: d("original terms"), RemainingQtyRaw: 3, RiskRaw: 300, PositionFeeRaw: 51, Asset: "BI2XUSD", CustodyRef: "original-custody", CustodyVersion: 6, CustodySHA256: d("pre custody"), TotalRaw: "1000", HeldRaw: "468", OriginalWriterID: "old-writer", OriginalWriterGeneration: 10, SourceSequence: 22, BookSequence: 21, SourceSHA256: d("old source"), BookSHA256: d("old book"), ReleaseAuthorityRef: "release-only", ReleaseAuthoritySHA256: d("release authority"), CancelWriterID: "cancel-writer", CancelWriterGeneration: 2, CancelLeaseSHA256: d("cancel lease"), CheckpointRef: "original-cancel-checkpoint", ObservedUnix: 100, ExpiresUnix: 110}
	p.OrderID = OwnerModeOrderIDV3(p.Symbol, p.ReleaseRef, p.OwnerID, p.ClientID)
	plan, e := EncodeHistoricalReleasePlanV1(p)
	if e != nil {
		t.Fatal(e)
	}
	keys := []ed25519.PrivateKey{ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)), ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32)), ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))}
	pub := func(i int) ed25519.PublicKey { return keys[i].Public().(ed25519.PublicKey) }
	sig := func(i int, domain string, b []byte) []byte {
		return ed25519.Sign(keys[i], append([]byte(domain), b...))
	}
	orig := HistoricalReleasePinV1{OwnerID: p.OwnerID, OwnerSignerRef: "owner-sign", ReleaseSignerRef: "release-sign", CheckpointSignerRef: "checkpoint-sign", Owner: pub(0), Release: pub(1), Checkpoint: pub(2), Lane: p.Lane, ReleaseRef: p.ReleaseRef, Symbol: p.Symbol, AuthorityRef: p.ReleaseAuthorityRef, AuthoritySHA256: p.ReleaseAuthoritySHA256, WriterID: p.CancelWriterID, LeaseSHA256: p.CancelLeaseSHA256, CheckpointRef: p.CheckpointRef, ReleaseEpoch: p.ReleaseEpoch, WriterGeneration: p.CancelWriterGeneration, LatestExpiryUnix: 111}
	held, e := p.ReleasedHeld()
	if e != nil {
		t.Fatal(e)
	}
	rc := HistoricalReleaseReceiptV1{Version: 1, Lane: p.Lane, PlanSHA256: ownerModeDigestV3(plan), ActionRef: p.ActionRef, EffectID: p.EffectID, OrderID: p.OrderID, OwnerID: p.OwnerID, OrderVersionBefore: p.OrderVersion, OrderVersionAfter: p.OrderVersion + 1, CustodyVersionBefore: p.CustodyVersion, CustodyVersionAfter: p.CustodyVersion + 1, CustodySHA256Before: p.CustodySHA256, CustodySHA256After: d("actual post custody"), TotalBeforeRaw: p.TotalRaw, TotalAfterRaw: p.TotalRaw, HeldBeforeRaw: p.HeldRaw, HeldAfterRaw: held, CanceledQtyRaw: p.RemainingQtyRaw, RiskReleasedRaw: p.RiskRaw, PositionFeeReleasedRaw: p.PositionFeeRaw, Status: "CANCELED"}
	receipt := raw(rc)
	ph, rh := ownerModeDigestV3(plan), ownerModeDigestV3(receipt)
	prior := raw(stockUnionOldEventV1{3, "owner-mode-outcome", p.ReleaseRef, p.ReleaseEpoch, p.Symbol, "old-destination", p.OriginalPlanSHA256, d("old outcome"), p.OriginalWriterID, p.OriginalWriterGeneration})
	event := raw(historicalStockEventV1{1, "HISTORICAL_RELEASE_ONLY_CANCEL", p.Lane, p.ReleaseRef, p.ReleaseEpoch, p.Symbol, p.ActionRef, p.EffectID, ph, rh, 2, "historical-destination"})
	book := raw(map[string]any{"version": 3, "releaseRef": p.ReleaseRef, "releaseEpoch": p.ReleaseEpoch, "symbol": p.Symbol, "bookSequence": 22, "orders": []any{}})
	outbox := []ownerModeRecoveryEventV3{{p.OriginalPlanSHA256, ownerModeDigestV3(prior)}, {ph, ownerModeDigestV3(event)}}
	effects := []ownerModeRecoveryEffectV3{{"reserve-original", p.OriginalPlanSHA256, p.OriginalReserveReceiptSHA256}, {p.EffectID, ph, rh}}
	outcomes := []ownerModeRecoveryOutcomeV3{{p.OriginalPlanSHA256, d("old outcome")}, {ph, rh}}
	sourceDoc := map[string]any{"version": 3, "releaseRef": p.ReleaseRef, "releaseEpoch": p.ReleaseEpoch, "symbol": p.Symbol, "writerId": p.OriginalWriterID, "writerGeneration": p.OriginalWriterGeneration, "sourceSequence": 23, "bookSequence": 22, "bookSha256": ownerModeDigestV3(book), "custody": []ownerModeRecoveryCustodyV3{{p.OwnerID, p.CustodyRef, rc.CustodyVersionAfter, rc.CustodySHA256After}}, "positions": []any{}, "effects": effects, "outcomes": outcomes, "outbox": outbox}
	source := raw(sourceDoc)
	oldEpoch := int64(5)
	prefixRows := []historicalStockPrefixV1{{1, "OPEN_OWNER", "old-destination", "", &oldEpoch, d("old grant"), p.OriginalPlanSHA256, ownerModeDigestV3(prior), "41"}}
	prefix := raw(prefixRows)
	head := HistoricalStockOrderedHeadV1{p.OriginalWriterID, p.OriginalWriterGeneration, 23, 22, ownerModeDigestV3(source), ownerModeDigestV3(book), 2}
	pin := HistoricalStockOrderedReviewPinV1{Original: orig, Head: head, GrantSHA256: d("historical grant"), Destination: "historical-destination", PreviousDispatch: 1, NextDispatch: 2, PreviousEventSHA256: ownerModeDigestV3(prior), PrefixSHA256: ownerModeDigestV3(prefix), OrdinaryGrantEpoch: oldEpoch, OrdinaryGrantSHA256: d("old grant"), ApprovalRef: "review-admission", ApprovalSignerRef: "independent-reader-review", ApprovalKeySHA256: d("independent review key"), CurrentCheckpointRef: "current-cancel-checkpoint", OriginalIndependentAdmissionRef: "original-independent-admission", OriginalApprovedUntilUnix: 111, ExpiresUnix: 130, CurrentCheckpointExpiresUnix: 135}
	approvalSignature := bytes.Repeat([]byte{9}, 64) // externally pinned synthetic bytes, not a new signing domain
	r := HistoricalStockOrderedReviewV1{Version: 1, Kind: HistoricalStockOrderedReviewKindV1, Lane: p.Lane, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, AuthorityRef: p.ReleaseAuthorityRef, AuthoritySHA256: p.ReleaseAuthoritySHA256, WriterID: p.CancelWriterID, WriterGeneration: p.CancelWriterGeneration, LeaseSHA256: p.CancelLeaseSHA256, GrantSHA256: pin.GrantSHA256, Destination: pin.Destination, CurrentHead: head, PreviousDispatch: 1, PreviousEventOriginal: prior, PrefixOriginal: prefix, DispatchNo: 2, ActionRef: p.ActionRef, EffectID: p.EffectID, NativeTxID: "42", ApprovalSignerRef: pin.ApprovalSignerRef, ApprovalKeySHA256: pin.ApprovalKeySHA256, ApprovalSignature: approvalSignature, PlanOriginal: plan, ReceiptOriginal: receipt, EventOriginal: event, OwnerSignerRef: orig.OwnerSignerRef, OwnerKeySHA256: ownerModeDigestV3(pub(0)), OwnerSignature: sig(0, HistoricalReleaseDomainV1+"owner\n", plan), ReleaseSignerRef: orig.ReleaseSignerRef, ReleaseKeySHA256: ownerModeDigestV3(pub(1)), ReleaseSignature: sig(1, HistoricalReleaseDomainV1+"release\n", plan), CheckpointSignerRef: orig.CheckpointSignerRef, CheckpointKeySHA256: ownerModeDigestV3(pub(2)), CheckpointSignature: sig(2, HistoricalReleaseDomainV1+"checkpoint\n", plan), OriginalIndependentAdmissionRef: pin.OriginalIndependentAdmissionRef, OriginalApprovedUntilUnix: 111, PreSourceSequence: p.SourceSequence, PreBookSequence: p.BookSequence, PreSourceSHA256: p.SourceSHA256, PreBookSHA256: p.BookSHA256, PostSourceSequence: 23, PostBookSequence: 22, PostSourceOriginal: source, PostBookOriginal: book, CurrentSourceOriginal: source, CurrentBookOriginal: book}
	prepare := func(r HistoricalStockOrderedReviewV1, pin HistoricalStockOrderedReviewPinV1) (HistoricalStockOrderedReviewV1, HistoricalStockOrderedReviewPinV1, HistoricalStockOrderedCurrentProofV1) {
		pin.PrefixSHA256 = ownerModeDigestV3(r.PrefixOriginal)
		var ge *int64
		if pin.OrdinaryGrantEpoch > 0 {
			v := pin.OrdinaryGrantEpoch
			ge = &v
		}
		r.ApprovalOriginal = raw(historicalStockOrderedApprovalV1{1, HistoricalStockOrderedReviewKindV1, pin.ApprovalRef, p.Lane, p.ReleaseRef, p.ReleaseEpoch, p.Symbol, p.ReleaseAuthorityRef, p.ReleaseAuthoritySHA256, p.CancelWriterID, p.CancelWriterGeneration, p.CancelLeaseSHA256, pin.GrantSHA256, pin.Destination, pin.PreviousDispatch, pin.PreviousEventSHA256, pin.PrefixSHA256, pin.NextDispatch, ge, pin.OrdinaryGrantSHA256, pin.Head, HistoricalStockOrderedReviewRoleV1, pin.ExpiresUnix})
		pin.ApprovalSHA256 = ownerModeDigestV3(r.ApprovalOriginal)
		pin.ApprovalSignatureSHA256 = ownerModeDigestV3(r.ApprovalSignature)
		cp := raw(HistoricalReleaseCurrentCheckpointV1{1, p.Lane, p.ReleaseRef, p.ReleaseEpoch, p.Symbol, p.ReleaseAuthorityRef, p.CancelWriterID, p.CancelWriterGeneration, p.CancelLeaseSHA256, pin.CurrentCheckpointRef, pin.Head.SourceSequence, pin.Head.BookSequence, pin.Head.SourceSHA256, pin.Head.BookSHA256, 119, pin.CurrentCheckpointExpiresUnix})
		return r, pin, HistoricalStockOrderedCurrentProofV1{cp, sig(1, HistoricalReleaseCurrentCheckpointDomainV1+"release\n", cp), sig(2, HistoricalReleaseCurrentCheckpointDomainV1+"checkpoint\n", cp)}
	}
	r, pin, cp := prepare(r, pin)
	if _, e = DecodeHistoricalStockOrderedReviewV1(raw(r), pin, cp, 120); e != nil {
		t.Fatal("exact original reviewed under separate current authority", e)
	}
	scope, ok := OwnHistoricalStockOrderedReviewScopeV1(HistoricalStockOrderedReviewScopeV1{pin, cp}, 120)
	if !ok {
		t.Fatal("valid fixed independently signed current scope refused")
	}
	altered := cp
	altered.CheckpointSignature = bytes.Clone(cp.CheckpointSignature)
	altered.CheckpointSignature[0] ^= 1
	if _, ok = OwnHistoricalStockOrderedReviewScopeV1(HistoricalStockOrderedReviewScopeV1{pin, altered}, 120); ok {
		t.Fatal("invalid configured checkpoint accepted")
	}
	if _, ok = OwnHistoricalStockOrderedReviewScopeV1(HistoricalStockOrderedReviewScopeV1{pin, cp}, 130); ok {
		t.Fatal("expired fixed scope accepted")
	}
	// Mutate actual caller-owned bytes in place after the scope owns them.
	cp.Original[0] ^= 1
	cp.ReleaseSignature[0] ^= 1
	pin.Original.Owner[0] ^= 1
	if bytes.Equal(scope.CurrentProof.Original, cp.Original) || bytes.Equal(scope.CurrentProof.ReleaseSignature, cp.ReleaseSignature) || bytes.Equal(scope.Pin.Original.Owner, pin.Original.Owner) {
		t.Fatal("owned proof or key changed")
	}
	cp.Original[0] ^= 1
	cp.ReleaseSignature[0] ^= 1
	pin.Original.Owner[0] ^= 1
	if _, e = DecodeHistoricalStockOrderedReviewV1(raw(r), scope.Pin, scope.CurrentProof, 120); e != nil {
		t.Fatal("owned exact current proof refused", e)
	}
	deny := func(r HistoricalStockOrderedReviewV1, pin HistoricalStockOrderedReviewPinV1, cp HistoricalStockOrderedCurrentProofV1, why string) {
		t.Helper()
		if _, e := DecodeHistoricalStockOrderedReviewV1(raw(r), pin, cp, 120); e == nil {
			t.Fatal(why)
		}
	}
	deny(r, pin, HistoricalStockOrderedCurrentProofV1{}, "missing external current checkpoint accepted")
	bad := r
	bad.PreviousEventOriginal = event
	deny(bad, pin, cp, "skipped preceding original")
	bad = r
	bad.NativeTxID = "042"
	deny(bad, pin, cp, "noncanonical transaction ID")
	bad = r
	bad.OwnerSignature = bytes.Repeat([]byte{0}, 64)
	deny(bad, pin, cp, "original forged authorization")
	bad = r
	bad.GrantSHA256 = d("rotated historical grant")
	deny(bad, pin, cp, "current raw grant substitution")
	bad = r
	badRows := append([]historicalStockPrefixV1(nil), prefixRows...)
	badRows[0].GrantSHA256 = d("wrong retained ordinary grant")
	bad.PrefixOriginal = raw(badRows)
	bad, bp, bcp := prepare(bad, pin)
	deny(bad, bp, bcp, "rehash wrong ordinary grant prefix")
	// Separately re-signed current head that has lost an older immutable
	// effect remains invalid despite a correct selected original receipt.
	bad = r
	newSource := map[string]any{}
	for k, v := range sourceDoc {
		newSource[k] = v
	}
	newSource["sourceSequence"] = 24
	newSource["effects"] = effects[1:]
	bad.CurrentSourceOriginal = raw(newSource)
	bad.CurrentHead.SourceSequence = 24
	bad.CurrentHead.SourceSHA256 = ownerModeDigestV3(bad.CurrentSourceOriginal)
	bp = pin
	bp.Head = bad.CurrentHead
	bad, bp, bcp = prepare(bad, bp)
	deny(bad, bp, bcp, "older immutable effect missing from current")
	if _, e = DecodeHistoricalStockOrderedReviewV1(raw(r), pin, cp, 130); e == nil {
		t.Fatal("expired independent cursor accepted")
	}
}
