package futuresv2wallet

import (
	"encoding/json"
	"testing"
)

func bi2xFeeBotOriginalReadFixtureV1(t *testing.T) (BI2XFeeBotOriginalReadPinsV1, BI2XFeeBotOriginalReadApprovalV1, int64) {
	t.Helper()
	v, r, term := bi2xFeeBotZeroReturnFixtureV1(t)
	x := v.Originals()
	p, key := v8FixtureSigner(47, "independent-original-reviewer")
	cp, _ := v8FixtureSigner(48, "independent-current-checkpoint")
	owner := bi2xFeeBotActorPrefixV1{1, "OWNER", modeFixtureHashV3("1"), modeFixtureHashV3("2"), nil, nil}
	terminalHash := ownerModeDigestV3(r.TerminalOriginalBytes)
	bot := bi2xFeeBotActorPrefixV1{2, "BOT", term.OuterPlanSHA256, term.NativeEventSHA256, &terminalHash, &r.ArchiveSHA256}
	prefix := v8RawTest(t, []bi2xFeeBotActorPrefixV1{owner, bot})
	a := BI2XFeeBotOriginalReadApprovalV1{Version: 1, Kind: "BI2X_V8_BOT_ORIGINAL_READ_APPROVAL", Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1,
		ApprovalRef: "reader-approval", ReaderRole: BI2XFeeBotNativeOriginalReadRoleV1, ReviewerRef: p.Ref, ReviewerKeySHA256: ownerModeDigestV3(p.Key),
		ReleaseRef: term.ReleaseRef, ReleaseEpoch: term.ReleaseEpoch, Symbol: term.Symbol, PlanRef: term.PlanRef, OuterPlanSHA256: term.OuterPlanSHA256,
		NativeProofSHA256: ownerModeDigestV3(x.NativeProof), RootSHA256: term.RootSHA256, GrantSHA256: term.GrantSHA256, RegistryWindowSHA256: term.RegistryWindowSHA256,
		DurableChildClaimSHA256: term.DurableChildClaimSHA256, TransactionID: term.TransactionID, TerminalSHA256: terminalHash, ArchiveSHA256: r.ArchiveSHA256,
		ArchiveObservedMillis: r.ArchiveObservedMillis, NativeOutcomeSHA256: term.NativeOutcomeSHA256, NativeEventSHA256: term.NativeEventSHA256,
		CurrentWriterID: "independent-rotated-current-writer", CurrentWriterGeneration: term.WriterGeneration + 1, CurrentLeaseSHA256: modeFixtureHashV3("a"),
		CurrentCheckpointRef: "current-checkpoint", CurrentCheckpointSHA256: modeFixtureHashV3("b"), CurrentCheckpointSignatureSHA256: modeFixtureHashV3("c"),
		CurrentSourceSequence: 6, CurrentBookSequence: 8, CurrentSourceSHA256: modeFixtureHashV3("d"), CurrentBookSHA256: modeFixtureHashV3("e"), CurrentDispatchSequence: 2,
		ActorPrefixSHA256: ownerModeDigestV3(prefix), ApprovedUntilUnix: term.DecisionUnix + 600}
	raw := v8RawTest(t, a)
	pins := BI2XFeeBotOriginalReadPinsV1{Reviewer: p, CurrentCheckpointSigner: cp, ApprovalSHA256: ownerModeDigestV3(raw),
		ApprovalOriginal: raw, ApprovalSignature: v8FixtureSign(key, BI2XFeeBotOriginalReadDomainV1, raw)}
	return pins, a, term.DecisionUnix + 50
}

func TestBI2XFeeBotOriginalReadApprovalV1SeparatesCurrentReadIdentity(t *testing.T) {
	p, original, now := bi2xFeeBotOriginalReadFixtureV1(t)
	read, err := VerifyBI2XFeeBotOriginalReadApprovalV1(p, now)
	if err != nil || read.Scope() != original {
		t.Fatal("independent read scope", err)
	}
	ref, hash, key, sig := read.SQLCommitments()
	if ref != original.ApprovalRef || hash != p.ApprovalSHA256 || key != original.ReviewerKeySHA256 || sig != ownerModeDigestV3(p.ApprovalSignature) {
		t.Fatal("wrong immutable selector")
	}
	for _, tc := range []struct {
		name string
		edit func(*BI2XFeeBotOriginalReadApprovalV1)
	}{
		{"owner-reader-role", func(a *BI2XFeeBotOriginalReadApprovalV1) { a.ReaderRole = "bitdx_futures_bi2x_fee_recovery_reader" }},
		{"role-alias-writer", func(a *BI2XFeeBotOriginalReadApprovalV1) { a.CurrentWriterID = a.ReviewerRef }},
		{"scope-stock", func(a *BI2XFeeBotOriginalReadApprovalV1) { a.Symbol = "BTC-BI2XUSD" }},
		{"noncanonical-xid", func(a *BI2XFeeBotOriginalReadApprovalV1) { a.TransactionID = "00042" }},
		{"future-native-archive", func(a *BI2XFeeBotOriginalReadApprovalV1) { a.ArchiveObservedMillis = (now + 1) * 1000 }},
		{"outbox-bound", func(a *BI2XFeeBotOriginalReadApprovalV1) { a.CurrentDispatchSequence = 4097 }},
		{"expired-approval", func(a *BI2XFeeBotOriginalReadApprovalV1) { a.ApprovedUntilUnix = now }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := original
			tc.edit(&a)
			tmp := p
			_, key := v8FixtureSigner(47, p.Reviewer.Ref)
			tmp.ApprovalOriginal = v8RawTest(t, a)
			tmp.ApprovalSHA256 = ownerModeDigestV3(tmp.ApprovalOriginal)
			tmp.ApprovalSignature = v8FixtureSign(key, BI2XFeeBotOriginalReadDomainV1, tmp.ApprovalOriginal)
			if v, err := VerifyBI2XFeeBotOriginalReadApprovalV1(tmp, now); err == nil || v.Scope().PlanRef != "" {
				t.Fatal("incorrect independent role/scope yielded approval")
			}
		})
	}
	invalid := p
	invalid.CurrentCheckpointSigner = p.Reviewer
	if _, err := VerifyBI2XFeeBotOriginalReadApprovalV1(invalid, now); err == nil {
		t.Fatal("reviewer is not independent of new checkpoint signer")
	}
	if got, err := read.MatchReadOnlyResult(p.ApprovalOriginal, now); err == nil || len(got) != 0 {
		t.Fatal("approval-only is not an original read")
	}
}

func TestBI2XFeeBotOriginalReadV1DoesNotSkipActorPrefix(t *testing.T) {
	_, a, _ := bi2xFeeBotOriginalReadFixtureV1(t)
	term := BI2XFeeBotNativeTerminalV1{DispatchNo: 2}
	first := bi2xFeeBotActorPrefixV1{1, "OWNER", modeFixtureHashV3("1"), modeFixtureHashV3("2"), nil, nil}
	last := bi2xFeeBotActorPrefixV1{2, "BOT", a.OuterPlanSHA256, a.NativeEventSHA256, &a.TerminalSHA256, &a.ArchiveSHA256}
	if !bi2xFeeBotVerifyPrefixV1(v8RawTest(t, []bi2xFeeBotActorPrefixV1{first, last}), a, term) {
		t.Fatal("exact actor-aware no-skip prefix refused")
	}
	for _, tc := range []struct {
		name string
		edit func([]bi2xFeeBotActorPrefixV1) []bi2xFeeBotActorPrefixV1
	}{
		{"skipped-owner-event", func(s []bi2xFeeBotActorPrefixV1) []bi2xFeeBotActorPrefixV1 { return s[1:] }},
		{"swapped-dispatch", func(s []bi2xFeeBotActorPrefixV1) []bi2xFeeBotActorPrefixV1 { s[0], s[1] = s[1], s[0]; return s }},
		{"double-native-admission", func(s []bi2xFeeBotActorPrefixV1) []bi2xFeeBotActorPrefixV1 {
			s[0].OuterPlanSHA256 = s[1].OuterPlanSHA256
			return s
		}},
		{"bot-without-archive", func(s []bi2xFeeBotActorPrefixV1) []bi2xFeeBotActorPrefixV1 { s[1].ArchiveSHA256 = nil; return s }},
		{"bot-masquerades-owner", func(s []bi2xFeeBotActorPrefixV1) []bi2xFeeBotActorPrefixV1 {
			s[1].ActorKind, s[1].TerminalSHA256, s[1].ArchiveSHA256 = "OWNER", nil, nil
			return s
		}},
		{"owner-claims-bot-original", func(s []bi2xFeeBotActorPrefixV1) []bi2xFeeBotActorPrefixV1 {
			s[0].TerminalSHA256 = &a.TerminalSHA256
			return s
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, _ := json.Marshal(tc.edit([]bi2xFeeBotActorPrefixV1{first, last}))
			if bi2xFeeBotVerifyPrefixV1(rows, a, term) {
				t.Fatal("ambiguous or missing native actor chain was accepted")
			}
		})
	}
}

func TestBI2XFeeBotOriginalReadV1MatchesHistoricalTerminalOnlyWithExactArchive(t *testing.T) {
	seed := newBI2XBotFixtureV1(t, "futures_twap", true, false)
	g := seed.g
	var signedRecipients BI2XFeeCurrentRecipientProofV1
	if !ownerModeDecodeV3(seed.proof.Native.RecipientBytes, &signedRecipients, ownerFeeCurrentRecipientMaxV1) {
		t.Fatal("signed recipient fixture")
	}
	scope := bi2xFeeImageScopeV8{8, BI2XFeeLaneV1, BI2XAtomicCustodyLaneV1, g.ReleaseRef, g.ReleaseEpoch, g.Symbol, 1}
	book := bi2xFeeNativeBookV8{scope, []bi2xFeeNativeBookRowV8{}}
	preBook := v8RawTest(t, book)
	before := bi2xFeeNativeSourceV8{bi2xFeeImageScopeV8: scope, WriterID: g.WriterID, WriterGeneration: g.WriterGeneration,
		SourceSequence: 1, BookSHA256: ownerModeDigestV3(preBook), Custody: []bi2xFeeNativeCustodyV8{{g.OwnerID, g.CustodyRef, g.CustodyVersion, g.CustodySHA256, "100000000", "0"}},
		Identities: []bi2xFeeNativeIdentityV8{}, Orders: []bi2xFeeNativeOrderV8{}, Positions: []bi2xFeeNativeLotV8{},
		FeeRecipients: []bi2xFeeNativeRecipientV8{}, Clearing: []bi2xFeeNativeClearingV8{}, Effects: []bi2xFeeNativeEffectV8{},
		FeePostings: []bi2xFeeNativePostingV8{}, Outcomes: []bi2xFeeNativeOutcomeHeadV8{}, Outbox: []bi2xFeeNativeOutboxV8{}}
	for _, x := range signedRecipients.Recipients {
		before.FeeRecipients = append(before.FeeRecipients, bi2xFeeNativeRecipientV8{x.RecipientID, x.CustodyRef, x.ApprovalRef, x.ApprovalSHA256, x.CreditedRaw, x.CustodyVersion, x.CustodySHA256})
	}
	preSource := v8RawTest(t, before)
	v, r, term, f := bi2xFeeBotZeroReturnWithHeadsFixtureV1(t, preSource, preBook)
	var native BI2XFeeNativeOutcomeV8
	if !rnDecodeV1(r.NativeOutcomeOriginalBytes, &native, 2097152) {
		t.Fatal("exact native outcome")
	}
	var event bi2xFeeBotNativeEventV1
	if !rnDecodeV1(r.NativeEventOriginalBytes, &event, 8192) {
		t.Fatal("exact native event")
	}
	event.DispatchNo = 1
	r.NativeEventOriginalBytes = v8RawTest(t, event)
	term.DispatchNo, term.NativeEventSHA256 = event.DispatchNo, ownerModeDigestV3(r.NativeEventOriginalBytes)
	book.BookSequence = native.BookSequence
	postBook := v8RawTest(t, book)
	after := before
	after.BookSequence, after.SourceSequence, after.BookSHA256 = native.BookSequence, native.SourceSequence, ownerModeDigestV3(postBook)
	after.Custody = []bi2xFeeNativeCustodyV8{{g.OwnerID, g.CustodyRef, term.CustodyVersionAfter, term.CustodyAfterSHA256, "100000000", "0"}}
	after.Identities = []bi2xFeeNativeIdentityV8{{g.OrderID, g.OwnerID, g.ClientID, term.OuterPlanSHA256}}
	after.Outcomes = []bi2xFeeNativeOutcomeHeadV8{{term.OuterPlanSHA256, term.NativeOutcomeSHA256}}
	after.Outbox = []bi2xFeeNativeOutboxV8{{term.OuterPlanSHA256, term.DispatchNo, term.NativeEventSHA256}}
	for _, x := range native.Receipts {
		after.Effects = append(after.Effects, bi2xFeeNativeEffectV8{x.EffectID, x.Role, term.OuterPlanSHA256, x.OriginalSHA256})
		var leg v8NativeLeg
		if json.Unmarshal(x.OriginalBytes, &leg) != nil {
			t.Fatal("stored native leg")
		}
		if leg.Kind == "CANCEL" {
			var order bi2xFeeNativeOrderV8
			if !rnDecodeV1(leg.AfterOrder, &order, 16384) {
				t.Fatal("stored terminal order")
			}
			after.Orders = append(after.Orders, order)
		}
	}
	postSource := v8RawTest(t, after)
	term.PostSourceSHA256, term.PostBookSHA256 = ownerModeDigestV3(postSource), ownerModeDigestV3(postBook)
	r.TerminalOriginalBytes = v8RawTest(t, term)
	termHash, archiveHash := ownerModeDigestV3(r.TerminalOriginalBytes), r.ArchiveSHA256
	pins, a, now := bi2xFeeBotOriginalReadFixtureV1(t)
	// A real writer rotation may leave the economics and dispatch unchanged.
	after.WriterID, after.WriterGeneration = a.CurrentWriterID, a.CurrentWriterGeneration
	currentSource, currentBook := v8RawTest(t, after), postBook
	a.CurrentSourceSequence, a.CurrentBookSequence = after.SourceSequence, after.BookSequence
	a.OuterPlanSHA256, a.NativeProofSHA256, a.RootSHA256, a.GrantSHA256 = term.OuterPlanSHA256, term.NativeProofSHA256, term.RootSHA256, term.GrantSHA256
	a.RegistryWindowSHA256, a.DurableChildClaimSHA256, a.TerminalSHA256, a.ArchiveSHA256 = term.RegistryWindowSHA256, term.DurableChildClaimSHA256, termHash, archiveHash
	a.ArchiveObservedMillis, a.NativeOutcomeSHA256, a.NativeEventSHA256 = r.ArchiveObservedMillis, term.NativeOutcomeSHA256, term.NativeEventSHA256
	a.CurrentSourceSHA256, a.CurrentBookSHA256, a.CurrentDispatchSequence = ownerModeDigestV3(currentSource), ownerModeDigestV3(currentBook), term.DispatchNo
	a.RevealExpiredStandingProof = true
	_, cpKey := v8FixtureSigner(48, pins.CurrentCheckpointSigner.Ref)
	cpRaw, cpSig := v8FixtureCP(t, bi2xFeePlanContextV1{release: a.ReleaseRef, symbol: a.Symbol, writer: a.CurrentWriterID, checkpoint: a.CurrentCheckpointRef,
		sourceHash: a.CurrentSourceSHA256, bookHash: a.CurrentBookSHA256, epoch: a.ReleaseEpoch, generation: a.CurrentWriterGeneration,
		sourceSeq: a.CurrentSourceSequence, bookSeq: a.CurrentBookSequence, observed: now - 1, expires: a.ApprovedUntilUnix + 1}, cpKey)
	a.CurrentCheckpointSHA256, a.CurrentCheckpointSignatureSHA256 = ownerModeDigestV3(cpRaw), ownerModeDigestV3(cpSig)
	prefix := []bi2xFeeBotActorPrefixV1{{term.DispatchNo, "BOT", term.OuterPlanSHA256, term.NativeEventSHA256, &termHash, &archiveHash}}
	prefixRaw := v8RawTest(t, prefix)
	a.ActorPrefixSHA256 = ownerModeDigestV3(prefixRaw)
	_, reviewer := v8FixtureSigner(47, pins.Reviewer.Ref)
	pins.ApprovalOriginal = v8RawTest(t, a)
	pins.ApprovalSHA256 = ownerModeDigestV3(pins.ApprovalOriginal)
	pins.ApprovalSignature = v8FixtureSign(reviewer, BI2XFeeBotOriginalReadDomainV1, pins.ApprovalOriginal)
	read, err := VerifyBI2XFeeBotOriginalReadApprovalV1(pins, now)
	if err != nil {
		t.Fatal(err)
	}
	x := v.Originals()
	evidence := bi2xFeeBotOriginalReadEvidenceV1{Version: 1, Kind: "BI2X_V8_BOT_ORIGINAL_READ", Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1,
		ApprovalOriginalBytes: pins.ApprovalOriginal, ApprovalSignature: pins.ApprovalSignature,
		OriginalPlanBytes: x.Outer, OriginalNativeProofBytes: x.NativeProof, RootOriginalBytes: x.Root, RootSignature: x.RootSignature,
		GrantOriginalBytes: x.Grant, GrantSignature: x.GrantSignature, RegistryWindowOriginalBytes: x.RegistryWindow, RegistryWindowSignature: x.RegistrySignature,
		TerminalOriginalBytes: r.TerminalOriginalBytes, NativeOutcomeOriginalBytes: r.NativeOutcomeOriginalBytes, NativeEventOriginalBytes: r.NativeEventOriginalBytes,
		OldCheckpointOriginalBytes: f.proof.Native.CheckpointBytes, OldCheckpointSignature: f.proof.Native.CheckpointSignature, OldWriterLeaseSHA256: f.lease,
		ArchiveSHA256: r.ArchiveSHA256, ArchiveObservedMillis: r.ArchiveObservedMillis, NativeArchiveOriginalBytes: v.NativeArchive(),
		PreSourceBytes: preSource, PreBookBytes: preBook, PostSourceBytes: postSource, PostBookBytes: postBook,
		CurrentCheckpointOriginalBytes: cpRaw, CurrentCheckpointSignature: cpSig, CurrentSourceBytes: currentSource, CurrentBookBytes: currentBook, ActorPrefixOriginalBytes: prefixRaw,
	}
	raw := v8RawTest(t, evidence)
	got, err := read.MatchHistoricalTerminal(raw, f.pins, now)
	if err != nil || got.Terminal.TerminalDisposition != "TERMINAL_ZERO_FILL" || got.Terminal.FilledQtyRaw != 0 || got.Terminal.CanceledQtyRaw != term.RequestedQtyRaw {
		t.Fatal("exact old signed zero-fill receipt and rotated current read did not verify", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*bi2xFeeBotOriginalReadEvidenceV1)
	}{
		{"archive-withheld", func(e *bi2xFeeBotOriginalReadEvidenceV1) { e.NativeArchiveOriginalBytes = nil }},
		{"raw-old-root-signature-missing", func(e *bi2xFeeBotOriginalReadEvidenceV1) { e.RootSignature = nil }},
		{"old-live-mark-lease-reauthorization", func(e *bi2xFeeBotOriginalReadEvidenceV1) { e.OldWriterLeaseSHA256 = a.CurrentLeaseSHA256 }},
		{"unrelated-current-book", func(e *bi2xFeeBotOriginalReadEvidenceV1) { e.CurrentBookBytes = []byte("unrelated current Book") }},
		{"old-source-substituted", func(e *bi2xFeeBotOriginalReadEvidenceV1) { e.PreSourceBytes = []byte("unrelated old source") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := evidence
			tc.edit(&changed)
			if result, err := read.MatchHistoricalTerminal(v8RawTest(t, changed), f.pins, now); err == nil || len(result.TerminalOriginalBytes) != 0 {
				t.Fatal("detached original reached historical match")
			}
		})
	}
	// Even a legitimately signed rotated writer cannot commit a custody
	// change without a native decision / source advance.
	changedCurrent := after
	changedCurrent.Custody = append([]bi2xFeeNativeCustodyV8(nil), after.Custody...)
	changedCurrent.Custody[0].TotalRaw = "100000001"
	drift := evidence
	drift.CurrentSourceBytes = v8RawTest(t, changedCurrent)
	driftApproval := a
	driftApproval.CurrentSourceSHA256 = ownerModeDigestV3(drift.CurrentSourceBytes)
	var driftCP BI2XFeeCheckpointV8
	if !ownerModeDecodeV3(cpRaw, &driftCP, 8192) {
		t.Fatal("original current fixture checkpoint")
	}
	driftCP.SourceSHA256 = driftApproval.CurrentSourceSHA256
	drift.CurrentCheckpointOriginalBytes = v8RawTest(t, driftCP)
	drift.CurrentCheckpointSignature = v8FixtureSign(cpKey, BI2XFeeCheckpointDomainV8, drift.CurrentCheckpointOriginalBytes)
	driftApproval.CurrentCheckpointSHA256 = ownerModeDigestV3(drift.CurrentCheckpointOriginalBytes)
	driftApproval.CurrentCheckpointSignatureSHA256 = ownerModeDigestV3(drift.CurrentCheckpointSignature)
	driftPins := pins
	driftPins.ApprovalOriginal = v8RawTest(t, driftApproval)
	driftPins.ApprovalSignature = v8FixtureSign(reviewer, BI2XFeeBotOriginalReadDomainV1, driftPins.ApprovalOriginal)
	driftPins.ApprovalSHA256 = ownerModeDigestV3(driftPins.ApprovalOriginal)
	drift.ApprovalOriginalBytes, drift.ApprovalSignature = driftPins.ApprovalOriginal, driftPins.ApprovalSignature
	driftRead, err := VerifyBI2XFeeBotOriginalReadApprovalV1(driftPins, now)
	if err != nil {
		t.Fatal("signed drift fixture must reach economic comparison", err)
	}
	if got, err := driftRead.MatchHistoricalTerminal(v8RawTest(t, drift), f.pins, now); err == nil || len(got.TerminalOriginalBytes) != 0 {
		t.Fatal("rotation without a native decision let one changed custody atom pass")
	}

	// The new current checkpoint may be cryptographically valid but it
	// cannot reuse an independently registered ORIGINAL root role.
	aliasedPins, aliased := pins, evidence
	aliasedPins.CurrentCheckpointSigner = f.pins.RootSigner
	aliased.CurrentCheckpointSignature = v8FixtureSign(f.rootKey, BI2XFeeCheckpointDomainV8, cpRaw)
	badApproval := a
	badApproval.CurrentCheckpointSignatureSHA256 = ownerModeDigestV3(aliased.CurrentCheckpointSignature)
	aliasedPins.ApprovalOriginal = v8RawTest(t, badApproval)
	aliasedPins.ApprovalSignature = v8FixtureSign(reviewer, BI2XFeeBotOriginalReadDomainV1, aliasedPins.ApprovalOriginal)
	aliasedPins.ApprovalSHA256 = ownerModeDigestV3(aliasedPins.ApprovalOriginal)
	aliased.ApprovalOriginalBytes, aliased.ApprovalSignature = aliasedPins.ApprovalOriginal, aliasedPins.ApprovalSignature
	aliasedRead, err := VerifyBI2XFeeBotOriginalReadApprovalV1(aliasedPins, now)
	if err != nil {
		t.Fatal("alias setup must reach the old-role check", err)
	}
	if got, err := aliasedRead.MatchHistoricalTerminal(v8RawTest(t, aliased), f.pins, now); err == nil || len(got.TerminalOriginalBytes) != 0 {
		t.Fatal("original root signer was reused as current checkpoint signer")
	}
	// A newly signed current head and actual higher generation must not
	// select the name of a genuinely retained old grant issuer as writer.
	writerAlias := evidence
	writerApproval := a
	writerApproval.CurrentWriterID = f.pins.GrantIssuer.Ref
	aliasSource := after
	aliasSource.WriterID = writerApproval.CurrentWriterID
	writerAlias.CurrentSourceBytes = v8RawTest(t, aliasSource)
	writerApproval.CurrentSourceSHA256 = ownerModeDigestV3(writerAlias.CurrentSourceBytes)
	var writerCP BI2XFeeCheckpointV8
	if !ownerModeDecodeV3(cpRaw, &writerCP, 8192) {
		t.Fatal("original current writer checkpoint fixture")
	}
	writerCP.WriterID, writerCP.SourceSHA256 = writerApproval.CurrentWriterID, writerApproval.CurrentSourceSHA256
	writerAlias.CurrentCheckpointOriginalBytes = v8RawTest(t, writerCP)
	writerAlias.CurrentCheckpointSignature = v8FixtureSign(cpKey, BI2XFeeCheckpointDomainV8, writerAlias.CurrentCheckpointOriginalBytes)
	writerApproval.CurrentCheckpointSHA256 = ownerModeDigestV3(writerAlias.CurrentCheckpointOriginalBytes)
	writerApproval.CurrentCheckpointSignatureSHA256 = ownerModeDigestV3(writerAlias.CurrentCheckpointSignature)
	writerPins := pins
	writerPins.ApprovalOriginal = v8RawTest(t, writerApproval)
	writerPins.ApprovalSignature = v8FixtureSign(reviewer, BI2XFeeBotOriginalReadDomainV1, writerPins.ApprovalOriginal)
	writerPins.ApprovalSHA256 = ownerModeDigestV3(writerPins.ApprovalOriginal)
	writerAlias.ApprovalOriginalBytes, writerAlias.ApprovalSignature = writerPins.ApprovalOriginal, writerPins.ApprovalSignature
	writerRead, err := VerifyBI2XFeeBotOriginalReadApprovalV1(writerPins, now)
	if err != nil {
		t.Fatal("writer alias fixture must reach the old-role check", err)
	}
	if got, err := writerRead.MatchHistoricalTerminal(v8RawTest(t, writerAlias), f.pins, now); err == nil || len(got.TerminalOriginalBytes) != 0 {
		t.Fatal("old grant issuer was reused as independently signed current writer")
	}

	old := f.pins
	old.RootSigner = pins.Reviewer
	if got, err := read.MatchHistoricalTerminal(raw, old, now); err == nil || len(got.TerminalOriginalBytes) != 0 {
		t.Fatal("fixed signed current read cannot repair missing original independent root authority")
	}
}
