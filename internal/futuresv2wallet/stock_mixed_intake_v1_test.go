package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"sort"
	"testing"
)

type mixedIntakeFixtureV1 struct {
	pins                               StockMixedIntakePinsV1
	raw                                StockMixedIntakeRawV1
	maker                              StockMixedOpenerConsentV1
	pool                               StockMixedOrdinaryPoolProofV1
	pub                                StockMixedPublicationApprovalV1
	plan                               StockMixedExecutionPlanV1
	makerKey, poolKey, pubKey, planKey ed25519.PrivateKey
}

func (f *mixedIntakeFixtureV1) sign(t *testing.T) {
	t.Helper()
	doc := func(raw any, domain string, key ed25519.PrivateKey) StockMixedSignedRawV1 {
		b := feeRecoveryTestRawV5(t, raw)
		return StockMixedSignedRawV1{b, ed25519.Sign(key, append([]byte(domain), b...))}
	}
	f.raw.Maker = doc(f.maker, StockMixedOpenerConsentDomainV1, f.makerKey)
	f.raw.Pool = doc(f.pool, StockMixedOrdinaryPoolDomainV1, f.poolKey)
	f.raw.Publication = doc(f.pub, StockMixedPublicationDomainV1, f.pubKey)
	f.plan.MakerConsentSHA256 = ownerModeDigestV3(f.raw.Maker.Original)
	f.plan.PoolProofSHA256 = ownerModeDigestV3(f.raw.Pool.Original)
	f.plan.MixedPublicationSHA256 = ownerModeDigestV3(f.raw.Publication.Original)
	f.raw.Plan = doc(f.plan, StockMixedExecutionPlanDomainV1, f.planKey)
	f.pins.PlanSHA256 = ownerModeDigestV3(f.raw.Plan.Original)
}

func newMixedNativeIntakeFixtureV1(t *testing.T, side string) mixedIntakeFixtureV1 {
	t.Helper()
	f := newMixedObservationFixtureV1(t, side, mixedQtyAtom8V1, false)
	var a mixedIntakeFixtureV1
	a.pins.Maker, a.makerKey = v8FixtureSigner(5, "mixed-fixture-maker")
	a.pins.OrdinaryPool, a.poolKey = v8FixtureSigner(6, "mixed-fixture-pool")
	a.pins.Publication, a.pubKey = v8FixtureSigner(7, "mixed-fixture-publication")
	a.pins.Plan, a.planKey = v8FixtureSigner(8, "mixed-fixture-independent-plan")
	a.pins.ActionRef = f.c.ActionRef
	a.pins.MakerOwnerID = f.first.Account
	a.pins.PoolOwnerID = "mixed-fixture-pool-owner"
	a.pins.PoolCustodyRef = "mixed-fixture-pool-custody"
	a.pins.PoolApprovalRef = "mixed-fixture-funding-approval"
	a.pins.FundingRef = "mixed-fixture-funding-proof"
	a.pins.OriginalGrantSHA256 = modeFixtureHashV3("e")
	a.pins.OriginalGrantEpoch = 5
	a.pins.Destination = "mixed-fixture-stock-outcomes"
	a.pins.ApprovedUntilUnix = 117
	cpKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	preheads := make([]StockMixedScopePreheadV1, 0, 9)
	poolRow := ownerModeRecoveryCustodyV3{a.pins.PoolOwnerID, a.pins.PoolCustodyRef, 4, modeFixtureHashV3("f")}
	custody := make([]ownerModeRecoveryCustodyV3, 0, len(f.v.custody)+1)
	for _, c := range f.v.custody {
		custody = append(custody, c)
	}
	custody = append(custody, poolRow)
	sort.Slice(custody, func(i, j int) bool { return custody[i].OwnerID < custody[j].OwnerID })
	for _, symbol := range stockMixedSymbolsV1 {
		p := f.v.pin
		p.Symbol, p.CheckpointRef = symbol, "fixture-checkpoint:"+symbol
		target := symbol == f.v.pin.Symbol
		stockRows := []OwnerModeRecoveryBookRowV3{}
		lots := []ownerModeRecoveryLotV3{}
		if target {
			stockRows = append(stockRows, f.first, f.second)
			for _, lot := range f.v.lots {
				lots = append(lots, lot)
			}
		} else {
			p.WriterID = "fixture-writer:" + symbol
		}
		book := feeRecoveryTestRawV5(t, map[string]any{"version": 3, "releaseRef": p.ReleaseRef, "releaseEpoch": p.ReleaseEpoch, "symbol": symbol, "bookSequence": p.BookSequence, "orders": stockRows})
		p.BookSHA256 = ownerModeDigestV3(book)
		source := feeRecoveryTestRawV5(t, map[string]any{"version": 3, "releaseRef": p.ReleaseRef, "releaseEpoch": p.ReleaseEpoch, "symbol": symbol,
			"writerId": p.WriterID, "writerGeneration": p.WriterGeneration, "sourceSequence": p.SourceSequence, "bookSequence": p.BookSequence, "bookSha256": p.BookSHA256,
			"custody": custody, "positions": lots, "effects": []any{}, "outcomes": []any{}, "outbox": []any{}})
		p.SourceSHA256 = ownerModeDigestV3(source)
		reader := feeRecoveryTestRawV5(t, nativePlanPrestateReadV1{Version: 3, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: symbol,
			WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: p.SourceSequence, BookSequence: p.BookSequence,
			SourceSHA256: p.SourceSHA256, BookSHA256: p.BookSHA256, SourceBytes: base64.StdEncoding.EncodeToString(source), BookBytes: base64.StdEncoding.EncodeToString(book)})
		cp := feeRecoveryTestRawV5(t, NativePlanCheckpointV1{Version: 3, CheckpointRef: p.CheckpointRef, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: symbol,
			WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: p.SourceSequence, BookSequence: p.BookSequence, SourceSHA256: p.SourceSHA256,
			BookSHA256: p.BookSHA256, ObservedUnix: 100, ExpiresUnix: 128})
		signature := ed25519.Sign(cpKey, append([]byte(nativeStockCheckpointDomainV1), cp...))
		a.raw.Scopes = append(a.raw.Scopes, StockMixedScopeRawV1{reader, cp, signature})
		a.pins.ScopeCheckpoints = append(a.pins.ScopeCheckpoints, p)
		preheads = append(preheads, StockMixedScopePreheadV1{Symbol: symbol, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration,
			LeaseSHA256: p.LeaseSHA256, CheckpointRef: p.CheckpointRef, CheckpointSignerRef: p.CheckpointSignerRef, CheckpointKeySHA256: ownerModeDigestV3(p.CheckpointSigner),
			CheckpointManifestSHA256: ownerModeDigestV3(cp), CheckpointSignatureSHA256: ownerModeDigestV3(signature),
			SourceSequence: p.SourceSequence, BookSequence: p.BookSequence, SourceSHA256: p.SourceSHA256, BookSHA256: p.BookSHA256, DispatchSequence: 0})
		if target {
			v, e := VerifyNativePlanPrestateV1(p, reader, cp, signature, 110)
			if e != nil {
				t.Fatal("bad stock target fixture:", e)
			}
			f.v = v
			f.p.Head, f.c.Head, f.a.Head, f.i.Head = conditionalHeadV1(v), conditionalHeadV1(v), conditionalHeadV1(v), conditionalHeadV1(v)
		}
	}
	p, c, cs, abs, as, inventory := f.materials(t)
	a.pins.Book = p
	a.raw.Close, a.raw.Absence, a.raw.Inventory = StockMixedSignedRawV1{c, cs}, StockMixedSignedRawV1{abs, as}, inventory
	var err error
	a.raw.Observation, err = PrepareStockMixedBookObservationV1(f.v, p, c, cs, abs, as, inventory, 110)
	if err != nil {
		t.Fatal("bad signed observation fixture:", err)
	}
	d := ownerModeDigestV3(a.raw.Observation)
	h := p.Head
	a.maker = StockMixedOpenerConsentV1{1, StockMixedOpenerConsentKindV1, f.c.ActionRef, f.c.EffectID, h, d, a.pins.MakerOwnerID, f.first.ID, f.first.Version, a.pins.Maker.Ref, 104, 119}
	a.pool = StockMixedOrdinaryPoolProofV1{1, StockMixedOrdinaryPoolKindV1, f.c.ActionRef, f.c.EffectID, h, d, poolRow.OwnerID, poolRow.CustodyRef, poolRow.Version, poolRow.CustodySHA256, a.pins.FundingRef, a.pins.PoolApprovalRef, a.pins.OrdinaryPool.Ref, 105, 119}
	a.pub = StockMixedPublicationApprovalV1{1, StockMixedPublicationKindV1, f.c.ActionRef, f.c.EffectID, h, d, a.pins.OriginalGrantSHA256, a.pins.OriginalGrantEpoch, a.pins.Destination, StockMixedPublicationReaderRoleV1, a.pins.Publication.Ref, 106, 119}
	a.plan = StockMixedExecutionPlanV1{Version: 1, Kind: StockMixedExecutionPlanKindV1, ActionRef: f.c.ActionRef, EffectID: f.c.EffectID, Head: h,
		TradeID: "mixed-trade-" + ownerModeDigestV3([]byte("BITDX_FUTURES_STOCK_MIXED_TRADE_V1\n"+f.c.EffectID)), SignerRef: a.pins.Plan.Ref, ObservationSHA256: d, ScopePreheads: preheads, ObservedUnix: 107, ExpiresUnix: 118}
	a.sign(t)
	return a
}

func TestStockMixedIntakeAuthenticatesExactNativeOriginalsV1(t *testing.T) {
	for _, side := range []string{"LONG", "SHORT"} {
		t.Run(side, func(t *testing.T) {
			a := newMixedNativeIntakeFixtureV1(t, side)
			ids := []stockMixedProofIdentityV1{
				stockMixedProofIdentityForV1(a.pins.Book.CloseOwner), stockMixedProofIdentityForV1(a.pins.Book.ProtectionAbsenceSigner),
				stockMixedProofIdentityForV1(a.pins.Maker), stockMixedProofIdentityForV1(a.pins.OrdinaryPool), stockMixedProofIdentityForV1(a.pins.Publication), stockMixedProofIdentityForV1(a.pins.Plan)}
			if _, preheads, _, _, ok := stockMixedCheckpointSetV1(a.pins, a.raw.Scopes, ids, 110); !ok || len(preheads) != 9 {
				t.Fatal("fixture did not establish genuinely verified all-nine current preheads")
			}
			proof, err := VerifyStockMixedIntakeV1(a.pins, a.raw, 110)
			if err != nil {
				t.Fatal(err)
			}
			i, ok := proof.NativeInvocation(110)
			if !ok || i.ActionRef != a.plan.ActionRef || i.EffectID != a.plan.EffectID || i.TradeID != a.plan.TradeID ||
				!bytes.Equal(i.PlanOriginal, a.raw.Plan.Original) || !bytes.Equal(i.ObservationOriginal, a.raw.Observation) ||
				i.CloseSignatureDigest != sha256.Sum256(a.raw.Close.Signature) || i.AbsenceSignatureDigest != sha256.Sum256(a.raw.Absence.Signature) ||
				i.MakerKeyDigest != sha256.Sum256(a.pins.Maker.Key) || i.MakerSignatureDigest != sha256.Sum256(a.raw.Maker.Signature) ||
				i.PlanKeyDigest != sha256.Sum256(a.pins.Plan.Key) || i.PlanSignatureDigest != sha256.Sum256(a.raw.Plan.Signature) ||
				i.PoolKeyDigest != sha256.Sum256(a.pins.OrdinaryPool.Key) || i.PoolSignatureDigest != sha256.Sum256(a.raw.Pool.Signature) ||
				i.PublicationKeyDigest != sha256.Sum256(a.pins.Publication.Key) || i.PublicationSignatureDigest != sha256.Sum256(a.raw.Publication.Signature) ||
				i.ProofRosterDigest != sha256.Sum256(i.ProofRosterOriginal) {
				t.Fatal("native invocation did not preserve actual original evidence")
			}
			var roster stockMixedProofRosterV1
			if !ownerModeDecodeV3(i.ProofRosterOriginal, &roster, 8192) || roster.ScopePreheadsSHA256 != ownerModeDigestV3(feeRecoveryTestRawV5(t, a.plan.ScopePreheads)) || len(roster.Proofs) != 6 ||
				roster.Proofs[2].SignerRef != a.pins.Maker.Ref || roster.Proofs[2].OriginalSHA256 != ownerModeDigestV3(a.raw.Maker.Original) {
				t.Fatal("immutable proof roster mismatch")
			}
			a.raw.Plan.Original[0] = 'X'
			i.PlanOriginal[0] = 'Y'
			again, ok := proof.NativeInvocation(116)
			if !ok || !json.Valid(again.PlanOriginal) || again.ProofRosterDigest != i.ProofRosterDigest {
				t.Fatal("proof not owned")
			}
			if _, ok := proof.NativeInvocation(117); ok {
				t.Fatal("expired invocation still escaped")
			}
			if _, ok := proof.NativeInvocation(106); ok {
				t.Fatal("future plan escaped")
			}
			if _, ok := (VerifiedStockMixedIntakeV1{}).NativeInvocation(110); ok {
				t.Fatal("fabricated zero proof escaped")
			}
		})
	}
}

func TestStockMixedIntakeRefusesIndependentlySignedButWrongEvidenceV1(t *testing.T) {
	cases := map[string]func(*mixedIntakeFixtureV1){
		"wrong-maker-owner":          func(f *mixedIntakeFixtureV1) { f.maker.OwnerID = f.plan.Head.WriterID },
		"wrong-maker-revision":       func(f *mixedIntakeFixtureV1) { f.maker.OrderVersion++ },
		"wrong-purpose-domain-value": func(f *mixedIntakeFixtureV1) { f.maker.Kind = StockMixedOrdinaryPoolKindV1 },
		"pool-missing-live-proof":    func(f *mixedIntakeFixtureV1) { f.pool.PoolBeforeSHA256 = modeFixtureHashV3("a") },
		"pool-not-candidate-custody": func(f *mixedIntakeFixtureV1) { f.pool.PoolCustodyRef = f.pins.MakerOwnerID + "-cash" },
		"pool-wrong-revision":        func(f *mixedIntakeFixtureV1) { f.pool.PoolVersion-- },
		"pub-wrong-role":             func(f *mixedIntakeFixtureV1) { f.pub.Role = "bitdx_futures_v2_atomic_publication_caller" },
		"pub-wrong-grant":            func(f *mixedIntakeFixtureV1) { f.pub.GrantEpoch++ },
		"ref-alias": func(f *mixedIntakeFixtureV1) {
			f.pins.Publication.Ref = f.pins.OrdinaryPool.Ref
			f.pub.SignerRef = f.pins.Publication.Ref
		},
		"key-alias": func(f *mixedIntakeFixtureV1) { f.pins.Publication.Key = f.pins.OrdinaryPool.Key; f.pubKey = f.poolKey },
		"checkpoint-alias": func(f *mixedIntakeFixtureV1) {
			f.pins.Maker.Key = f.pins.ScopeCheckpoints[0].CheckpointSigner
			f.makerKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
		},
		"writer-alias": func(f *mixedIntakeFixtureV1) {
			f.pins.Maker.Ref = f.pins.ScopeCheckpoints[0].WriterID
			f.maker.SignerRef = f.pins.Maker.Ref
		},
		"not-version-one":             func(f *mixedIntakeFixtureV1) { f.pub.Version++ },
		"before-observation":          func(f *mixedIntakeFixtureV1) { f.maker.ObservedUnix = 101 },
		"future-consent":              func(f *mixedIntakeFixtureV1) { f.maker.ObservedUnix = 111 },
		"plan-predates-publication":   func(f *mixedIntakeFixtureV1) { f.plan.ObservedUnix = 105 },
		"plan-outlives-publication":   func(f *mixedIntakeFixtureV1) { f.pub.ExpiresUnix = 117 },
		"one-stock-missing":           func(f *mixedIntakeFixtureV1) { f.plan.ScopePreheads = f.plan.ScopePreheads[:8] },
		"duplicate-stock":             func(f *mixedIntakeFixtureV1) { f.plan.ScopePreheads[3] = f.plan.ScopePreheads[2] },
		"wrong-dispatch":              func(f *mixedIntakeFixtureV1) { f.plan.ScopePreheads[4].DispatchSequence++ },
		"forged-checkpoint-signature": func(f *mixedIntakeFixtureV1) { f.raw.Scopes[4].CheckpointSignature[0] ^= 1 },
		"forged-checkpoint-raw-hash": func(f *mixedIntakeFixtureV1) {
			f.plan.ScopePreheads[4].CheckpointManifestSHA256 = modeFixtureHashV3("e")
		},
		"wrong-stable-trade": func(f *mixedIntakeFixtureV1) { f.plan.TradeID = "mixed-trade-" + modeFixtureHashV3("e") },
		"wrong-effect":       func(f *mixedIntakeFixtureV1) { f.plan.EffectID = "mixed-effect-" + modeFixtureHashV3("e") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			a := newMixedNativeIntakeFixtureV1(t, "LONG")
			mutate(&a)
			a.sign(t)
			p, err := VerifyStockMixedIntakeV1(a.pins, a.raw, 110)
			if _, ok := p.NativeInvocation(110); err == nil || ok {
				t.Fatal("wrong independent proof had an invocation")
			}
		})
	}
}

func TestStockMixedIntakeRefusesUnpinnedOrModifiedRawV1(t *testing.T) {
	cases := map[string]func(*mixedIntakeFixtureV1){
		"signature-purpose-replay": func(f *mixedIntakeFixtureV1) {
			f.raw.Maker.Signature = ed25519.Sign(f.makerKey, append([]byte(StockMixedExecutionPlanDomainV1), f.raw.Maker.Original...))
		},
		"mismatched-plan-pin":    func(f *mixedIntakeFixtureV1) { f.pins.PlanSHA256 = modeFixtureHashV3("d") },
		"observation-changed":    func(f *mixedIntakeFixtureV1) { f.raw.Observation = append(f.raw.Observation, ' ') },
		"missing-pool-proof":     func(f *mixedIntakeFixtureV1) { f.raw.Pool = StockMixedSignedRawV1{} },
		"unprovisioned-role":     func(f *mixedIntakeFixtureV1) { f.pins.Publication = OwnerFeeSignerPinV1{} },
		"legacy-ten-stock-shape": func(f *mixedIntakeFixtureV1) { f.raw.Scopes = append(f.raw.Scopes, f.raw.Scopes[0]) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			a := newMixedNativeIntakeFixtureV1(t, "SHORT")
			mutate(&a)
			p, err := VerifyStockMixedIntakeV1(a.pins, a.raw, 110)
			if _, ok := p.NativeInvocation(110); err == nil || ok {
				t.Fatal("altered original had an invocation")
			}
		})
	}
}
