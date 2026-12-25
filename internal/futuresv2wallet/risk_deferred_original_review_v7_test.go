package futuresv2wallet

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"testing"
	"time"
)

func TestRiskDeferredOriginalV7ActualInitialCashAndClaims(t *testing.T) {
	f, coverage := nativePayableSmallLedgerV7(t)
	s := f.start.Scope
	fx := &f.facts[0]
	r := f.receipts[0]
	d := *fx.Debtor
	wlot := rnTestLot(s, "willing-lot", "willing", "SHORT", 10, 2, 0, "15", "2", "2")
	w := rnTestReduce(wlot, 10, 2, 0, "15", "0", "4", "0", "0", "2", "0", "0", "0")
	var read RiskDeferredOriginalReadbackV7
	clearOwner, clearCust, clearFund := "clearing", "clearing-custody", "clearing-funding"
	clearHash := rnTestHash("actual separate clearing funding")
	beforeClear, afterClear := rnTestHash("clearing original pre"), rnTestHash("clearing original post")
	book := rnTestJSON(t, map[string]any{"version": 7, "lane": s.Lane, "releaseRef": s.ReleaseRef, "releaseEpoch": s.ReleaseEpoch, "symbol": s.Symbol, "bookSequence": fx.BeforeHead.BookSequence, "orders": []any{}})
	read.PreBookOriginal, read.PostBookOriginal = book, bytes.Clone(book)
	source := func(after bool) riskDeferredSourceV7 {
		b, c := d.Before, w.Before
		clearingVersion, clearingDigest, seq, dispatch := int64(1), beforeClear, fx.BeforeHead.SourceSequence, int64(0)
		if after {
			b, c = d.After, w.After
			clearingVersion, clearingDigest, seq, dispatch = 2, afterClear, fx.BeforeHead.SourceSequence+1, 1
		}
		return riskDeferredSourceV7{Version: 7, Lane: s.Lane, ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, Symbol: s.Symbol, SourceSequence: seq, BookSequence: fx.BeforeHead.BookSequence, BookSHA256: ownerModeDigestV3(book), DispatchSequence: dispatch, Custody: []RiskNativeCustodyV1{b.Custody, c.Custody}, Positions: []RiskNativeLotV1{b, c}, OldOriginals: []json.RawMessage{}, PairedPhysicalComponents: []json.RawMessage{}, Physical: []riskDeferredPhysicalFactV7{}, Clearing: []riskDeferredClearingHeadV7{{s.Symbol, clearOwner, clearCust, clearingDigest, clearingVersion}}, Reserves: []json.RawMessage{}, Sinks: []json.RawMessage{}}
	}
	pre := source(false)
	read.PreSourceOriginal = rnTestJSON(t, pre)
	fx.BeforeHead.SourceSHA256 = ownerModeDigestV3(read.PreSourceOriginal)
	fx.BeforeHead.BookSHA256 = ownerModeDigestV3(book)
	fx.AfterHead.BookSequence = fx.BeforeHead.BookSequence
	fx.AfterHead.BookSHA256 = fx.BeforeHead.BookSHA256
	fx.AfterHead.SourceSequence = fx.BeforeHead.SourceSequence + 1
	f.start.Head.SourceSHA256 = fx.BeforeHead.SourceSHA256
	f.start.Head.BookSHA256 = fx.BeforeHead.BookSHA256
	// Native settlement approval is actual independently expected original bytes.
	read.SettlementApprovalOriginal = rnTestJSON(t, map[string]any{"fixture": "independently admitted settlement"})
	fx.IndependentSettlementApprovalSHA256 = ownerModeDigestV3(read.SettlementApprovalOriginal)
	pair := RiskPairedPlanV2{Version: 2, Scope: s, Head: fx.BeforeHead, Kind: "LIQUIDATION", EffectID: r.EffectID, ApprovalSHA256: fx.IndependentSettlementApprovalSHA256, PriceMode: fx.ExecutionPriceMode, PricePolicyRef: "fixture-price-policy", PricePolicySHA256: fx.ExecutionPricePolicySHA256, PriceProofSHA256: fx.ExecutionPriceProofSHA256, PriceBoundsSHA256: fx.ExecutionPriceBoundsSHA256, QuantityRaw: r.QuantityRaw, ExecutionPriceRaw: r.ExecutionPriceRaw, PriceTickRaw: fx.ExecutionPriceTickRaw, PriceMinRaw: fx.ExecutionPriceMinRaw, PriceMaxRaw: fx.ExecutionPriceMaxRaw, ObservedMS: fx.BeforeHead.ObservedMS, ExpiresMS: fx.BeforeHead.ExpiresMS, Debtor: d.Before, Opposite: w.Before, DebtorFeePolicySHA256: f.start.LiquidationFeePolicySHA256, OppositeFeePolicySHA256: rnTestHash("actual explicit zero opposite fee policy"), OppositeFeeClass: "EXPLICIT_ZERO", DebtorEntryRateRaw8: 0}
	read.PairedPlanOriginal = rnTestJSON(t, pair)
	pairSHA := ownerModeDigestV3(read.PairedPlanOriginal)
	read.PairedProofDigest = riskFixtureHexV7(t, rnTestHash("actual independent paired approval proof"))
	consent := riskFundedWillingConsentV7{Version: 1, EffectID: r.EffectID, OperationPlanSHA256: pairSHA, Scope: s, Head: fx.BeforeHead, OwnerID: w.Before.OwnerID, LotID: w.Before.ID, Before: w.Before, QuantityRaw: r.QuantityRaw, ExecutionPriceRaw: r.ExecutionPriceRaw, FeeClass: "EXPLICIT_ZERO", FeePolicySHA256: pair.OppositeFeePolicySHA256, ExpiresMS: pair.ExpiresMS}
	read.WillingConsentOriginal = rnTestJSON(t, consent)
	read.WillingKeyDigest, read.WillingSignature = riskFixtureKeyAndSigV7(81, read.WillingConsentOriginal)
	funded := riskFundedPlanReadV7{Version: 1, EffectID: r.EffectID, Kind: r.Kind, OperationPlanSHA256: pairSHA, ClearingRef: clearCust, ClearingApprovalRef: "clear-approval", ClearingApprovalSHA256: rnTestHash("actual clearing approval"), ClearingBeforeSHA256: beforeClear, ClearingFundingSHA256: clearHash, ClearingVersion: 1, CoverageAmountRaw: "0", WillingOwner: w.Before.OwnerID, WillingLot: w.Before.ID, WillingConsentSHA256: ownerModeDigestV3(read.WillingConsentOriginal), WillingConsentKeySHA256: hex.EncodeToString(read.WillingKeyDigest), WillingConsentSignatureSHA256: ownerModeDigestV3(read.WillingSignature), ExpiresMS: pair.ExpiresMS}
	read.FundedPlanOriginal = rnTestJSON(t, funded)
	bp := riskPayableConsentReadV7{Version: 1, EffectID: r.EffectID, IncidentID: s.IncidentID, Scope: s, Head: fx.BeforeHead, FundedPlanSHA256: ownerModeDigestV3(read.FundedPlanOriginal), PairedPlanSHA256: pairSHA, WillingConsentSHA256: ownerModeDigestV3(read.WillingConsentOriginal), BeneficiaryOwner: w.Before.OwnerID, BeneficiaryLotID: w.Before.ID, ActualLossRaw: "10", ActualPaidRaw: "2", GrossProfitRaw: "5", ImmediateCreditRaw: "2", BeneficiaryPayableRaw: "3", ClearingReceivableRaw: "5", ClearingGrossRaw: "5", ClearingActualCreditRaw: "0", DeferredPayableRaw: "8", Nonspendable: true, ExpiresMS: pair.ExpiresMS}
	read.BeneficiaryConsentOriginal = rnTestJSON(t, bp)
	pay := riskPayablePlanReadV7{bp, ownerModeDigestV3(read.BeneficiaryConsentOriginal)}
	read.PayablePlanOriginal = rnTestJSON(t, pay)
	read.DebtorCashOriginal = rnTestJSON(t, riskDeferredCashV7{r.EffectID, "DEBTOR", d.Before.Custody, d.After.Custody, "2", "0", "", "", "0", "0", "0", fx.NativeTxID})
	read.WillingCashOriginal = rnTestJSON(t, riskDeferredCashV7{r.EffectID, "WILLING", w.Before.Custody, w.After.Custody, "0", "2", "5", "3", "0", "0", "0", fx.NativeTxID})
	d.NativeCashPostingSHA256 = ownerModeDigestV3(read.DebtorCashOriginal)
	w.NativeCashPostingSHA256 = ownerModeDigestV3(read.WillingCashOriginal)
	fx.Debtor = &d
	timing := riskDeferredTimingV7{Version: 1, EffectID: r.EffectID, Lane: s.Lane, ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, Symbol: s.Symbol, ClearingOwner: clearOwner, CustodyRef: clearCust, FundingRef: clearFund, FundingSHA256: clearHash, ApprovalSHA256: funded.ClearingApprovalSHA256, BeforeVersion: 1, AfterVersion: 2, BeforeSHA256: beforeClear, AfterSHA256: afterClear, ActualLossRaw: "10", ActualPaidRaw: "2", GrossOppositeProfitRaw: "5", ActualOppositeCreditRaw: "2", DeferredPayableRaw: "8", BeneficiaryPayableRaw: "3", ClearingReceivableRaw: "5", ClearingActualCreditRaw: "0", OrdinaryTimingGapRaw: "-5", ActualClearingNetRaw: "0", PrincipalBeforeRaw: "8", PrincipalAfterRaw: "8", SurplusBeforeRaw: "0", SurplusAfterRaw: "0", NativeTxID: fx.NativeTxID}
	read.TimingPostingOriginal = rnTestJSON(t, timing)
	claim := func(kind, owner, cust, fund, fhash, posting, gross, cash, amount string) riskPayableOriginalV2 {
		return riskPayableOriginalV2{Version: 2, PayableRef: "payable-v7-" + ownerModeDigestV3([]byte(r.EffectID+"\n"+kind)), EffectID: r.EffectID, IncidentID: s.IncidentID, Lane: s.Lane, ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, Symbol: s.Symbol, Asset: s.Asset, RecipientKind: kind, RecipientOwner: owner, SourceLotID: w.Before.ID, CustodyRef: cust, FundingRef: fund, FundingSHA256: fhash, PlanSHA256: ownerModeDigestV3(read.PayablePlanOriginal), InitialCashPostingSHA256: posting, GrossClaimRaw: gross, ImmediateCreditRaw: cash, DeferredPayableRaw: amount, Nonspendable: true, NativeTxID: fx.NativeTxID}
	}
	bc := claim("BENEFICIARY", w.Before.OwnerID, w.Before.Custody.CustodyRef, w.Before.Custody.FundingEvidenceRef, w.Before.Custody.FundingSHA256, w.NativeCashPostingSHA256, "5", "2", "3")
	cc := claim("CLEARING", clearOwner, clearCust, clearFund, clearHash, ownerModeDigestV3(read.TimingPostingOriginal), "5", "0", "5")
	read.BeneficiaryClaimOriginal = rnTestJSON(t, bc)
	read.ClearingClaimOriginal = rnTestJSON(t, cc)
	comp := riskDeferredFundedPairV7{Debtor: &d, Willing: &w, Payables: []riskPayableOriginalV2{bc, cc}, ActualTradingLossRaw: "10", DebtorTradingPaidRaw: "2", TradingDeficitAddedRaw: "8", TradingCoveredRaw: "0", UnpaidFeeAddedRaw: "0", QuantityRaw: r.QuantityRaw, ExecutionPriceRaw: r.ExecutionPriceRaw, ActualPlanDigest: pairSHA, Timing: timing}
	read.FundedOriginal = rnTestJSON(t, comp)
	post := source(true)
	for _, q := range []struct{ kind, leg, sha string }{{"CASH", "DEBTOR", d.NativeCashPostingSHA256}, {"CASH", "WILLING", w.NativeCashPostingSHA256}, {"LOT", "DEBTOR", d.NativeLotSliceSHA256}, {"LOT", "WILLING", w.NativeLotSliceSHA256}, {"FUNDED_COMPONENT", "FUNDED", ownerModeDigestV3(read.FundedOriginal)}, {"PAYABLE_TIMING", "CLEARING", ownerModeDigestV3(read.TimingPostingOriginal)}, {"DEFERRED_PAYABLE", bc.PayableRef, ownerModeDigestV3(read.BeneficiaryClaimOriginal)}, {"DEFERRED_PAYABLE", cc.PayableRef, ownerModeDigestV3(read.ClearingClaimOriginal)}, {"PAYABLE_BALANCE", bc.PayableRef, rnTestHash("actual beneficiary balance row")}, {"PAYABLE_BALANCE", cc.PayableRef, rnTestHash("actual clearing balance row")}, {"PAYABLE_SINK_CURRENT", "SINK", rnTestHash("actual sink row")}} {
		post.Physical = append(post.Physical, riskDeferredPhysicalFactV7{r.EffectID, s.IncidentID, r.Kind, q.kind, q.leg, q.sha})
	}
	read.PostSourceOriginal = rnTestJSON(t, post)
	fx.AfterHead.SourceSHA256 = ownerModeDigestV3(read.PostSourceOriginal)
	witness := riskDeferredWitnessV7{Version: 7, EffectID: r.EffectID, IncidentID: s.IncidentID, Lane: s.Lane, ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, NativeTxID: fx.NativeTxID}
	symbols := []string{s.Symbol}
	if s.Lane == "STOCK_NINE" {
		symbols = []string{"ADA-BI2XUSD", "AVAX-BI2XUSD", "BTC-BI2XUSD", "DOGE-BI2XUSD", "ETH-BI2XUSD", "LINK-BI2XUSD", "SOL-BI2XUSD", "TAO-BI2XUSD", "XRP-BI2XUSD"}
	}
	for _, sym := range symbols {
		a, b := fx.BeforeHead, fx.AfterHead
		out := int64(1)
		if sym != s.Symbol {
			a.SourceSHA256 = rnTestHash(sym + " before source")
			b.SourceSHA256 = rnTestHash(sym + " after source")
			a.BookSHA256 = rnTestHash(sym + " book")
			b.BookSHA256 = a.BookSHA256
			out = 0
		}
		witness.Heads = append(witness.Heads, riskDeferredWitnessHeadV7{sym, a.WriterID, a.Generation, a.LeaseSHA256, a.CheckpointRef, a.SourceSequence, a.SourceSHA256, a.BookSequence, a.BookSHA256, b.SourceSequence, b.SourceSHA256, b.BookSequence, b.BookSHA256, 0, out})
	}
	read.SourceWitnessOriginal = rnTestJSON(t, witness)
	fx.NativeSourceWitnessSHA256 = ownerModeDigestV3(read.SourceWitnessOriginal)
	f.startRaw = rnTestJSON(t, f.start)
	entries, ledger := f.inputs(t, 1)
	read.ReceiptOriginal, read.NativeFactsOriginal = entries[0].OriginalReceipt, entries[0].NativeFacts
	read.SameXidWitnessOriginal = rnTestJSON(t, riskDeferredXIDV7{r.EffectID, entries[0].Pin.OriginalReceiptSHA256, entries[0].Pin.NativeFactsSHA256, fx.NativeSourceWitnessSHA256, fx.NativeTxID})
	entries[0].Pin.SameXIDWitnessSHA256 = ownerModeDigestV3(read.SameXidWitnessOriginal)
	ledger.LedgerReceiptRosterSHA256 = ownerModeDigestV3(rnTestJSON(t, []riskNativeRosterEntryV1{{r.Sequence, r.EffectID, entries[0].Pin.OriginalReceiptSHA256, entries[0].Pin.NativeFactsSHA256, entries[0].Pin.SameXIDWitnessSHA256}}))
	checkpointRoster := []riskDeferredCheckpointRosterV7{}
	for _, h := range witness.Heads {
		checkpointRoster = append(checkpointRoster, riskDeferredCheckpointRosterV7{h.Symbol, h.PreCheckpointRef, rnTestHash(h.Symbol + " independent original manifest")})
	}
	read.CompositionCheckpointRosterOriginal = rnTestJSON(t, checkpointRoster)
	read.CompositionCheckpointRosterProofDigest = riskFixtureHexV7(t, rnTestHash("independent checkpoint roster proof"))
	read.CompositionApprovalOriginal = rnTestJSON(t, riskDeferredCompositionApprovalV7{Version: 7, EffectID: r.EffectID, PairedPlanSHA256: pairSHA, CheckpointRosterSHA256: ownerModeDigestV3(read.CompositionCheckpointRosterOriginal), CheckpointRosterProofSHA256: hex.EncodeToString(read.CompositionCheckpointRosterProofDigest), PublicationRef: "actual-publication-grant", PublicationSHA256: rnTestHash("actual publication grant"), NamespaceRef: "approved-source-namespace", NamespaceSHA256: rnTestHash("actual source namespace"), ExpiresMS: pair.ExpiresMS})
	read.ClearingFundingRef, read.ClearingFundingDigest, read.ClearingCustodySourceDigest, read.ClearingFundingApprovalRef, read.ClearingFundedRaw = clearFund, riskFixtureHexV7(t, clearHash), riskFixtureHexV7(t, rnTestHash("actual clearing source witness")), funded.ClearingApprovalRef, "10"
	read.OutboxOriginal = rnTestJSON(t, riskDeferredOriginalEventV7{Version: 7, EffectID: r.EffectID, IncidentID: s.IncidentID, Lane: s.Lane, ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, Symbol: s.Symbol, Kind: r.Kind, DispatchNo: 1, GrantRef: "actual-publication-grant", GrantGeneration: 1, OriginalReceiptSHA256: entries[0].Pin.OriginalReceiptSHA256, ActualSourceWitnessSHA256: fx.NativeSourceWitnessSHA256, ActualPostSourceSHA256: fx.AfterHead.SourceSHA256, ActualPostBookSHA256: fx.AfterHead.BookSHA256, OriginalPlanSHA256: pairSHA, OriginalCompositionSHA256: ownerModeDigestV3(read.CompositionApprovalOriginal), NativeTxID: fx.NativeTxID})
	read.FundedSignerRef = "funded-signer"
	read.FundedKeyDigest, read.FundedSignature = riskFixtureKeyAndSigV7(82, read.FundedPlanOriginal)
	read.PairedSignerRef = "paired-signer"
	read.PairedKeyDigest, read.PairedSignature = riskFixtureKeyAndSigV7(83, read.PairedPlanOriginal)
	read.PayableSignerRef = "payable-signer"
	read.PayableKeyDigest, read.PayableSignature = riskFixtureKeyAndSigV7(84, read.PayablePlanOriginal)
	read.BeneficiaryKeyDigest, read.BeneficiarySignature = riskFixtureKeyAndSigV7(85, read.BeneficiaryConsentOriginal)
	read.SettlementSignerRef = "settlement-signer"
	read.SettlementKeyDigest, read.SettlementSignature = riskFixtureKeyAndSigV7(86, read.SettlementApprovalOriginal)
	read.CompositionSignerRef = "composition-signer"
	read.CompositionKeyDigest, read.CompositionSignature = riskFixtureKeyAndSigV7(87, read.CompositionApprovalOriginal)
	scope := RiskDeferredOriginalReadScopeV7{s.ReleaseRef, s.ReleaseEpoch, s.Lane, s.Symbol, "current-recovery-writer", 8, rnTestHash("current independent recovery lease"), s.IncidentID, r.EffectID, pairSHA, time.Now().UTC().Unix() + 60}
	raw, e := EncodeRiskDeferredOriginalReadbackV7(read, scope)
	if e != nil {
		t.Fatal(e)
	}
	signPin := func(ref string, b, k, sig []byte) RiskDeferredOriginalApprovalPinV7 {
		return RiskDeferredOriginalApprovalPinV7{ref, ownerModeDigestV3(b), hex.EncodeToString(k), ownerModeDigestV3(sig), rnTestHash(ref + " actual independently accepted original proof")}
	}
	p := RiskDeferredOriginalReviewPinV7{Scope: scope, OriginalReadSHA256: ownerModeDigestV3(raw), IndependentOriginalReadProofSHA256: rnTestHash("independent original read"), IndependentCurrentRecoveryProofSHA256: rnTestHash("independent current authorized read"), CurrentLedgerProofSHA256: ledger.CurrentIndependentLedgerProofSHA256, IndependentClearingFundingProofSHA256: rnTestHash("independent original clearing funding proof"), Funded: signPin(read.FundedSignerRef, read.FundedPlanOriginal, read.FundedKeyDigest, read.FundedSignature), Willing: signPin("", read.WillingConsentOriginal, read.WillingKeyDigest, read.WillingSignature), Paired: signPin(read.PairedSignerRef, read.PairedPlanOriginal, read.PairedKeyDigest, read.PairedSignature), Payable: signPin(read.PayableSignerRef, read.PayablePlanOriginal, read.PayableKeyDigest, read.PayableSignature), Beneficiary: signPin("", read.BeneficiaryConsentOriginal, read.BeneficiaryKeyDigest, read.BeneficiarySignature), Settlement: signPin(read.SettlementSignerRef, read.SettlementApprovalOriginal, read.SettlementKeyDigest, read.SettlementSignature), Composition: signPin(read.CompositionSignerRef, read.CompositionApprovalOriginal, read.CompositionKeyDigest, read.CompositionSignature), PairedPrice: RiskPairedPinV2{OriginalPlanSHA256: pairSHA, IndependentPlanProofSHA256: hex.EncodeToString(read.PairedProofDigest), ApprovalSHA256: pair.ApprovalSHA256, PricePolicySHA256: pair.PricePolicySHA256, PriceProofSHA256: pair.PriceProofSHA256, PriceBoundsSHA256: pair.PriceBoundsSHA256, DebtorFeePolicySHA256: pair.DebtorFeePolicySHA256, OppositeFeePolicySHA256: pair.OppositeFeePolicySHA256, Scope: s, DecisionMS: r.DecisionMS, MaxQtyRaw: r.QuantityRaw, ExpiresMS: pair.ExpiresMS}, CompositionCheckpointRosterSHA256: ownerModeDigestV3(read.CompositionCheckpointRosterOriginal), CompositionCheckpointRosterProofSHA256: hex.EncodeToString(read.CompositionCheckpointRosterProofDigest), ClearingFundingRef: clearFund, ClearingFundingSHA256: clearHash, ClearingCustodySourceSHA256: hex.EncodeToString(read.ClearingCustodySourceDigest), ClearingFundingApprovalRef: funded.ClearingApprovalRef, ClearingFundedRaw: "10"}
	v, e := VerifyRiskDeferredOriginalV7(f.startRaw, entries, ledger, 0, raw, p)
	if e != nil {
		t.Fatal("actual initial original fixture", e)
	}
	a, ok := v.OriginalCashSplit()
	if !ok || a.ActualImmediateCreditRaw != "2" || a.DeferredPayableRaw != "3" || a.ClearingReceivableRaw != "5" || a.ClearingPrincipalAfterRaw != "8" {
		t.Fatal(a)
	}
	// Actual fixed native transport contract, no headers carrying the writer token.
	tlsCfg := v8ClientFixtureTLS(t)
	tlsCfg.Symbol, tlsCfg.Writer = s.Symbol, scope.WriterID
	leaf, e := tls.X509KeyPair(tlsCfg.WriterCertPEM, tlsCfg.WriterKeyPEM)
	if e != nil {
		t.Fatal(e)
	}
	der, spki := sha256.Sum256(leaf.Leaf.Raw), sha256.Sum256(leaf.Leaf.RawSubjectPublicKeyInfo)
	cfg := RiskDeferredOriginalClientConfigV7{TLS: tlsCfg, Scope: scope, ServerSPKISHA256: rnTestHash("fixture server pin"), ReaderCertificateSHA256: hex.EncodeToString(der[:]), ReaderSPKISHA256: hex.EncodeToString(spki[:]), NativeWriterURI: "spiffe://fixture.local/native/writer", NativeWriterCertificateSHA256: rnTestHash("native writer cert"), NativeWriterSPKISHA256: rnTestHash("native writer key")}
	client, e := NewRiskDeferredOriginalClientV7(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	client.http.CloseIdleConnections()
	calls := 0
	reply := raw
	client.http = &http.Client{Transport: atomicV3TestRoundTripper(func(req *http.Request) (*http.Response, error) {
		calls++
		b, err := io.ReadAll(req.Body)
		if err != nil || req.Method != "POST" || req.URL.Path != RiskDeferredOriginalReadPathV7 || req.GetBody != nil || req.Header.Get(WriterOwnerHeader) != "" || req.Header.Get(WriterEpochHeader) != "" || req.Header.Get(WriterTokenHeader) != "" || req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != "" || !bytes.Equal(b, rnTestJSON(t, RiskDeferredOriginalReadRequestV7{scope.Symbol, scope.IncidentID, scope.EffectID})) {
			t.Fatal("unexpected scoped read request")
		}
		return atomicV3TestResponse(200, reply), nil
	})}
	if _, e = client.ReadAndVerifyOriginal(t.Context(), f.startRaw, entries, ledger, 0, p); e != nil || calls != 2 {
		t.Fatal("actual fixed two-read composition", e)
	}
	wrongScope := p
	wrongScope.Scope.EffectID = "foreign"
	if _, e = client.ReadAndVerifyOriginal(t.Context(), f.startRaw, entries, ledger, 0, wrongScope); e == nil || calls != 2 {
		t.Fatal("foreign scope reached role")
	}
	badCfg := cfg
	badCfg.NativeWriterSPKISHA256 = cfg.ReaderSPKISHA256
	if _, e = NewRiskDeferredOriginalClientV7(badCfg); e == nil {
		t.Fatal("writer key reused as independent reader")
	}
	makeClaim := func(c riskPayableOriginalV2, original []byte) RiskNativePayableOriginalInputV7 {
		r := RiskNativePayableOriginalReadV7{PayableRef: c.PayableRef, OriginalBytes: original, PayablePlanBytes: read.PayablePlanOriginal, PayableKey: read.PayableKeyDigest, PayableSignature: read.PayableSignature, BeneficiaryConsentBytes: read.BeneficiaryConsentOriginal, BeneficiaryKey: read.BeneficiaryKeyDigest, BeneficiarySignature: read.BeneficiarySignature, CurrentTotalRaw: c.DeferredPayableRaw, CurrentPaidRaw: "0", CurrentOutstandingRaw: c.DeferredPayableRaw, CurrentRevision: 1, OriginalReceiptDigest: riskFixtureHexV7(t, entries[0].Pin.OriginalReceiptSHA256), SourceWitnessDigest: riskFixtureHexV7(t, fx.NativeSourceWitnessSHA256)}
		p := RiskNativePayableOriginalPinV7{OriginalSHA256: ownerModeDigestV3(original), PayablePlanSHA256: ownerModeDigestV3(read.PayablePlanOriginal), PayableKeySHA256: hex.EncodeToString(read.PayableKeyDigest), PayableSignatureSHA256: ownerModeDigestV3(read.PayableSignature), BeneficiaryConsentSHA256: ownerModeDigestV3(read.BeneficiaryConsentOriginal), BeneficiaryKeySHA256: hex.EncodeToString(read.BeneficiaryKeyDigest), BeneficiarySignatureSHA256: ownerModeDigestV3(read.BeneficiarySignature), OriginalReceiptSHA256: entries[0].Pin.OriginalReceiptSHA256, SourceWitnessSHA256: fx.NativeSourceWitnessSHA256, IndependentReadProofSHA256: rnTestHash("independent current claim " + c.PayableRef), CurrentTotalRaw: c.DeferredPayableRaw, CurrentPaidRaw: "0", CurrentOutstandingRaw: c.DeferredPayableRaw, CurrentRevision: 1}
		return RiskNativePayableOriginalInputV7{r, p}
	}
	originals := []RiskNativePayableOriginalInputV7{makeClaim(bc, read.BeneficiaryClaimOriginal), makeClaim(cc, read.ClearingClaimOriginal)}
	sort.Slice(originals, func(i, j int) bool { return originals[i].Read.PayableRef < originals[j].Read.PayableRef })
	roster := RiskNativePayableRosterPinV7{Scope: s, IndependentCurrentRosterProofSHA256: rnTestHash("actual complete payable head"), ActualPaidRaw: "0", ActualOutstandingRaw: "8"}
	if _, e = ReviewRiskNativePayablesWithDeferredOriginalsV7(f.startRaw, entries, ledger, originals, nil, roster, []RiskNativeVerifiedDeferredOriginalV7{v}); e != nil {
		t.Fatal("combined originals", e)
	}
	if _, e = ReviewRiskNativePayablesWithDeferredOriginalsV7(f.startRaw, entries, ledger, originals, nil, roster, nil); e == nil {
		t.Fatal("missing initial actual cash proof")
	}
	for _, spki := range []string{cfg.ReaderSPKISHA256, cfg.NativeWriterSPKISHA256} {
		badCfg = cfg
		badCfg.ServerSPKISHA256 = spki
		if _, e = NewRiskDeferredOriginalClientV7(badCfg); e == nil {
			t.Fatal("server shares independently pinned reader/native writer key")
		}
	}
	// A plausible independently conserved unilateral reduction is not the
	// same actual paired filled quantity. It cannot stand in for this match.
	wrongW := rnTestReduce(w.Before, 9, 1, 0, "13", "2", "4", "1", "0", "2", "0", "0", "0")
	if !rnReduction(s, wrongW) {
		t.Fatal("separately valid mismatched willing quantity fixture")
	}
	wrongComp := comp
	wrongComp.Willing = &wrongW
	badPair := read
	badPair.FundedOriginal = rnTestJSON(t, wrongComp)
	badRaw, err := EncodeRiskDeferredOriginalReadbackV7(badPair, scope)
	if err != nil {
		t.Fatal(err)
	}
	badPin := p
	badPin.OriginalReadSHA256 = ownerModeDigestV3(badRaw)
	if _, e = VerifyRiskDeferredOriginalV7(f.startRaw, entries, ledger, 0, badRaw, badPin); e == nil {
		t.Fatal("willing quantity different from exact paired fill")
	}
	// Same immutable initial 3+5, then actual independently admitted reserve
	// original coverage2 and exact separate clearing credit2 -> outstanding6.
	for j := 1; j < 3; j++ {
		before := f.facts[j-1].AfterHead
		before.CheckpointRef = fmt.Sprintf("independent-checkpoint-%d", j+1)
		after := before
		after.SourceSequence++
		after.SourceSHA256 = rnTestHash(fmt.Sprintf("actual later source %d", j))
		f.facts[j].BeforeHead, f.facts[j].AfterHead = before, after
	}
	f.ranks[2].Head = f.facts[2].BeforeHead
	later, lp := f.inputs(t, 3)
	later[0].Pin.SameXIDWitnessSHA256 = entries[0].Pin.SameXIDWitnessSHA256
	rs := []riskNativeRosterEntryV1{}
	for j, x := range later {
		rs = append(rs, riskNativeRosterEntryV1{f.receipts[j].Sequence, f.receipts[j].EffectID, x.Pin.OriginalReceiptSHA256, x.Pin.NativeFactsSHA256, x.Pin.SameXIDWitnessSHA256})
	}
	lp.LedgerReceiptRosterSHA256 = ownerModeDigestV3(rnTestJSON(t, rs))
	if _, e = VerifyRiskNativeIncidentLedgerV1(f.startRaw, later, lp); e != nil {
		t.Fatal("later independent ledger fixture", e)
	}
	var clearOriginal *RiskNativePayableOriginalInputV7
	for j := range originals {
		if originals[j].Read.PayableRef == cc.PayableRef {
			clearOriginal = &originals[j]
		}
	}
	if clearOriginal == nil {
		t.Fatal("clearing original")
	}
	clearOriginal.Read.CurrentPaidRaw, clearOriginal.Read.CurrentOutstandingRaw, clearOriginal.Read.CurrentRevision = "2", "3", 2
	clearOriginal.Pin.CurrentPaidRaw, clearOriginal.Pin.CurrentOutstandingRaw, clearOriginal.Pin.CurrentRevision = "2", "3", 2
	r2, f2 := f.receipts[2], f.facts[2]
	before := RiskNativePayableClearingCustodyV7{RiskNativeCustodyV1: RiskNativeCustodyV1{OwnerID: clearOwner, CustodyRef: clearCust, FundingEvidenceRef: clearFund, FundingSHA256: clearHash, CustodySHA256: afterClear, TotalRaw: "8", HeldRaw: "0", Version: 2}, PrincipalRaw: "8", SurplusRaw: "0", FundedRaw: "10"}
	after := before
	after.Version++
	after.CustodySHA256 = rnTestHash("actual later clearing payment head")
	after.TotalRaw, after.PrincipalRaw = "10", "10"
	item := riskPayableAllocationItemV7{PayableRef: cc.PayableRef, OriginalSHA256: clearOriginal.Pin.OriginalSHA256, OwnerID: clearOwner, CustodyRef: clearCust, AmountRaw: "2", ExpectedPaidRaw: "0", PayableRevision: 1, CustodyVersionBefore: before.Version, CustodySHA256Before: before.CustodySHA256, FundingSHA256: clearHash, RecipientKind: "CLEARING"}
	alloc := riskPayableAllocationOriginalV7{Version: 1, EffectID: r2.EffectID, IncidentID: s.IncidentID, Lane: s.Lane, Asset: s.Asset, Symbol: s.Symbol, CoveragePlanSHA256: rnTestHash("actual reserve coverage plan"), CoverageAmountRaw: "2", SinkPaidBeforeRaw: "0", SinkPaidVersion: 1, Allocations: []riskPayableAllocationItemV7{item}, ExpiresMS: 101000}
	ab := rnTestJSON(t, alloc)
	ak, as := riskFixtureKeyAndSigV7(88, ab)
	postCredit := riskPayablePostingReadV7{Version: 1, EffectID: r2.EffectID, IncidentID: s.IncidentID, PayableRef: cc.PayableRef, PayableOriginalSHA256: item.OriginalSHA256, AllocationPlanSHA256: ownerModeDigestV3(ab), CoverageOriginalSHA256: ownerModeDigestV3(coverage), Ordinal: 1, RecipientKind: "CLEARING", AmountRaw: "2", PaidBeforeRaw: "0", PaidAfterRaw: "2", BeforeCustody: rnTestJSON(t, before), AfterCustody: rnTestJSON(t, after), NativeTxID: f2.NativeTxID}
	postb := rnTestJSON(t, postCredit)
	collection := rnTestJSON(t, riskPayableClearingCollectionV7{Version: 1, CollectionKind: "CLEARING_RECEIVABLE", EffectID: r2.EffectID, PayableRef: cc.PayableRef, AmountRaw: "2", Before: before, After: after, NativeTxID: f2.NativeTxID})
	sink := rnTestJSON(t, riskPayableSinkDebitV7{Version: 1, EffectID: r2.EffectID, IncidentID: s.IncidentID, ActualCoverageSHA256: ownerModeDigestV3(coverage), AllocationPlanSHA256: ownerModeDigestV3(ab), AmountRaw: "2", PaidBeforeRaw: "0", PaidAfterRaw: "2", BeforeRevision: 1, AfterRevision: 2, Disbursements: []riskPayableDebitItemV7{{cc.PayableRef, ownerModeDigestV3(postb), "2"}}, NativeTxID: f2.NativeTxID})
	disbursement := RiskNativePayableDisbursementReadV7{AllocationOriginal: ab, AllocationKey: ak, AllocationSignature: as, CoverageOriginal: coverage, SinkDebitOriginal: sink, BeneficiaryPostingOriginal: postb, ClearingCollectionOriginal: collection, ReceiptDigest: riskFixtureHexV7(t, later[2].Pin.OriginalReceiptSHA256), SourceWitnessDigest: riskFixtureHexV7(t, f2.NativeSourceWitnessSHA256)}
	dp := RiskNativePayableDisbursementPinV7{AllocationSHA256: ownerModeDigestV3(ab), AllocationKeySHA256: hex.EncodeToString(ak), AllocationSignatureSHA256: ownerModeDigestV3(as), CoverageSHA256: ownerModeDigestV3(coverage), SinkDebitSHA256: ownerModeDigestV3(sink), PostingSHA256: ownerModeDigestV3(postb), ClearingCollectionSHA256: ownerModeDigestV3(collection), ReceiptSHA256: later[2].Pin.OriginalReceiptSHA256, SourceWitnessSHA256: f2.NativeSourceWitnessSHA256, IndependentReadProofSHA256: rnTestHash("actual exact later disbursement proof"), SameXIDProofSHA256: later[2].Pin.SameXIDWitnessSHA256}
	payments := []RiskNativePayableDisbursementEffectV7{{EffectID: r2.EffectID, Rows: []RiskNativePayableDisbursementInputV7{{Read: disbursement, Pin: dp}}, ActualPostClearing: []RiskNativePayableClearingCustodyV7{after}, ActualPostSourceProofSHA256: rnTestHash("actual after later clearing credit source")}}
	roster.ActualPaidRaw, roster.ActualOutstandingRaw = "2", "6"
	u, e := ReviewRiskNativePayablesWithDeferredOriginalsV7(f.startRaw, later, lp, originals, payments, roster, []RiskNativeVerifiedDeferredOriginalV7{v})
	if e != nil {
		t.Fatal("actual initial8 then actual credit2", e)
	}
	balances, ok := u.Claims()
	if !ok || len(balances) != 2 {
		t.Fatal("retained original claims")
	}
	for _, b := range balances {
		if b.OutstandingRaw != "3" {
			t.Fatal(b)
		}
	}
	bad := read
	bad.WillingCashOriginal = bytes.ReplaceAll(read.WillingCashOriginal, []byte(`"tradingCreditRaw":"2"`), []byte(`"tradingCreditRaw":"3"`))
	raw2, e := EncodeRiskDeferredOriginalReadbackV7(bad, scope)
	if e != nil {
		t.Fatal(e)
	}
	p2 := p
	p2.OriginalReadSHA256 = ownerModeDigestV3(raw2)
	if _, e = VerifyRiskDeferredOriginalV7(f.startRaw, entries, ledger, 0, raw2, p2); e == nil {
		t.Fatal("actual raw credit one extra atom")
	}
	bad = read
	bad.ClearingClaimOriginal = nil
	raw2, e = EncodeRiskDeferredOriginalReadbackV7(bad, scope)
	if e != nil {
		t.Fatal(e)
	}
	p2 = p
	p2.OriginalReadSHA256 = ownerModeDigestV3(raw2)
	if _, e = VerifyRiskDeferredOriginalV7(f.startRaw, entries, ledger, 0, raw2, p2); e == nil {
		t.Fatal("missing original clearing receivable")
	}
	p2 = p
	p2.Funded.KeySHA256 = rnTestHash("wrong original signer key")
	if _, e = VerifyRiskDeferredOriginalV7(f.startRaw, entries, ledger, 0, raw, p2); e == nil {
		t.Fatal("original signer pin substitution")
	}
}
