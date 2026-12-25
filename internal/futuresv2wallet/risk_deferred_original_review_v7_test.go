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
	reserveSourceRow := func(x RiskNativeReserveApprovalV1) json.RawMessage {
		return rnTestJSON(t, map[string]any{"reserveRef": x.Ref, "fundingSha256": x.FundingSHA256, "version": x.Version, "custodySha256": x.CustodySHA256})
	}
	pre := source(false)
	pre.Reserves = []json.RawMessage{reserveSourceRow(*f.start.Reserve)}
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
	post.Reserves = []json.RawMessage{reserveSourceRow(*f.start.Reserve)}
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
	read.CompositionApprovalOriginal = rnTestJSON(t, riskIncidentFundedCompositionApprovalV8{Version: 8, EffectID: r.EffectID, OperationPlanSHA256: pairSHA, FundedPlanSHA256: ownerModeDigestV3(read.FundedPlanOriginal), CheckpointRosterSHA256: ownerModeDigestV3(read.CompositionCheckpointRosterOriginal), CheckpointRosterProofSHA256: hex.EncodeToString(read.CompositionCheckpointRosterProofDigest), PublicationRef: "actual-publication-grant", PublicationSHA256: rnTestHash("actual publication grant"), NamespaceRef: "approved-source-namespace", NamespaceSHA256: rnTestHash("actual source namespace"), ExpiresMS: pair.ExpiresMS})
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
	p := RiskDeferredOriginalReviewPinV7{Scope: scope, OriginalReadSHA256: ownerModeDigestV3(raw), IndependentOriginalReadProofSHA256: rnTestHash("independent original read"), IndependentCurrentRecoveryProofSHA256: rnTestHash("independent current authorized read"), CurrentLedgerProofSHA256: ledger.CurrentIndependentLedgerProofSHA256, IndependentClearingFundingProofSHA256: rnTestHash("independent original clearing funding proof"), Funded: signPin(read.FundedSignerRef, read.FundedPlanOriginal, read.FundedKeyDigest, read.FundedSignature), Willing: signPin("", read.WillingConsentOriginal, read.WillingKeyDigest, read.WillingSignature), Paired: signPin(read.PairedSignerRef, read.PairedPlanOriginal, read.PairedKeyDigest, read.PairedSignature), Payable: signPin(read.PayableSignerRef, read.PayablePlanOriginal, read.PayableKeyDigest, read.PayableSignature), Beneficiary: signPin("", read.BeneficiaryConsentOriginal, read.BeneficiaryKeyDigest, read.BeneficiarySignature), Settlement: signPin(read.SettlementSignerRef, read.SettlementApprovalOriginal, read.SettlementKeyDigest, read.SettlementSignature), Composition: signPin(read.CompositionSignerRef, read.CompositionApprovalOriginal, read.CompositionKeyDigest, read.CompositionSignature), PairedPrice: RiskPairedPinV2{OriginalPlanSHA256: pairSHA, IndependentPlanProofSHA256: hex.EncodeToString(read.PairedProofDigest), ApprovalSHA256: pair.ApprovalSHA256, PricePolicySHA256: pair.PricePolicySHA256, PriceProofSHA256: pair.PriceProofSHA256, PriceBoundsSHA256: pair.PriceBoundsSHA256, DebtorFeePolicySHA256: pair.DebtorFeePolicySHA256, OppositeFeePolicySHA256: pair.OppositeFeePolicySHA256, Scope: s, DecisionMS: r.DecisionMS, MaxQtyRaw: r.QuantityRaw, ExpiresMS: pair.ExpiresMS}, CompositionCheckpointRosterSHA256: ownerModeDigestV3(read.CompositionCheckpointRosterOriginal), CompositionCheckpointRosterProofSHA256: hex.EncodeToString(read.CompositionCheckpointRosterProofDigest), NamespaceRef: "approved-source-namespace", NamespaceSHA256: rnTestHash("actual source namespace"), ClearingFundingRef: clearFund, ClearingFundingSHA256: clearHash, ClearingCustodySourceSHA256: hex.EncodeToString(read.ClearingCustodySourceDigest), ClearingFundingApprovalRef: funded.ClearingApprovalRef, ClearingFundedRaw: "10"}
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
	// Actual whole-incident raw endpoint must consume the same physical
	// original, independently signed current all-nine heads and exact claims.
	incScope := RiskIncidentOriginalReadScopeV7{ApprovalRef: "incident-read-approval", ApprovalSHA256: rnTestHash("incident read approval"), ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, Lane: s.Lane, Symbol: s.Symbol, WriterID: scope.WriterID, WriterGeneration: scope.WriterGeneration, LeaseSHA256: scope.LeaseSHA256, IncidentID: s.IncidentID, StartSHA256: ledger.Start.OriginalStartSHA256, ExpectedSequence: 1, ExpectedLastReceiptSHA256: entries[0].Pin.OriginalReceiptSHA256, ExpiresUnix: scope.ExpiresUnix}
	inc := RiskIncidentOriginalReadbackV7{Version: 7, Lane: s.Lane, ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, Symbol: s.Symbol, IncidentID: s.IncidentID, WriterID: incScope.WriterID, WriterGeneration: incScope.WriterGeneration, LeaseSHA256: incScope.LeaseSHA256, ReadExpiresUnix: incScope.ExpiresUnix, StartOriginal: f.startRaw, StartSignerRef: "incident-start-signer", CurrentSource: read.PostSourceOriginal, CurrentBook: read.PostBookOriginal, Originals: []RiskIncidentOriginalEntryV7{}, Payables: []RiskNativePayableOriginalReadV7{}}
	inc.StartKeyDigest, inc.StartSignature = riskFixtureKeyAndSigV7(97, inc.StartOriginal)
	startPin := signPin(inc.StartSignerRef, inc.StartOriginal, inc.StartKeyDigest, inc.StartSignature)
	startPin.IndependentProofSHA256 = ledger.Start.IndependentStartProofSHA256
	currentProofs := []RiskIncidentCurrentHeadProofV7{}
	nowMS := time.Now().UTC().UnixMilli()
	for _, h := range witness.Heads {
		m := riskIncidentCheckpointManifestV7{Version: 7, NamespaceRef: p.NamespaceRef, Lane: s.Lane, ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, Symbol: h.Symbol, CheckpointRef: "new-current-" + h.Symbol, WriterID: incScope.WriterID, Generation: incScope.WriterGeneration, LeaseSHA256: incScope.LeaseSHA256, SourceSequence: h.PostSourceSequence, SourceSHA256: h.PostSourceSHA256, BookSequence: h.PostBookSequence, BookSHA256: h.PostBookSHA256, IssuedMS: nowMS - 100, ExpiresMS: (incScope.ExpiresUnix + 5) * 1000, PriorCheckpointRef: h.PreCheckpointRef}
		rawM := rnTestJSON(t, m)
		key, sig := riskFixtureKeyAndSigV7(98, rawM)
		digest := ownerModeDigestV3(rawM)
		incScope.CheckpointRoster = append(incScope.CheckpointRoster, RiskIncidentCheckpointPinV7{m.Symbol, m.CheckpointRef, digest})
		inc.CurrentHeads = append(inc.CurrentHeads, RiskIncidentCurrentCheckpointReadV7{Symbol: m.Symbol, WriterID: m.WriterID, WriterGeneration: m.Generation, LeaseSHA256: m.LeaseSHA256, SourceSequence: m.SourceSequence, BookSequence: m.BookSequence, SourceSHA256: m.SourceSHA256, BookSHA256: m.BookSHA256, DispatchNo: h.PostDispatch, CheckpointRef: m.CheckpointRef, ManifestSHA256: digest, Manifest: rawM, SignerRef: "independent-current-checkpoint", SignerKeyDigest: key, Signature: sig})
		currentProofs = append(currentProofs, RiskIncidentCurrentHeadProofV7{Symbol: m.Symbol, NamespaceRef: m.NamespaceRef, WriterID: m.WriterID, LeaseSHA256: m.LeaseSHA256, SourceSHA256: m.SourceSHA256, BookSHA256: m.BookSHA256, WriterGeneration: m.Generation, SourceSequence: m.SourceSequence, BookSequence: m.BookSequence, DispatchNo: h.PostDispatch, Approval: signPin("independent-current-checkpoint", rawM, key, sig)})
	}
	timingSHA := ownerModeDigestV3(read.TimingPostingOriginal)
	inc.Originals = append(inc.Originals, RiskIncidentOriginalEntryV7{Sequence: 1, OriginalReceipt: read.ReceiptOriginal, NativeFacts: read.NativeFactsOriginal, SameXIDWitness: read.SameXidWitnessOriginal, SourceWitness: read.SourceWitnessOriginal, ApprovalOriginal: read.SettlementApprovalOriginal, ApprovalSignerRef: read.SettlementSignerRef, ApprovalKeyDigest: read.SettlementKeyDigest, ApprovalSignature: read.SettlementSignature, EffectID: r.EffectID, Kind: r.Kind, NativeTxID: fx.NativeTxID, PreSource: read.PreSourceOriginal, PreBook: read.PreBookOriginal, PostSource: read.PostSourceOriginal, PostBook: read.PostBookOriginal, Outbox: read.OutboxOriginal, Funded: &RiskNativeFundedReadV7{OriginalBytes: read.FundedOriginal, FundedPlanBytes: read.FundedPlanOriginal, FundedPlanSigner: read.FundedSignerRef, FundedPlanKey: read.FundedKeyDigest, FundedPlanSignature: read.FundedSignature, WillingConsentBytes: read.WillingConsentOriginal, WillingConsentKey: read.WillingKeyDigest, WillingConsentSignature: read.WillingSignature, OriginalReceiptDigest: sha256RawRiskIncidentV7(read.ReceiptOriginal), SourceWitnessDigest: sha256RawRiskIncidentV7(read.SourceWitnessOriginal)}, Operation: &RiskIncidentOperationReadV7{read.PairedPlanOriginal, read.PairedProofDigest, read.PairedSignerRef, read.PairedKeyDigest, read.PairedSignature}, Composition: RiskIncidentCompositionReadV7{read.CompositionApprovalOriginal, read.CompositionSignerRef, read.CompositionKeyDigest, read.CompositionSignature, read.CompositionCheckpointRosterOriginal, read.CompositionCheckpointRosterProofDigest}, DeferredTimingSHA256: &timingSHA, Disbursements: []RiskNativePayableDisbursementReadV7{}})
	inc.LedgerHead = RiskIncidentOriginalLedgerHeadV7{Sequence: 1, RemainingQtyRaw: 0, ActualTradingDeficitRaw: "8", UnpaidFeeRaw: "0", CumulativeCoverageRaw: "0", SourceSequence: fx.AfterHead.SourceSequence, SourceSHA256: fx.AfterHead.SourceSHA256, BookSequence: fx.AfterHead.BookSequence, BookSHA256: fx.AfterHead.BookSHA256, LastReceiptSHA256: incScope.ExpectedLastReceiptSHA256}
	payPins := []RiskNativePayableOriginalPinV7{}
	for _, o := range originals {
		inc.Payables = append(inc.Payables, o.Read)
		payPins = append(payPins, o.Pin)
	}
	incRaw := rnTestJSON(t, inc)
	incPin := RiskIncidentOriginalReviewPinV7{Scope: incScope, OriginalReadSHA256: ownerModeDigestV3(incRaw), IndependentReadApprovalProofSHA256: rnTestHash("actual read admission proof"), IndependentReadProofSHA256: rnTestHash("actual incident read proof"), IndependentCurrentHeadsProofSHA256: rnTestHash("all actual signed current heads proof"), NamespaceSHA256: p.NamespaceSHA256, Start: startPin, CurrentHeads: currentProofs, Ledger: ledger, Entries: []RiskIncidentEntryReviewPinV7{{EffectID: r.EffectID, Receipt: entries[0].Pin, Approval: p.Settlement, Composition: p.Composition, CheckpointRosterSHA256: p.CompositionCheckpointRosterSHA256, CheckpointRosterProofSHA256: p.CompositionCheckpointRosterProofSHA256, Operation: &p.Paired, PairedPrice: &p.PairedPrice, Deferred: &v}}, Payables: payPins, PayableRoster: roster}
	whole, e := VerifyRiskIncidentOriginalV7(t.Context(), incRaw, incPin)
	if e != nil {
		t.Fatal("whole original and exact cash proof", e)
	}
	actual, ok := whole.ActualIncident()
	if !ok {
		t.Fatal("actual current review")
	}
	dft, _, ok := actual.ActualDeficit()
	if !ok || dft != "8" {
		t.Fatal("actual whole deficit", dft)
	}
	if _, ok := whole.Payables(); !ok {
		t.Fatal("actual original payable review")
	}
	badInc := incPin
	badInc.Entries = append([]RiskIncidentEntryReviewPinV7{}, incPin.Entries...)
	badInc.Entries[0].Deferred = nil
	if _, e = VerifyRiskIncidentOriginalV7(t.Context(), incRaw, badInc); e == nil {
		t.Fatal("whole native deferred result without actual separate physical proof")
	}
	badInc = incPin
	badInc.CurrentHeads = append([]RiskIncidentCurrentHeadProofV7{}, incPin.CurrentHeads...)
	badInc.CurrentHeads[0].Approval.KeySHA256 = rnTestHash("wrong independent current signer")
	if _, e = VerifyRiskIncidentOriginalV7(t.Context(), incRaw, badInc); e == nil {
		t.Fatal("actual all-head signer pin substitution")
	}
	incTLS := cfg.TLS
	incTLS.Writer = incScope.WriterID
	incClient, e := NewRiskIncidentOriginalClientV7(RiskIncidentOriginalClientConfigV7{TLS: incTLS, Scope: incScope, ServerSPKISHA256: cfg.ServerSPKISHA256, ReaderCertificateSHA256: cfg.ReaderCertificateSHA256, ReaderSPKISHA256: cfg.ReaderSPKISHA256, NativeWriterURI: cfg.NativeWriterURI, NativeWriterCertificateSHA256: cfg.NativeWriterCertificateSHA256, NativeWriterSPKISHA256: cfg.NativeWriterSPKISHA256})
	if e != nil {
		t.Fatal(e)
	}
	defer incClient.Close()
	incClient.http.CloseIdleConnections()
	icalls := 0
	incClient.http = &http.Client{Transport: atomicV3TestRoundTripper(func(req *http.Request) (*http.Response, error) {
		icalls++
		b, err := io.ReadAll(req.Body)
		if err != nil || req.URL.Path != RiskIncidentOriginalReadPathV7 || req.GetBody != nil || req.Header.Get(WriterOwnerHeader) != "" || req.Header.Get(WriterTokenHeader) != "" || req.Header.Get(WriterEpochHeader) != "" || !bytes.Equal(b, rnTestJSON(t, RiskIncidentOriginalReadRequestV7{incScope.Symbol, incScope.IncidentID})) {
			t.Fatal("whole original fixed no-header request")
		}
		return atomicV3TestResponse(200, incRaw), nil
	})}
	if _, e = incClient.ReadAndReviewOriginal(t.Context(), incPin); e != nil || icalls != 2 {
		t.Fatal("whole original exact protected two reads", e)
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
	// Compose every actual original in the same incident: initial physical
	// deferred pair, actual zero-effect terminal matching receipt, then actual
	// reserve coverage + one original clearing collection. Each has its own
	// exact same-XID source image/witness and independent original proofs.
	mFact := &f.facts[1]
	mr := f.receipts[1]
	mFact.BeforeHead = f.facts[0].AfterHead
	mFact.BeforeHead.CheckpointRef = "marker-current-checkpoint"
	mFact.AfterHead = mFact.BeforeHead
	mFact.AfterHead.SourceSequence++
	markerApproval := rnTestJSON(t, map[string]any{"fixture": "actual marker admission original"})
	mFact.IndependentSettlementApprovalSHA256 = ownerModeDigestV3(markerApproval)
	priorRoster := rnTestJSON(t, []RiskLiquidationPriorOriginalV1{{Sequence: r.Sequence, EffectID: r.EffectID, OriginalReceiptSHA256: entries[0].Pin.OriginalReceiptSHA256, NativeFactsSHA256: entries[0].Pin.NativeFactsSHA256, SameXIDWitnessSHA256: entries[0].Pin.SameXIDWitnessSHA256, FundedOriginalSHA256: v.fundedSHA, QuantityRaw: r.QuantityRaw, ExecutionPriceRaw: r.ExecutionPriceRaw, RemainingBeforeRaw: r.RemainingBeforeRaw, RemainingAfterRaw: r.RemainingAfterRaw}})
	matching, attempts := rnTestJSON(t, map[string]any{"fixture": "actual terminal matching original"}), rnTestJSON(t, []string{"actual completed matching attempt"})
	mp := RiskLiquidationCompletePlanV1{Version: 1, Scope: s, Head: mFact.BeforeHead, EffectID: mr.EffectID, IndependentEffectApprovalSHA256: mFact.IndependentSettlementApprovalSHA256, StartSHA256: ledger.Start.OriginalStartSHA256, PriorRosterSHA256: ownerModeDigestV3(priorRoster), IndependentLedgerProofSHA256: ledger.CurrentIndependentLedgerProofSHA256, CurrentDebtor: d.After, RemainingQtyRaw: 0, PriorSequence: 1, PriorDeficitRaw: "8", PriorUnpaidFeeRaw: "0", TerminalReason: "FULL_QUANTITY_COMMITTED", MatchingRunRef: "actual-matching-run", MatchingOriginalSHA256: ownerModeDigestV3(matching), AttemptRosterSHA256: ownerModeDigestV3(attempts), ObservedMS: mFact.BeforeHead.ObservedMS, ExpiresMS: mFact.BeforeHead.ExpiresMS}
	term := riskNativeTerminalProofV7{Version: 1, Scope: s, Head: mp.Head, EffectID: mp.EffectID, MatchingRunRef: mp.MatchingRunRef, TerminalReason: mp.TerminalReason, RemainingQtyRaw: 0, PriorSequence: 1, PriorRosterSHA256: mp.PriorRosterSHA256, MatchingOriginalSHA256: mp.MatchingOriginalSHA256, AttemptRosterSHA256: mp.AttemptRosterSHA256, ExpiresMS: mp.ExpiresMS}
	termRaw := rnTestJSON(t, term)
	mp.TerminalMatchingProofSHA256 = ownerModeDigestV3(termRaw)
	mFact.LiquidationCompletionProofSHA256 = mp.TerminalMatchingProofSHA256
	mpRaw := rnTestJSON(t, mp)
	markerRaw := rnTestJSON(t, riskNativeTerminalMarkerV7{Version: 1, EffectID: mr.EffectID, IncidentID: s.IncidentID, MarkerPlanSHA256: ownerModeDigestV3(mpRaw), TerminalMatchingProofSHA256: mp.TerminalMatchingProofSHA256, MatchingOriginalSHA256: mp.MatchingOriginalSHA256, AttemptRosterSHA256: mp.AttemptRosterSHA256, PriorRosterSHA256: mp.PriorRosterSHA256, PriorSequence: 1, RemainingQtyRaw: 0, PriorDeficitRaw: "8", PriorUnpaidFeeRaw: "0", PriorCoverageRaw: "0", CurrentDebtorSHA256: ownerModeDigestV3(rnTestJSON(t, d.After)), TerminalReason: mp.TerminalReason, NativeTxID: mFact.NativeTxID})
	mPost := post
	mPost.SourceSequence = mp.Head.SourceSequence + 1
	mPost.DispatchSequence = 2
	mPost.Physical = append(append([]riskDeferredPhysicalFactV7{}, post.Physical...), riskDeferredPhysicalFactV7{mr.EffectID, s.IncidentID, mr.Kind, "LIQUIDATION_TERMINAL", "MARKER", ownerModeDigestV3(markerRaw)})
	mPostRaw := rnTestJSON(t, mPost)
	mFact.AfterHead.SourceSHA256 = ownerModeDigestV3(mPostRaw)
	makeWitness := func(prev []riskDeferredWitnessHeadV7, r RiskNativeReceiptV1, f *RiskNativeFactsV1, dispatch int64) (riskDeferredWitnessV7, []byte) {
		out := riskDeferredWitnessV7{Version: 7, EffectID: r.EffectID, IncidentID: s.IncidentID, Lane: s.Lane, ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, NativeTxID: f.NativeTxID}
		for _, h := range prev {
			n := h
			n.PreCheckpointRef = fmt.Sprintf("stored-pre-%d-%s", dispatch, h.Symbol)
			n.PreSourceSequence, n.PreSourceSHA256 = h.PostSourceSequence, h.PostSourceSHA256
			n.PostSourceSequence, n.PostSourceSHA256 = h.PostSourceSequence+1, rnTestHash(h.Symbol+fmt.Sprintf(" actual source after %d", dispatch))
			n.PreDispatch, n.PostDispatch = h.PostDispatch, h.PostDispatch
			if h.Symbol == s.Symbol {
				n.PreCheckpointRef = f.BeforeHead.CheckpointRef
				n.PreSourceSequence, n.PreSourceSHA256 = f.BeforeHead.SourceSequence, f.BeforeHead.SourceSHA256
				n.PostSourceSequence, n.PostSourceSHA256 = f.AfterHead.SourceSequence, f.AfterHead.SourceSHA256
				n.PostDispatch++
			}
			out.Heads = append(out.Heads, n)
		}
		raw := rnTestJSON(t, out)
		f.NativeSourceWitnessSHA256 = ownerModeDigestV3(raw)
		return out, raw
	}
	mWitness, mWitnessRaw := makeWitness(witness.Heads, mr, mFact, 2)
	resFact := &f.facts[2]
	rr := f.receipts[2]
	resFact.BeforeHead = mFact.AfterHead
	resFact.BeforeHead.CheckpointRef = "reserve-current-checkpoint"
	resFact.AfterHead = resFact.BeforeHead
	resFact.AfterHead.SourceSequence++
	f.ranks[2].Head = resFact.BeforeHead
	resApproval := rnTestJSON(t, map[string]any{"fixture": "actual reserve admission original"})
	resFact.IndependentSettlementApprovalSHA256 = ownerModeDigestV3(resApproval)
	var cov riskPayableCoverageOriginalV7
	if !rnDecodeV1(coverage, &cov, 16384) {
		t.Fatal("original coverage fixture")
	}
	covPlan := riskIncidentCoveragePlanV7{Version: 7, EffectID: rr.EffectID, IncidentID: s.IncidentID, Leg: "RESERVE", AmountRaw: "2", DeficitLedgerRef: resFact.Coverage.DeficitLedgerRef, SinkApprovalSHA256: rnTestHash("sink approved"), SinkBeforeSHA256: cov.DestinationBeforeSHA256, SinkBeforeRevision: cov.DestinationBeforeVersion, FundingRef: resFact.Coverage.FundingEvidenceRef, FundingSHA256: resFact.Coverage.FundingSHA256, SourceBeforeSHA256: resFact.Coverage.ReserveBefore.CustodySHA256}
	covPlanRaw := rnTestJSON(t, covPlan)
	cov.CoveragePlanSHA256 = ownerModeDigestV3(covPlanRaw)
	coverage = rnTestJSON(t, cov)
	resFact.Coverage.PostingSHA256 = ownerModeDigestV3(coverage)
	alloc.CoveragePlanSHA256 = cov.CoveragePlanSHA256
	ab = rnTestJSON(t, alloc)
	ak, as = riskFixtureKeyAndSigV7(88, ab)
	postCredit.CoverageOriginalSHA256 = ownerModeDigestV3(coverage)
	postCredit.AllocationPlanSHA256 = ownerModeDigestV3(ab)
	postb = rnTestJSON(t, postCredit)
	sink = rnTestJSON(t, riskPayableSinkDebitV7{Version: 1, EffectID: rr.EffectID, IncidentID: s.IncidentID, ActualCoverageSHA256: ownerModeDigestV3(coverage), AllocationPlanSHA256: ownerModeDigestV3(ab), AmountRaw: "2", PaidBeforeRaw: "0", PaidAfterRaw: "2", BeforeRevision: 1, AfterRevision: 2, Disbursements: []riskPayableDebitItemV7{{cc.PayableRef, ownerModeDigestV3(postb), "2"}}, NativeTxID: resFact.NativeTxID})
	resFundedPlan := rnTestJSON(t, riskFundedPlanReadV7{Version: 1, EffectID: rr.EffectID, Kind: "RESERVE", OperationPlanSHA256: cov.CoveragePlanSHA256, CoverageAmountRaw: "2", CoveragePlanSHA256: cov.CoveragePlanSHA256, ExpiresMS: resFact.BeforeHead.ExpiresMS})
	resFundedOriginal := rnTestJSON(t, riskIncidentComponentV7{Coverage: resFact.Coverage, ActualTradingLossRaw: "0", DebtorTradingPaidRaw: "0", TradingDeficitAddedRaw: "0", TradingCoveredRaw: "2", UnpaidFeeAddedRaw: "0", ActualPlanDigest: cov.CoveragePlanSHA256})
	resPost := mPost
	resPost.Reserves = []json.RawMessage{reserveSourceRow(*resFact.Coverage.ReserveAfter)}
	resPost.SourceSequence = resFact.AfterHead.SourceSequence
	resPost.DispatchSequence = 3
	resPost.Clearing = append([]riskDeferredClearingHeadV7{}, mPost.Clearing...)
	resPost.Clearing[0].Version = after.Version
	resPost.Clearing[0].CustodySHA256 = after.CustodySHA256
	resPost.Physical = append([]riskDeferredPhysicalFactV7{}, mPost.Physical...)
	for _, a := range []struct{ kind, leg, digest string }{{"COVERAGE", "RESERVE", ownerModeDigestV3(coverage)}, {"CASH", "RESERVE", cov.ActualDebitPostingSHA256}, {"FUNDED_COMPONENT", "FUNDED", ownerModeDigestV3(resFundedOriginal)}, {"PAYABLE_DISBURSEMENT", cc.PayableRef, ownerModeDigestV3(postb)}, {"PAYABLE_SINK_DEBIT", "SINK", ownerModeDigestV3(sink)}, {"PAYABLE_CLEARING_COLLECTION", cc.PayableRef, ownerModeDigestV3(collection)}} {
		resPost.Physical = append(resPost.Physical, riskDeferredPhysicalFactV7{rr.EffectID, s.IncidentID, rr.Kind, a.kind, a.leg, a.digest})
	}
	resPostRaw := rnTestJSON(t, resPost)
	resFact.AfterHead.SourceSHA256 = ownerModeDigestV3(resPostRaw)
	resWitness, resWitnessRaw := makeWitness(mWitness.Heads, rr, resFact, 3)
	all, allPin := f.inputs(t, 3)
	all[0].Pin.SameXIDWitnessSHA256 = entries[0].Pin.SameXIDWitnessSHA256
	makeXID := func(j int, w []byte) []byte {
		x := &all[j]
		r := f.receipts[j]
		f := f.facts[j]
		raw := rnTestJSON(t, riskIncidentSameXIDWitnessV7{EffectID: r.EffectID, OriginalReceiptSHA256: x.Pin.OriginalReceiptSHA256, NativeFactsSHA256: x.Pin.NativeFactsSHA256, ActualNativeSourceWitnessSHA256: ownerModeDigestV3(w), TxID: f.NativeTxID})
		x.Pin.SameXIDWitnessSHA256 = ownerModeDigestV3(raw)
		return raw
	}
	mXID, resXID := makeXID(1, mWitnessRaw), makeXID(2, resWitnessRaw)
	allRoster := []riskNativeRosterEntryV1{}
	for j, x := range all {
		allRoster = append(allRoster, riskNativeRosterEntryV1{f.receipts[j].Sequence, f.receipts[j].EffectID, x.Pin.OriginalReceiptSHA256, x.Pin.NativeFactsSHA256, x.Pin.SameXIDWitnessSHA256})
	}
	allPin.LedgerReceiptRosterSHA256 = ownerModeDigestV3(rnTestJSON(t, allRoster))
	markerLedger := allPin
	markerLedger.LedgerReceiptRosterSHA256 = ownerModeDigestV3(rnTestJSON(t, allRoster[:2]))
	markerLedger.CurrentIndependentLedgerProofSHA256 = rnTestHash("independent through marker ledger proof")
	allPin.CurrentIndependentLedgerProofSHA256 = rnTestHash("independent complete incident ledger proof")
	if _, e = VerifyRiskNativeIncidentLedgerV1(f.startRaw, all, allPin); e != nil {
		t.Fatal("whole composite full actual original fixture", e)
	}
	makeEntry := func(j int, pre, post, wr, xid, approval, operation []byte, w riskDeferredWitnessV7) (RiskIncidentOriginalEntryV7, RiskIncidentEntryReviewPinV7) {
		r, f := f.receipts[j], f.facts[j]
		ak, as := riskFixtureKeyAndSigV7(byte(101+j), approval)
		cpRoster := []riskDeferredCheckpointRosterV7{}
		for _, h := range w.Heads {
			cpRoster = append(cpRoster, riskDeferredCheckpointRosterV7{h.Symbol, h.PreCheckpointRef, rnTestHash(h.Symbol + fmt.Sprintf(" original cp %d", j))})
		}
		cr := rnTestJSON(t, cpRoster)
		cpProof := rnTestHash(fmt.Sprintf("original checkpoint roster proof %d", j))
		opSHA := ownerModeDigestV3(operation)
		var ca []byte
		if j == 1 {
			ca = rnTestJSON(t, riskIncidentMarkerCompositionApprovalV9{Version: 9, EffectID: r.EffectID, MarkerPlanSHA256: opSHA, TerminalMatchingProofSHA256: ownerModeDigestV3(termRaw), CheckpointRosterSHA256: ownerModeDigestV3(cr), CheckpointRosterProofSHA256: cpProof, PublicationRef: "actual-publication-grant", PublicationSHA256: rnTestHash("actual approved publication"), NamespaceRef: p.NamespaceRef, NamespaceSHA256: p.NamespaceSHA256, ExpiresMS: f.BeforeHead.ExpiresMS})
		} else {
			ca = rnTestJSON(t, riskIncidentFundedCompositionApprovalV8{Version: 8, EffectID: r.EffectID, OperationPlanSHA256: opSHA, FundedPlanSHA256: ownerModeDigestV3(resFundedPlan), CheckpointRosterSHA256: ownerModeDigestV3(cr), CheckpointRosterProofSHA256: cpProof, PublicationRef: "actual-publication-grant", PublicationSHA256: rnTestHash("actual approved publication"), NamespaceRef: p.NamespaceRef, NamespaceSHA256: p.NamespaceSHA256, ExpiresMS: f.BeforeHead.ExpiresMS})
		}
		ck, cs := riskFixtureKeyAndSigV7(byte(105+j), ca)
		ev := rnTestJSON(t, riskDeferredOriginalEventV7{Version: 7, EffectID: r.EffectID, IncidentID: s.IncidentID, Lane: s.Lane, ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, Symbol: s.Symbol, Kind: r.Kind, DispatchNo: int64(j + 1), GrantRef: "actual-publication-grant", GrantGeneration: 1, OriginalReceiptSHA256: all[j].Pin.OriginalReceiptSHA256, ActualSourceWitnessSHA256: f.NativeSourceWitnessSHA256, ActualPostSourceSHA256: f.AfterHead.SourceSHA256, ActualPostBookSHA256: f.AfterHead.BookSHA256, OriginalPlanSHA256: opSHA, OriginalCompositionSHA256: ownerModeDigestV3(ca), NativeTxID: f.NativeTxID})
		x := RiskIncidentOriginalEntryV7{Sequence: r.Sequence, OriginalReceipt: all[j].OriginalReceipt, NativeFacts: all[j].NativeFacts, SameXIDWitness: xid, SourceWitness: wr, CurrentRank: all[j].CurrentRank, ApprovalOriginal: approval, ApprovalSignerRef: "effect-approval", ApprovalKeyDigest: ak, ApprovalSignature: as, EffectID: r.EffectID, Kind: r.Kind, NativeTxID: f.NativeTxID, PreSource: pre, PostSource: post, PreBook: book, PostBook: book, Outbox: ev, Composition: RiskIncidentCompositionReadV7{ca, "composition-approval", ck, cs, cr, riskFixtureHexV7(t, cpProof)}, Disbursements: []RiskNativePayableDisbursementReadV7{}}
		q := RiskIncidentEntryReviewPinV7{EffectID: r.EffectID, Receipt: all[j].Pin, Approval: signPin(x.ApprovalSignerRef, approval, ak, as), Composition: signPin(x.Composition.SignerRef, ca, ck, cs), CheckpointRosterSHA256: ownerModeDigestV3(cr), CheckpointRosterProofSHA256: cpProof}
		return x, q
	}
	markerEntry, markerEntryPin := makeEntry(1, read.PostSourceOriginal, mPostRaw, mWitnessRaw, mXID, markerApproval, mpRaw, mWitness)
	mk, ms := riskFixtureKeyAndSigV7(109, mpRaw)
	tk, ts := riskFixtureKeyAndSigV7(110, termRaw)
	markerEntry.Marker = &RiskNativeTerminalOriginalReadV7{MarkerOriginal: markerRaw, MarkerPlan: mpRaw, MarkerKey: mk, MarkerSignature: ms, TerminalProof: termRaw, TerminalSignerRef: "actual-terminal-signer", TerminalKey: tk, TerminalSignature: ts, MatchingOriginal: matching, AttemptRoster: attempts, PriorRoster: priorRoster, ReceiptDigest: sha256RawRiskIncidentV7(markerEntry.OriginalReceipt), SourceWitnessDigest: sha256RawRiskIncidentV7(mWitnessRaw)}
	markerEntryPin.Marker = &RiskIncidentMarkerReviewPinV7{PriorLedger: ledger, ThroughMarkerLedger: markerLedger, Plan: RiskLiquidationCompletePinV1{OriginalPlanSHA256: ownerModeDigestV3(mpRaw), IndependentMarkerProofSHA256: rnTestHash("actual original marker proof"), IndependentEffectApprovalSHA256: mp.IndependentEffectApprovalSHA256, TerminalMatchingProofSHA256: mp.TerminalMatchingProofSHA256, MatchingOriginalSHA256: mp.MatchingOriginalSHA256, AttemptRosterSHA256: mp.AttemptRosterSHA256, CurrentCheckpointProofSHA256: rnTestHash("actual original marker checkpoint proof"), CurrentDebtorProofSHA256: rnTestHash("actual original debtor proof"), CurrentIndependentLedgerProofSHA256: ledger.CurrentIndependentLedgerProofSHA256, PriorRosterSHA256: mp.PriorRosterSHA256, ActualFundedOriginalSHA256: []string{v.fundedSHA}, DecisionMS: mr.DecisionMS, ExpiresMS: mp.ExpiresMS}, Original: RiskNativeTerminalOriginalPinV7{MarkerOriginalSHA256: ownerModeDigestV3(markerRaw), MarkerKeySHA256: hex.EncodeToString(mk), MarkerSignatureSHA256: ownerModeDigestV3(ms), TerminalSignerRef: markerEntry.Marker.TerminalSignerRef, TerminalKeySHA256: hex.EncodeToString(tk), TerminalSignatureSHA256: ownerModeDigestV3(ts), ReceiptSHA256: all[1].Pin.OriginalReceiptSHA256, SourceWitnessSHA256: mFact.NativeSourceWitnessSHA256, CurrentDebtorSHA256: ownerModeDigestV3(rnTestJSON(t, d.After)), IndependentReadProofSHA256: rnTestHash("independent actual original terminal proof")}}
	reserveEntry, reservePin := makeEntry(2, mPostRaw, resPostRaw, resWitnessRaw, resXID, resApproval, covPlanRaw, resWitness)
	rk, rsig := riskFixtureKeyAndSigV7(111, resFundedPlan)
	ck2, cs2 := riskFixtureKeyAndSigV7(112, covPlanRaw)
	reserveEntry.Funded = &RiskNativeFundedReadV7{OriginalBytes: resFundedOriginal, FundedPlanBytes: resFundedPlan, FundedPlanSigner: "original-reserve-funded", FundedPlanKey: rk, FundedPlanSignature: rsig, OriginalReceiptDigest: sha256RawRiskIncidentV7(reserveEntry.OriginalReceipt), SourceWitnessDigest: sha256RawRiskIncidentV7(resWitnessRaw)}
	reserveEntry.Coverage = &RiskIncidentCoverageReadV7{PostingOriginal: coverage, PlanOriginal: covPlanRaw, SignerRef: "original-reserve-coverage", KeyDigest: ck2, Signature: cs2}
	coveragePin := signPin(reserveEntry.Coverage.SignerRef, covPlanRaw, ck2, cs2)
	reservePin.Coverage = &coveragePin
	reservePin.Funded = &RiskNativeFundedReadPinV7{OriginalSHA256: ownerModeDigestV3(resFundedOriginal), FundedPlanSHA256: ownerModeDigestV3(resFundedPlan), FundedPlanSigner: reserveEntry.Funded.FundedPlanSigner, FundedPlanKeySHA256: hex.EncodeToString(rk), FundedPlanSignatureSHA256: ownerModeDigestV3(rsig), OriginalReceiptSHA256: all[2].Pin.OriginalReceiptSHA256, SourceWitnessSHA256: resFact.NativeSourceWitnessSHA256, IndependentReadProofSHA256: rnTestHash("actual independently verified reserve original")}
	disbursement.AllocationOriginal, disbursement.AllocationKey, disbursement.AllocationSignature = ab, ak, as
	disbursement.CoverageOriginal, disbursement.SinkDebitOriginal, disbursement.BeneficiaryPostingOriginal = coverage, sink, postb
	disbursement.ReceiptDigest, disbursement.SourceWitnessDigest = sha256RawRiskIncidentV7(reserveEntry.OriginalReceipt), sha256RawRiskIncidentV7(resWitnessRaw)
	dp.AllocationSHA256, dp.AllocationKeySHA256, dp.AllocationSignatureSHA256 = ownerModeDigestV3(ab), hex.EncodeToString(ak), ownerModeDigestV3(as)
	dp.CoverageSHA256, dp.SinkDebitSHA256, dp.PostingSHA256 = ownerModeDigestV3(coverage), ownerModeDigestV3(sink), ownerModeDigestV3(postb)
	dp.ReceiptSHA256, dp.SourceWitnessSHA256, dp.SameXIDProofSHA256 = all[2].Pin.OriginalReceiptSHA256, resFact.NativeSourceWitnessSHA256, all[2].Pin.SameXIDWitnessSHA256
	reserveEntry.Disbursements = []RiskNativePayableDisbursementReadV7{disbursement}
	reservePin.Disbursements = RiskIncidentDisbursementsPinV7{Rows: []RiskNativePayableDisbursementPinV7{dp}, ActualPostClearing: []RiskNativePayableClearingCustodyV7{after}, ActualPostSourceProofSHA256: rnTestHash("actual independently authenticated post-payment source")}
	inc.Originals = append(inc.Originals, markerEntry, reserveEntry)
	inc.Payables = nil
	payPins = nil
	for _, o := range originals {
		inc.Payables = append(inc.Payables, o.Read)
		payPins = append(payPins, o.Pin)
	}
	inc.CurrentSource = resPostRaw
	inc.LedgerHead = RiskIncidentOriginalLedgerHeadV7{Sequence: 3, RemainingQtyRaw: 0, ActualTradingDeficitRaw: "6", UnpaidFeeRaw: "0", CumulativeCoverageRaw: "2", CompletionSHA256: all[1].Pin.OriginalReceiptSHA256, SourceSequence: resFact.AfterHead.SourceSequence, SourceSHA256: resFact.AfterHead.SourceSHA256, BookSequence: resFact.AfterHead.BookSequence, BookSHA256: resFact.AfterHead.BookSHA256, LastReceiptSHA256: all[2].Pin.OriginalReceiptSHA256}
	incScope.ExpectedSequence, incScope.ExpectedLastReceiptSHA256 = 3, inc.LedgerHead.LastReceiptSHA256
	incScope.CheckpointRoster = nil
	inc.CurrentHeads = nil
	currentProofs = nil
	for _, h := range resWitness.Heads {
		m := riskIncidentCheckpointManifestV7{Version: 7, NamespaceRef: p.NamespaceRef, Lane: s.Lane, ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, Symbol: h.Symbol, CheckpointRef: "final-current-" + h.Symbol, WriterID: incScope.WriterID, Generation: incScope.WriterGeneration, LeaseSHA256: incScope.LeaseSHA256, SourceSequence: h.PostSourceSequence, SourceSHA256: h.PostSourceSHA256, BookSequence: h.PostBookSequence, BookSHA256: h.PostBookSHA256, IssuedMS: nowMS - 100, ExpiresMS: (incScope.ExpiresUnix + 5) * 1000, PriorCheckpointRef: h.PreCheckpointRef}
		rawM := rnTestJSON(t, m)
		key, sig := riskFixtureKeyAndSigV7(98, rawM)
		digest := ownerModeDigestV3(rawM)
		incScope.CheckpointRoster = append(incScope.CheckpointRoster, RiskIncidentCheckpointPinV7{m.Symbol, m.CheckpointRef, digest})
		inc.CurrentHeads = append(inc.CurrentHeads, RiskIncidentCurrentCheckpointReadV7{Symbol: m.Symbol, WriterID: m.WriterID, WriterGeneration: m.Generation, LeaseSHA256: m.LeaseSHA256, SourceSequence: m.SourceSequence, BookSequence: m.BookSequence, SourceSHA256: m.SourceSHA256, BookSHA256: m.BookSHA256, DispatchNo: h.PostDispatch, CheckpointRef: m.CheckpointRef, ManifestSHA256: digest, Manifest: rawM, SignerRef: "independent-current-checkpoint", SignerKeyDigest: key, Signature: sig})
		currentProofs = append(currentProofs, RiskIncidentCurrentHeadProofV7{Symbol: m.Symbol, NamespaceRef: m.NamespaceRef, WriterID: m.WriterID, LeaseSHA256: m.LeaseSHA256, SourceSHA256: m.SourceSHA256, BookSHA256: m.BookSHA256, WriterGeneration: m.Generation, SourceSequence: m.SourceSequence, BookSequence: m.BookSequence, DispatchNo: h.PostDispatch, Approval: signPin("independent-current-checkpoint", rawM, key, sig)})
	}
	incRaw = rnTestJSON(t, inc)
	fullPin := incPin
	fullPin.Scope = incScope
	fullPin.OriginalReadSHA256 = ownerModeDigestV3(incRaw)
	fullPin.CurrentHeads = currentProofs
	fullPin.Ledger = allPin
	fullPin.Entries = append(append([]RiskIncidentEntryReviewPinV7{}, incPin.Entries...), markerEntryPin, reservePin)
	fullPin.Payables = payPins
	fullPin.PayableRoster = roster
	if !riskIncidentReadCurrentV7(inc, incScope) {
		t.Fatal("thin current original fixture")
	}
	for j, x := range inc.Originals {
		if !riskIncidentOriginalEntryV7(x, incScope, s, int64(j+1)) {
			t.Fatalf("thin original entry %d %s", j, x.Kind)
		}
	}
	if _, err := DecodeRiskIncidentOriginalReadbackV7(incRaw, incScope); err != nil {
		t.Fatal("whole thin original fixture", err)
	}
	if _, ok := riskIncidentCurrentProofV7(inc, fullPin, s, time.Now().UnixMilli()); !ok {
		t.Fatal("whole current proof fixture")
	}
	for j, x := range inc.Originals {
		var dr RiskNativeReceiptV1
		var df RiskNativeFactsV1
		rnDecodeV1(x.OriginalReceipt, &dr, 32768)
		rnDecodeV1(x.NativeFacts, &df, 65536)
		_, post, ok := riskIncidentWitnessOriginalV7(x, s, df, dr, fullPin.Entries[j], p.NamespaceRef, p.NamespaceSHA256)
		if !ok {
			t.Fatalf("whole witness fixture %d", j)
		}
		if !riskIncidentCoverageOriginalProofV7(x, dr, df, post, fullPin.Entries[j]) {
			t.Fatalf("whole coverage fixture %d", j)
		}
		if j == 2 && !riskIncidentReserveFundedV7(x, dr, df, post, fullPin.Entries[j]) {
			t.Fatal("whole reserve funded fixture")
		}
		if _, ok := riskIncidentPostDisbursementV7(x, dr, df, post, fullPin.Entries[j].Disbursements); !ok {
			t.Fatalf("whole disbursement fixture %d", j)
		}
	}
	markerReview, err := ReviewRiskNativeMatcherTerminalV7(markerEntry.Marker.MarkerPlan, markerEntry.Marker.PriorRoster, f.startRaw, all[:1], ledger, []RiskNativeVerifiedFundedOriginalV7{{s, r.EffectID, v.fundedSHA, v.receipt, v.facts, v.witness, true}}, markerEntryPin.Marker.Plan, mr.DecisionMS)
	if err != nil {
		t.Fatal("actual marker review fixture", err)
	}
	if _, err = VerifyRiskNativeMatcherTerminalOriginalV7(markerReview, f.startRaw, all[:2], markerLedger, *markerEntry.Marker, markerEntryPin.Marker.Original); err != nil {
		t.Fatal("actual marker original fixture", err)
	}
	full, e := VerifyRiskIncidentOriginalV7(t.Context(), incRaw, fullPin)
	if e != nil {
		t.Fatal("whole original marker + actual reserve credit recovery", e)
	}
	fullActual, ok := full.ActualIncident()
	if !ok {
		t.Fatal("full current original review")
	}
	amount, _, ok := fullActual.ActualDeficit()
	if !ok || amount != "6" {
		t.Fatal("actual full deferred outstanding", amount)
	}
	if pay, ok := full.Payables(); !ok {
		t.Fatal("actual whole payable review missing")
	} else if status, ok := pay.ObservedPayableStatus(); !ok || status.OutstandingRaw != "6" {
		t.Fatal(status)
	}
	// Reconstruct the actual opaque deferred original from independently
	// retained exact raw and actual verified prefix, then review the same
	// full original 8 -> 6 outstanding with no extra native execution.
	verifyRetainedIncidentFixtureV7(t, incRaw, fullPin, raw, p, ledger)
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

func TestRiskIncidentCompositionWireVersionsV7(t *testing.T) {
	effect, operation, funded, terminal, roster, proof, pub, pubSHA, ns, nsSHA := "effect", rnTestHash("operation"), rnTestHash("funded plan"), rnTestHash("terminal proof"), rnTestHash("checkpoint roster"), rnTestHash("checkpoint proof"), "publication", rnTestHash("publication approval"), "native-namespace", rnTestHash("immutable namespace transition")
	v7 := rnTestJSON(t, riskDeferredCompositionApprovalV7{7, effect, operation, roster, proof, pub, pubSHA, ns, nsSHA, 1000})
	v8 := rnTestJSON(t, riskIncidentFundedCompositionApprovalV8{8, effect, operation, funded, roster, proof, pub, pubSHA, ns, nsSHA, 1000})
	v9 := rnTestJSON(t, riskIncidentMarkerCompositionApprovalV9{9, effect, operation, terminal, roster, proof, pub, pubSHA, ns, nsSHA, 1000})
	valid := func(b []byte, version int, extra, namespace, namespaceSHA string) bool {
		return riskIncidentCompositionClosedV7(b, version, effect, operation, extra, roster, proof, pub, namespace, namespaceSHA, 500)
	}
	if !valid(v7, 7, "", ns, nsSHA) || !valid(v8, 8, funded, ns, nsSHA) || !valid(v9, 9, terminal, ns, nsSHA) {
		t.Fatal("closed actual native composition versions")
	}
	if valid(v7, 8, funded, ns, nsSHA) || valid(v7, 9, terminal, ns, nsSHA) || valid(v8, 7, "", ns, nsSHA) || valid(v8, 8, rnTestHash("foreign funded plan"), ns, nsSHA) || valid(v9, 9, rnTestHash("foreign terminal original proof"), ns, nsSHA) || valid(v8, 8, funded, "other-namespace", nsSHA) || valid(v9, 9, terminal, ns, rnTestHash("other namespace transition")) {
		t.Fatal("version/linked original/immutable namespace substitution accepted")
	}
}
