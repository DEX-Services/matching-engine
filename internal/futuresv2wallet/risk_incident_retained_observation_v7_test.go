package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestRiskIncidentRetainedObservationExactHandoffV7(t *testing.T) {
	f := rnTrial(t)
	scope := f.start.Scope
	src, book := []byte("current native source"), []byte("current native logical book")
	pin := RiskIncidentOriginalReadScopeV7{ApprovalRef: "read-approval", ApprovalSHA256: rnTestHash("approval"), ReleaseRef: scope.ReleaseRef, ReleaseEpoch: scope.ReleaseEpoch, Lane: scope.Lane, Symbol: scope.Symbol, WriterID: "current-writer", WriterGeneration: 3, LeaseSHA256: rnTestHash("current lease"), IncidentID: scope.IncidentID, StartSHA256: ownerModeDigestV3(f.startRaw), ExpectedSequence: 1, ExpiresUnix: 110}
	key := bytes.Repeat([]byte{1}, 32)
	sig := bytes.Repeat([]byte{2}, 64)
	v := RiskIncidentOriginalReadbackV7{Version: 7, Lane: pin.Lane, ReleaseRef: pin.ReleaseRef, ReleaseEpoch: pin.ReleaseEpoch, Symbol: pin.Symbol, IncidentID: pin.IncidentID, WriterID: pin.WriterID, WriterGeneration: pin.WriterGeneration, LeaseSHA256: pin.LeaseSHA256, ReadExpiresUnix: pin.ExpiresUnix, StartOriginal: f.startRaw, StartSignerRef: "start-signer", StartKeyDigest: key, StartSignature: sig, CurrentSource: src, CurrentBook: book, CurrentHeads: []RiskIncidentCurrentCheckpointReadV7{}, Originals: []RiskIncidentOriginalEntryV7{}, Payables: []RiskNativePayableOriginalReadV7{}}
	for _, sym := range []string{"ADA-BI2XUSD", "AVAX-BI2XUSD", "BTC-BI2XUSD", "DOGE-BI2XUSD", "ETH-BI2XUSD", "LINK-BI2XUSD", "SOL-BI2XUSD", "TAO-BI2XUSD", "XRP-BI2XUSD"} {
		m := riskIncidentCheckpointManifestV7{Version: 7, NamespaceRef: "namespace", Lane: pin.Lane, ReleaseRef: pin.ReleaseRef, ReleaseEpoch: pin.ReleaseEpoch, Symbol: sym, CheckpointRef: "cp-" + sym, WriterID: pin.WriterID, Generation: pin.WriterGeneration, LeaseSHA256: pin.LeaseSHA256, SourceSequence: 6, SourceSHA256: ownerModeDigestV3(src), BookSequence: 5, BookSHA256: ownerModeDigestV3(book), IssuedMS: 100000, ExpiresMS: 120000}
		raw := rnTestJSON(t, m)
		digest := ownerModeDigestV3(raw)
		pin.CheckpointRoster = append(pin.CheckpointRoster, RiskIncidentCheckpointPinV7{sym, m.CheckpointRef, digest})
		v.CurrentHeads = append(v.CurrentHeads, RiskIncidentCurrentCheckpointReadV7{Symbol: sym, WriterID: m.WriterID, WriterGeneration: m.Generation, LeaseSHA256: m.LeaseSHA256, SourceSequence: m.SourceSequence, BookSequence: m.BookSequence, SourceSHA256: m.SourceSHA256, BookSHA256: m.BookSHA256, DispatchNo: 2, CheckpointRef: m.CheckpointRef, ManifestSHA256: digest, Manifest: raw, SignerRef: "checkpoint-signer", SignerKeyDigest: key, Signature: sig})
	}
	fact := f.facts[0]
	r := f.receipts[0]
	preSrc, preBook, postSrc, postBook, witness := []byte("pre-source"), []byte("pre-book"), []byte("post-source"), []byte("post-book"), []byte("source witness")
	fact.BeforeHead.SourceSHA256 = ownerModeDigestV3(preSrc)
	fact.BeforeHead.BookSHA256 = ownerModeDigestV3(preBook)
	fact.AfterHead.SourceSHA256 = ownerModeDigestV3(postSrc)
	fact.AfterHead.BookSHA256 = ownerModeDigestV3(postBook)
	fact.NativeSourceWitnessSHA256 = ownerModeDigestV3(witness)
	fact.IndependentSettlementApprovalSHA256 = ownerModeDigestV3([]byte("{}"))
	fb := rnTestJSON(t, fact)
	r.NativeFactsSHA256 = ownerModeDigestV3(fb)
	var rank []byte
	if f.ranks[0] != nil {
		rank = rnTestJSON(t, *f.ranks[0])
		r.RankSHA256 = ownerModeDigestV3(rank)
	}
	rb := rnTestJSON(t, r)
	pin.ExpectedLastReceiptSHA256 = ownerModeDigestV3(rb)
	comp := RiskIncidentCompositionReadV7{ApprovalOriginal: []byte("{}"), SignerRef: "composition-signer", KeyDigest: key, Signature: sig, CheckpointRosterOriginal: []byte("[]"), CheckpointRosterProofDigest: key}
	op := RiskIncidentOperationReadV7{PlanOriginal: []byte("{}"), PlanProofDigest: key, SignerRef: "operation-signer", KeyDigest: key, Signature: sig}
	e := RiskIncidentOriginalEntryV7{Sequence: 1, OriginalReceipt: rb, NativeFacts: fb, SameXIDWitness: rnTestJSON(t, riskIncidentSameXIDWitnessV7{EffectID: r.EffectID, OriginalReceiptSHA256: ownerModeDigestV3(rb), NativeFactsSHA256: ownerModeDigestV3(fb), ActualNativeSourceWitnessSHA256: ownerModeDigestV3(witness), TxID: fact.NativeTxID}), SourceWitness: witness, CurrentRank: rank, ApprovalOriginal: []byte("{}"), ApprovalSignerRef: "approval-signer", ApprovalKeyDigest: key, ApprovalSignature: sig, EffectID: r.EffectID, Kind: r.Kind, NativeTxID: fact.NativeTxID, PreSource: preSrc, PreBook: preBook, PostSource: postSrc, PostBook: postBook, Operation: &op, Composition: comp, Disbursements: []RiskNativePayableDisbursementReadV7{}}
	ev := riskDeferredOriginalEventV7{Version: 7, EffectID: e.EffectID, IncidentID: pin.IncidentID, Lane: pin.Lane, ReleaseRef: pin.ReleaseRef, ReleaseEpoch: pin.ReleaseEpoch, Symbol: pin.Symbol, Kind: e.Kind, DispatchNo: 1, GrantRef: "grant", GrantGeneration: 1, OriginalReceiptSHA256: ownerModeDigestV3(rb), ActualSourceWitnessSHA256: ownerModeDigestV3(witness), ActualPostSourceSHA256: ownerModeDigestV3(postSrc), ActualPostBookSHA256: ownerModeDigestV3(postBook), OriginalPlanSHA256: ownerModeDigestV3(op.PlanOriginal), OriginalCompositionSHA256: ownerModeDigestV3(comp.ApprovalOriginal), NativeTxID: fact.NativeTxID}
	e.Outbox = rnTestJSON(t, ev)
	e.Funded = &RiskNativeFundedReadV7{OriginalBytes: []byte("{}"), FundedPlanBytes: []byte("{}"), FundedPlanSigner: "funded-signer", FundedPlanKey: key, FundedPlanSignature: sig, WillingConsentBytes: []byte("{}"), WillingConsentKey: key, WillingConsentSignature: sig, OriginalReceiptDigest: sha256RawRiskIncidentV7(rb), SourceWitnessDigest: sha256RawRiskIncidentV7(witness)}
	d := rnTestHash("actual deferred timing")
	e.DeferredTimingSHA256 = &d
	v.Originals = append(v.Originals, e)
	payablePlan := []byte("{}")
	claim := riskIncidentPayableOriginalV7{Version: 2, PayableRef: "payable", EffectID: e.EffectID, IncidentID: pin.IncidentID, Lane: pin.Lane, ReleaseRef: pin.ReleaseRef, ReleaseEpoch: pin.ReleaseEpoch, Symbol: pin.Symbol, Asset: "BI2XUSD", RecipientKind: "BENEFICIARY", RecipientOwner: "beneficiary", SourceLotID: "other-lot", CustodyRef: "custody", FundingRef: "funding", FundingSHA256: rnTestHash("funding"), PlanSHA256: ownerModeDigestV3(payablePlan), InitialCashPostingSHA256: rnTestHash("cash"), GrossClaimRaw: r.TradingDeficitAddedRaw, ImmediateCreditRaw: "0", DeferredPayableRaw: r.TradingDeficitAddedRaw, Nonspendable: true, NativeTxID: e.NativeTxID}
	v.Payables = append(v.Payables, RiskNativePayableOriginalReadV7{PayableRef: claim.PayableRef, OriginalBytes: rnTestJSON(t, claim), PayablePlanBytes: payablePlan, PayableKey: key, PayableSignature: sig, BeneficiaryConsentBytes: []byte("{}"), BeneficiaryKey: key, BeneficiarySignature: sig, CurrentTotalRaw: r.TradingDeficitAddedRaw, CurrentPaidRaw: "0", CurrentOutstandingRaw: r.TradingDeficitAddedRaw, CurrentRevision: 1, OriginalReceiptDigest: sha256RawRiskIncidentV7(rb), SourceWitnessDigest: sha256RawRiskIncidentV7(witness)})
	v.LedgerHead = RiskIncidentOriginalLedgerHeadV7{Sequence: 1, RemainingQtyRaw: r.RemainingAfterRaw, ActualTradingDeficitRaw: r.DeficitAfterRaw, UnpaidFeeRaw: r.UnpaidFeeAfterRaw, CumulativeCoverageRaw: "0", SourceSequence: fact.AfterHead.SourceSequence, SourceSHA256: ownerModeDigestV3(postSrc), BookSequence: fact.AfterHead.BookSequence, BookSHA256: ownerModeDigestV3(postBook), LastReceiptSHA256: pin.ExpectedLastReceiptSHA256}
	raw, _ := json.Marshal(v)
	if _, err := DecodeRiskIncidentOriginalReadbackV7(raw, pin); err != nil {
		t.Fatal("exact thin scope/closed receipt fixture; no actual financial proof", err)
	}
	proof := []byte(`{"version":7,"synthetic":"retained proof bytes, not affirmative financial authority"}`)
	p := RiskIncidentRetainedObservationPinV7{Scope: pin, OriginalReadSHA256: ownerModeDigestV3(raw), RetainedProofSHA256: ownerModeDigestV3(proof), IndependentRetainedProofApprovalRef: "retained-approval", IndependentRetainedProofApprovalSHA256: rnTestHash("independent retained evidence approval"), ExpiresUnix: pin.ExpiresUnix}
	first, second := bytes.Clone(raw), bytes.Clone(raw)
	out, err := EncodeRiskIncidentRetainedObservationV7(first, second, proof, p, 105)
	if err != nil {
		t.Fatal(err)
	}
	first[0] ^= 1
	second[0] ^= 1
	got, err := DecodeRiskIncidentRetainedObservationV7(out, p, 105)
	if err != nil || !bytes.Equal(got.NativeOriginal, raw) || !bytes.Equal(got.RetainedProofOriginal, proof) {
		t.Fatal("exact retained original bytes", err)
	}
	if _, err = DecodeRiskIncidentRetainedObservationV7(out, p, 110); err == nil {
		t.Fatal("expiry")
	}
	changed := bytes.Clone(raw)
	changed[len(changed)-2] ^= 1
	if _, err = EncodeRiskIncidentRetainedObservationV7(raw, changed, proof, p, 105); err == nil {
		t.Fatal("changed second native original")
	}
	if _, err = EncodeRiskIncidentRetainedObservationV7(raw, raw, []byte("{}"), p, 105); err == nil {
		t.Fatal("wrong proof bytes")
	}
	bad := p
	bad.ExpiresUnix--
	if _, err = EncodeRiskIncidentRetainedObservationV7(raw, raw, proof, bad, 105); err == nil {
		t.Fatal("incompatible expiry")
	}
	bad = p
	bad.IndependentRetainedProofApprovalSHA256 = p.RetainedProofSHA256
	if _, err = DecodeRiskIncidentRetainedObservationV7(out, bad, 105); err == nil {
		t.Fatal("self-digest approval")
	}
	bad = p
	bad.Scope.CheckpointRoster = append([]RiskIncidentCheckpointPinV7{}, pin.CheckpointRoster...)
	bad.Scope.CheckpointRoster[0].ManifestSHA256 = rnTestHash("wrong head")
	if _, err = DecodeRiskIncidentRetainedObservationV7(out, bad, 105); err == nil {
		t.Fatal("wrong independently admitted current scope")
	}
	got.IndependentRetainedProofApprovalSHA256 = rnTestHash("foreign approval")
	tampered, _ := json.Marshal(got)
	if _, err = DecodeRiskIncidentRetainedObservationV7(tampered, p, 105); err == nil {
		t.Fatal("changed approval")
	}
}
