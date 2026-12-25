package futuresv2wallet

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

func TestStockUnequalScopedOriginalReadbackV1(t *testing.T) {
	p := unequalPlanFixtureV1()
	p.First.LotID = "fixture-long:LONG"
	p.Second.LotID = "fixture-short:SHORT"
	plan, e := EncodeStockUnequalPairedPlanV1(p)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = DecodeAtomicV3ExitPlan(plan); e == nil {
		t.Fatal("old V3 plan decoder accepted new actor")
	}
	if _, e = DecodeStockUnequalPairedPlanV1(append([]byte(" "), plan...)); e == nil {
		t.Fatal("noncanonical input accepted")
	}
	m, _ := CalculateStockUnequalPairedV1(p)
	raw := func(v any) []byte {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	actual := func(l AtomicV3ExitLeg, a StockUnequalLegAllocationV1) StockUnequalLegOriginalV1 {
		return StockUnequalLegOriginalV1{Version: 1, Type: "STOCK_UNEQUAL_PAIRED_LEG_V1", ActionRef: p.ActionRef, Side: l.Side, OwnerID: l.OwnerID, LotID: l.LotID, LotVersionBefore: a.VersionBefore, LotVersionAfter: a.VersionAfter, Terminal: a.Terminal,
			QtyBeforeRaw: a.QtyBefore, QtyClosedRaw: a.QtyClosed, QtyAfterRaw: a.QtyAfter, BasisBeforeRaw: a.BasisBefore, BasisReleasedRaw: a.BasisReleased, BasisAfterRaw: a.BasisAfter, RiskBeforeRaw: a.RiskBefore, RiskReleasedRaw: a.RiskReleased, RiskAfterRaw: a.RiskAfter, FeeBeforeRaw: a.FeeBefore, FeeReleasedRaw: a.FeeReleased, FeeAfterRaw: a.FeeAfter, PnLRaw: a.PnLRaw,
			CustodyRef: l.CustodyRef, CustodyVersionBefore: l.CustodyVersion, CustodyVersionAfter: l.CustodyVersion + 1, CustodySHA256Before: l.CustodySHA256, CustodySHA256After: strings.Repeat("b", 64), TotalBeforeRaw: "100", TotalAfterRaw: strconv.FormatInt(100+a.PnLRaw, 10), HeldBeforeRaw: "20", HeldAfterRaw: strconv.FormatInt(20-a.RiskReleased-a.FeeReleased, 10), NativeTxID: "42"}
	}
	l, s := actual(p.First, m.Long), actual(p.Second, m.Short)
	lr, sr := raw(l), raw(s)
	r := StockUnequalReceiptV1{Version: 1, Type: p.Type, Kind: p.Kind, ActionRef: p.ActionRef, EffectID: p.EffectID, PlanSHA256: ownerModeDigestV3(plan), Status: "COMMITTED", WriterGeneration: p.WriterGeneration, DecisionUnix: 105, QtyRaw: p.CloseQtyRaw, LongLotID: p.First.LotID, ShortLotID: p.Second.LotID, TradeID: p.TradeID, PriceRaw: p.PriceRaw, LongPnLRaw: m.Long.PnLRaw, ShortPnLRaw: m.Short.PnLRaw, LongHeldReleased: m.Long.RiskReleased + m.Long.FeeReleased, ShortHeldReleased: m.Short.RiskReleased + m.Short.FeeReleased, PoolPrincipalBefore: p.Clearing.PrincipalRaw, PoolPrincipalAfter: m.PoolPrincipalAfter, PoolSurplusBefore: p.Clearing.SurplusRaw, PoolSurplusAfter: m.PoolSurplusAfter, PoolVersionBefore: p.Clearing.Version, PoolVersionAfter: p.Clearing.Version + 1, LongLeg: lr, ShortLeg: sr, LongLegSHA256: ownerModeDigestV3(lr), ShortLegSHA256: ownerModeDigestV3(sr), NativeTxID: "42"}
	rec := raw(r)
	if _, e = DecodeStockUnequalPairedOriginalV1(plan, rec, lr, sr); e != nil {
		t.Fatal("exact synthetic original", e)
	}
	if _, e = DecodeAtomicV3ExitReceipt(rec, plan); e == nil {
		t.Fatal("old V3 receipt path accepted new actor")
	}
	dig := func(s string) []byte {
		b, e := hex.DecodeString(s)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	key := func(p OwnerFeeSignerPinV1) []byte { return dig(ownerModeDigestV3(p.Key)) }
	ev := raw(stockUnequalNativeEventV1{1, StockUnequalPairedTypeV1, "unequal-paired-outcome", p.ReleaseRef, p.ReleaseEpoch, p.Symbol, "fixture-destination", ownerModeDigestV3(plan), ownerModeDigestV3(rec), p.WriterID, p.WriterGeneration, r.NativeTxID})
	book := raw(ownerModeRecoveryBookImageV3{Version: 3, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, BookSequence: 2, Orders: []json.RawMessage{}})
	cust := recoveryRowsV3(t, ownerModeRecoveryCustodyV3{l.OwnerID, l.CustodyRef, l.CustodyVersionAfter, l.CustodySHA256After}, ownerModeRecoveryCustodyV3{s.OwnerID, s.CustodyRef, s.CustodyVersionAfter, s.CustodySHA256After}, ownerModeRecoveryCustodyV3{p.Clearing.OwnerID, p.Clearing.CustodyRef, r.PoolVersionAfter, rnTestHash("pool actual after")})
	positions := recoveryRowsV3(t, ownerModeRecoveryLotV3{ID: s.LotID, Account: s.OwnerID, Side: s.Side, QtyRaw: s.QtyAfterRaw, EntryPriceRaw: p.PriceRaw, EntryNotionalRaw: json.Number(strconv.FormatInt(s.BasisAfterRaw, 10)), RiskRaw: s.RiskAfterRaw, FeeRaw: s.FeeAfterRaw, Version: *s.LotVersionAfter, OriginOrderID: p.Second.OrderID})
	src := raw(ownerModeRecoverySourceImageV3{Version: 3, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: 2, BookSequence: 2, BookSHA256: ownerModeDigestV3(book), Custody: cust, Positions: positions, Effects: recoveryRowsV3(t, ownerModeRecoveryEffectV3{p.EffectID, ownerModeDigestV3(plan), ownerModeDigestV3(rec)}), Outcomes: recoveryRowsV3(t, ownerModeRecoveryOutcomeV3{ownerModeDigestV3(plan), ownerModeDigestV3(rec)}), Outbox: recoveryRowsV3(t, ownerModeRecoveryEventV3{ownerModeDigestV3(plan), ownerModeDigestV3(ev)})})
	lease := rnTestHash("actual lease")
	head := ConditionalProtectionHeadV1{p.ReleaseRef, p.ReleaseEpoch, p.Symbol, p.WriterID, p.WriterGeneration, lease, "current-checkpoint", 2, 2, ownerModeDigestV3(src), ownerModeDigestV3(book)}
	proofs := []conditionalSLExitProofRowV1{}
	for k, role := range []string{"LONG", "SHORT", "POLICY", "CLEARING", "MATCH"} {
		owners := []string{p.First.OwnerID, p.Second.OwnerID, "", p.Clearing.OwnerID, ""}
		proofs = append(proofs, conditionalSLExitProofRowV1{role, owners[k], "original-" + role, rnTestHash("original role " + role), bytes.Repeat([]byte{byte(k + 10)}, 64)})
	}
	proofRaw := raw(proofs)
	pin := StockUnequalOriginalReadPinV1{Head: head, ActionRef: p.ActionRef, EffectID: p.EffectID, LongOwnerID: p.First.OwnerID, ShortOwnerID: p.Second.OwnerID, PlanSHA256: ownerModeDigestV3(plan), ProofSHA256: ownerModeDigestV3(proofRaw), OriginalWriterLeaseSHA256: lease, OriginalCheckpointSigner: protectPinV1(1, "checkpoint-original"), CurrentCheckpointSigner: protectPinV1(2, "checkpoint-current"), ReadApprovalRef: "read-approval", ReadApprovalSignerRef: "read-signer", ReadApprovalKeySHA256: rnTestHash("read signer key"), ExpiresUnix: 115}
	preCP := NativePlanCheckpointV1{Version: 3, CheckpointRef: p.CheckpointRef, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: p.SourceSequence, BookSequence: p.BookSequence, SourceSHA256: p.SourceSHA256, BookSHA256: p.BookSHA256, ObservedUnix: 99, ExpiresUnix: 120}
	curCP := NativePlanCheckpointV1{Version: 3, CheckpointRef: head.CheckpointRef, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: head.SourceSequence, BookSequence: head.BookSequence, SourceSHA256: head.SourceSHA256, BookSHA256: head.BookSHA256, ObservedUnix: 105, ExpiresUnix: 130}
	oc, cc := raw(preCP), raw(curCP)
	pin.OriginalCheckpointManifestSHA256 = ownerModeDigestV3(oc)
	pin.CurrentCheckpointManifestSHA256 = ownerModeDigestV3(cc)
	ra := raw(stockUnequalReadApprovalV1{1, pin.ReadApprovalRef, pin.ActionRef, pin.EffectID, pin.PlanSHA256, pin.ProofSHA256, pin.OriginalWriterLeaseSHA256, head.ReleaseRef, head.ReleaseEpoch, head.Symbol, pin.LongOwnerID, pin.ShortOwnerID, head, "bitdx_futures_v2_atomic_exit_recovery_reader", pin.ExpiresUnix})
	ras := bytes.Repeat([]byte{99}, 64)
	pin.ReadApprovalSHA256 = ownerModeDigestV3(ra)
	pin.ReadApprovalSignatureSHA256 = ownerModeDigestV3(ras)
	rd := StockUnequalOriginalReadbackV1{PlanOriginal: plan, IndependentProofsOriginal: proofRaw, ReceiptOriginal: rec, LongLegOriginal: lr, ShortLegOriginal: sr, PostSourceOriginal: src, PostBookOriginal: book, EventOriginal: ev, OriginalWriterLeaseDigest: dig(lease), OriginalCheckpointBytes: oc, OriginalCheckpointSignerRef: pin.OriginalCheckpointSigner.Ref, OriginalCheckpointKeyDigest: key(pin.OriginalCheckpointSigner), OriginalCheckpointSignature: protectSignV1(1, nativeStockCheckpointDomainV1, oc), CurrentCheckpointBytes: cc, CurrentCheckpointSignerRef: pin.CurrentCheckpointSigner.Ref, CurrentCheckpointKeyDigest: key(pin.CurrentCheckpointSigner), CurrentCheckpointSignature: protectSignV1(2, nativeStockCheckpointDomainV1, cc), CurrentSourceBytes: src, CurrentBookBytes: book, PreSourceSeq: p.SourceSequence, PreBookSeq: p.BookSequence, PreSourceDigest: dig(p.SourceSHA256), PreBookDigest: dig(p.BookSHA256), PostSourceSeq: 2, PostBookSeq: 2, PostSourceDigest: dig(head.SourceSHA256), PostBookDigest: dig(head.BookSHA256), ReadApprovalOriginal: ra, ReadApprovalSignerRef: pin.ReadApprovalSignerRef, ReadApprovalKeyDigest: dig(pin.ReadApprovalKeySHA256), ReadApprovalSignature: ras}
	out, e := EncodeStockUnequalOriginalReadbackV1(rd, pin, 106)
	if e != nil {
		t.Fatal("exact terminal+partial actual originals", e)
	}
	if _, e = DecodeStockUnequalOriginalReadbackV1(out, pin, 106); e != nil {
		t.Fatal(e)
	}
	if _, e = DecodeStockUnequalOriginalReadbackV1(out, pin, 115); e == nil {
		t.Fatal("expired approval")
	}
	bad := rd
	bad.OriginalWriterLeaseDigest = dig(rnTestHash("different old lease"))
	if _, e = EncodeStockUnequalOriginalReadbackV1(bad, pin, 106); e == nil {
		t.Fatal("changed original lease")
	}
	bad = rd
	bad.EventOriginal = append([]byte(nil), rd.EventOriginal...)
	bad.EventOriginal[0] ^= 1
	if _, e = EncodeStockUnequalOriginalReadbackV1(bad, pin, 106); e == nil {
		t.Fatal("changed actual outbox")
	}
	// Hash-consistent changed retained short residual must still refuse exact
	// original receipt vs actual post source position correlation.
	var changed ownerModeRecoverySourceImageV3
	json.Unmarshal(src, &changed)
	var lot ownerModeRecoveryLotV3
	json.Unmarshal(changed.Positions[0], &lot)
	lot.QtyRaw++
	changed.Positions[0] = raw(lot)
	newSrc := raw(changed)
	bad = rd
	bad.PostSourceOriginal = newSrc
	bad.PostSourceDigest = dig(ownerModeDigestV3(newSrc))
	if _, e = EncodeStockUnequalOriginalReadbackV1(bad, pin, 106); e == nil {
		t.Fatal("incorrect retained source residual")
	}
}
