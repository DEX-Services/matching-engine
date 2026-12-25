package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
)

type exitRecoveryFixtureV3 struct {
	plan    []byte
	r       ownerModeRecoveryReadV3
	pin     OwnerModeRecoveryPinV3
	key     ed25519.PrivateKey
	receipt AtomicV3ExitReceipt
}

func newExitRecoveryFixtureV3(t *testing.T, kind string) exitRecoveryFixtureV3 {
	return newExitRecoveryFixtureAtV3(t, kind, 100, 120)
}
func newExitRecoveryFixtureAtV3(t *testing.T, kind string, observed, expiry int64, prepin ...func(*AtomicV3ExitPlan)) exitRecoveryFixtureV3 {
	t.Helper()
	h := modeFixtureHashV3("a")
	p := AtomicV3ExitPlan{Version: 3, ActionRef: "exit-fixture-action", EffectID: "exit-fixture-effect", Kind: kind,
		ReleaseRef: "fixture-release", ReleaseEpoch: 3, Symbol: "BTC-BI2XUSD", WriterID: "fixture-writer", WriterGeneration: 4,
		ApprovalRef: "fixture-approval", ApprovalSHA256: h, CheckpointRef: "fixture-pre-checkpoint", SourceSequence: 6, BookSequence: 5, SourceSHA256: h, BookSHA256: h, ObservedUnix: observed, ExpiresUnix: expiry,
		First: AtomicV3ExitLeg{OwnerID: "long-owner", OrderID: OwnerModeOrderIDV3("BTC-BI2XUSD", "fixture-release", "long-owner", "long"), LotID: "opening-long:LONG", Side: "LONG", Version: 1,
			QtyRaw: 300000000, RiskRaw: 30000001, FeeRaw: 6000001, EntryNotionalRaw: 300000001, CustodyRef: "long-custody", CustodyVersion: 2, CustodySHA256: h,
			PolicyRef: "policy-long", PolicySHA256: h, InstructionRef: "close-long", LimitRaw: 10000000000},
		Second: &AtomicV3ExitLeg{OwnerID: "short-owner", OrderID: OwnerModeOrderIDV3("BTC-BI2XUSD", "fixture-release", "short-owner", "short"), LotID: "opening-short:SHORT", Side: "SHORT", Version: 1,
			QtyRaw: 300000000, RiskRaw: 30000001, FeeRaw: 6000001, EntryNotionalRaw: 300000001, CustodyRef: "short-custody", CustodyVersion: 2, CustodySHA256: h,
			PolicyRef: "policy-short", PolicySHA256: h, InstructionRef: "close-short", LimitRaw: 10000000000},
		Clearing: &AtomicV3ExitClearing{OwnerID: "pool-owner", CustodyRef: "pool-custody", Version: 1, CustodySHA256: h, FundedRaw: 50000000, PrincipalRaw: 50000000},
		PriceRaw: 10000000000, MakerSide: "LONG", TradeID: "close-fixture-trade", MatchEvidenceRef: "fixture-match", MatchEvidenceSHA256: h}
	if kind == "PARTIAL_PAIRED_CLOSE" {
		p.CloseQtyRaw = 100000000
	}
	if kind == "FINAL_AFTER_TWO_PARTIALS" {
		// The last whole close takes the native stored carry from two prior
		// exact floor slices; do not rederive basis from entry price.
		p.Kind = "WHOLE_PAIRED_CLOSE"
		for _, l := range []*AtomicV3ExitLeg{&p.First, p.Second} {
			l.QtyRaw = 100000000
			l.EntryNotionalRaw = 100000001
			l.RiskRaw = 10000001
			l.FeeRaw = 2000001
			l.Version = 3
		}
		p.Clearing.Version = 3
	}
	if kind == "CANCEL" {
		p.Second = nil
		p.Clearing = nil
		p.PriceRaw = 0
		p.MakerSide = ""
		p.TradeID = ""
		p.MatchEvidenceRef = ""
		p.MatchEvidenceSHA256 = ""
		p.First.LotID = ""
		p.First.EntryNotionalRaw = 0
		p.First.InstructionRef = ""
		p.First.LimitRaw = 0
	}
	if len(prepin) == 1 {
		prepin[0](&p)
	}
	// Genuine surviving resting projection. A cancelled remainder is not
	// shown; a separate unchanged resting order stays visible.
	survivor := OwnerModeRecoveryBookRowV3{ID: OwnerModeOrderIDV3(p.Symbol, p.ReleaseRef, "unrelated-owner", "rest"), Account: "unrelated-owner", ClientID: "rest", Side: "SHORT",
		PriceRaw: 101, MaxPriceRaw: 101, QtyRaw: 2, RemainingRaw: 2, Leverage: 10, HeldRaw: json.Number("1"), HeldRiskRaw: 1, CreatedNS: 123, Version: 1,
		PolicyRef: "unrelated-policy", PolicySHA256: h, CustodyRef: "unrelated-custody", CustodyVersion: 1, CustodySHA256: h}
	seq := p.BookSequence
	if kind == "CANCEL" {
		seq++
	}
	b := recoveryJSONV3(t, ownerModeRecoveryBookImageV3{3, p.ReleaseRef, p.ReleaseEpoch, p.Symbol, seq, recoveryRowsV3(t, survivor)})
	bSHA := ownerModeDigestV3(b)
	if kind != "CANCEL" {
		p.BookSHA256 = bSHA
	}
	plan, e := EncodeAtomicV3ExitPlan(p)
	if e != nil {
		t.Fatal(e)
	}
	planSHA := ownerModeDigestV3(plan)
	receipt := AtomicV3ExitReceipt{Version: 3, Kind: p.Kind, ActionRef: p.ActionRef, EffectID: p.EffectID, PlanSHA256: planSHA, Status: "COMMITTED", WriterGeneration: p.WriterGeneration, DecisionUnix: p.ObservedUnix, QtyRaw: p.First.QtyRaw}
	custody := recoveryRowsV3(t, ownerModeRecoveryCustodyV3{survivor.Account, survivor.CustodyRef, survivor.CustodyVersion, survivor.CustodySHA256},
		ownerModeRecoveryCustodyV3{p.First.OwnerID, p.First.CustodyRef, p.First.CustodyVersion + 1, modeFixtureHashV3("b")})
	positions := []json.RawMessage{}
	if kind == "CANCEL" {
		receipt.CanceledOrderID = p.First.OrderID
		receipt.CanceledVersion = p.First.Version + 1
		receipt.CancelHeldReleased = p.First.RiskRaw + p.First.FeeRaw
		// A prior opening lot from that order is unaffected by cancelling
		// its still-resting remainder.
		positions = recoveryRowsV3(t, ownerModeRecoveryLotV3{"old-trade:LONG", p.First.OwnerID, "LONG", 1, 100, json.Number("1"), 1, 0, 1, p.First.OrderID})
	} else {
		a, b, slice, ok := atomicV3ExitAllocatedLegs(p)
		if !ok {
			t.Fatal("invalid fixture close")
		}
		lp, sp, pr, su, ok := atomicV3WholeCloseMath(p)
		if !ok {
			t.Fatal("invalid fixture arithmetic")
		}
		receipt.QtyRaw = a.QtyRaw
		receipt.LongLotID = p.First.LotID
		receipt.ShortLotID = p.Second.LotID
		receipt.TradeID = p.TradeID
		receipt.LongPnLRaw = lp
		receipt.ShortPnLRaw = sp
		receipt.LongHeldReleased = a.RiskRaw + a.FeeRaw
		receipt.ShortHeldReleased = b.RiskRaw + b.FeeRaw
		receipt.PoolPrincipalAfter = pr
		receipt.PoolSurplusAfter = su
		receipt.PoolVersionAfter = p.Clearing.Version + 1
		receipt.Slice = slice
		custody = append(custody, recoveryRowsV3(t, ownerModeRecoveryCustodyV3{p.Second.OwnerID, p.Second.CustodyRef, p.Second.CustodyVersion + 1, modeFixtureHashV3("c")},
			ownerModeRecoveryCustodyV3{p.Clearing.OwnerID, p.Clearing.CustodyRef, p.Clearing.Version + 1, modeFixtureHashV3("d")})...)
		if slice != nil {
			residual := func(l AtomicV3ExitLeg, s AtomicV3PartialLegReceipt) ownerModeRecoveryLotV3 {
				return ownerModeRecoveryLotV3{l.LotID, l.OwnerID, l.Side, s.QuantityAfter, 10000000000, json.Number(newIntString(s.BasisAfter)), s.RiskAfter, s.FeeAfter, s.LotVersionAfter, l.OrderID}
			}
			positions = recoveryRowsV3(t, residual(p.First, slice.Long), residual(*p.Second, slice.Short))
		}
	}
	receiptRaw := recoveryJSONV3(t, receipt)
	if _, e = DecodeAtomicV3ExitReceipt(receiptRaw, plan); e != nil {
		t.Fatal("fixture exact exit receipt", e)
	}
	receiptSHA := ownerModeDigestV3(receiptRaw)
	source := recoveryJSONV3(t, ownerModeRecoverySourceImageV3{Version: 3, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol,
		WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: p.SourceSequence + 1, BookSequence: seq, BookSHA256: bSHA, Custody: custody, Positions: positions,
		Effects: recoveryRowsV3(t, ownerModeRecoveryEffectV3{p.EffectID, planSHA, receiptSHA}), Outcomes: recoveryRowsV3(t, ownerModeRecoveryOutcomeV3{planSHA, receiptSHA}),
		Outbox: recoveryRowsV3(t, ownerModeRecoveryEventV3{planSHA, h})})
	sourceSHA := ownerModeDigestV3(source)
	r := ownerModeRecoveryReadV3{Version: 3, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration,
		PlanSHA256: planSHA, OutcomeSHA256: receiptSHA, OutcomeBytes: base64.StdEncoding.EncodeToString(receiptRaw),
		PreSourceSequence: p.SourceSequence, PreBookSequence: p.BookSequence, PreSourceSHA256: p.SourceSHA256, PreBookSHA256: p.BookSHA256,
		PostSourceSequence: p.SourceSequence + 1, PostBookSequence: seq, PostSourceSHA256: sourceSHA, PostBookSHA256: bSHA,
		PostSourceBytes: base64.StdEncoding.EncodeToString(source), PostBookBytes: base64.StdEncoding.EncodeToString(b),
		CurrentSourceSequence: p.SourceSequence + 1, CurrentBookSequence: seq, CurrentSourceSHA256: sourceSHA, CurrentBookSHA256: bSHA}
	seed := sha256.Sum256([]byte("synthetic exit signed recovery fixture only"))
	key := ed25519.NewKeyFromSeed(seed[:])
	pin := OwnerModeRecoveryPinV3{ReleaseRef: r.ReleaseRef, ReleaseEpoch: r.ReleaseEpoch, Symbol: r.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, CurrentCheckpointRef: "fixture-post-checkpoint",
		LeaseSHA256: h, RecoverySignerRef: "synthetic-exit-recovery", CheckpointSignerRef: "synthetic-pre-checkpoint", CheckpointSignerSHA256: h, RecoverySigner: key.Public().(ed25519.PublicKey), ExpiresUnix: 140}
	return exitRecoveryFixtureV3{plan, r, pin, key, receipt}
}
func newIntString(v int64) string { return new(big.Int).SetInt64(v).String() }
func (f exitRecoveryFixtureV3) sealed(t *testing.T) (OwnerModeRecoveryPinV3, []byte, []byte, []byte) {
	t.Helper()
	r := f.r
	pin := f.pin
	pin.CurrentSourceSequence, pin.CurrentBookSequence = r.CurrentSourceSequence, r.CurrentBookSequence
	pin.CurrentSourceSHA256, pin.CurrentBookSHA256 = r.CurrentSourceSHA256, r.CurrentBookSHA256
	reader := recoveryJSONV3(t, r)
	p, e := DecodeAtomicV3ExitPlan(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	m := AtomicV3ExitRecoveryManifest{Version: 3, SignerRef: pin.RecoverySignerRef, ReleaseRef: r.ReleaseRef, ReleaseEpoch: r.ReleaseEpoch, Symbol: r.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration,
		CurrentCheckpointRef: pin.CurrentCheckpointRef, ActionRef: p.ActionRef, EffectID: p.EffectID, Kind: p.Kind, PlanSHA256: r.PlanSHA256, OutcomeSHA256: r.OutcomeSHA256, ReaderSHA256: ownerModeDigestV3(reader),
		PreSourceSequence: r.PreSourceSequence, PreBookSequence: r.PreBookSequence, PreSourceSHA256: r.PreSourceSHA256, PreBookSHA256: r.PreBookSHA256,
		PostSourceSequence: r.PostSourceSequence, PostBookSequence: r.PostBookSequence, PostSourceSHA256: r.PostSourceSHA256, PostBookSHA256: r.PostBookSHA256,
		CurrentSourceSequence: r.CurrentSourceSequence, CurrentBookSequence: r.CurrentBookSequence, CurrentSourceSHA256: r.CurrentSourceSHA256, CurrentBookSHA256: r.CurrentBookSHA256,
		ObservedUnix: 110, ExpiresUnix: 130}
	raw := recoveryJSONV3(t, m)
	return pin, reader, raw, ed25519.Sign(f.key, append([]byte(AtomicV3ExitRecoveryDomain), raw...))
}
func (f exitRecoveryFixtureV3) verify(t *testing.T) (AtomicV3VerifiedExitRecovery, error) {
	t.Helper()
	pin, reader, m, sig := f.sealed(t)
	return VerifyAtomicV3ExitRecovery(pin, f.plan, reader, m, sig, 115)
}
func TestAtomicV3SignedExitRecoveryCurrentAndOriginal(t *testing.T) {
	for _, kind := range []string{"CANCEL", "WHOLE_PAIRED_CLOSE", "PARTIAL_PAIRED_CLOSE", "FINAL_AFTER_TWO_PARTIALS"} {
		t.Run(kind, func(t *testing.T) {
			f := newExitRecoveryFixtureV3(t, kind)
			v, e := f.verify(t)
			if e != nil {
				t.Fatal(e)
			}
			original, ok := v.OriginalReceipt()
			if !ok || !bytes.Equal(original, mustDecodeRecoveryFixtureV3(f.r.OutcomeBytes)) {
				t.Fatal("original receipt changed")
			}
			if kind == "FINAL_AFTER_TWO_PARTIALS" && (f.receipt.LongPnLRaw != -1 || f.receipt.ShortPnLRaw != 1 || f.receipt.LongHeldReleased != 12000002 || f.receipt.ShortHeldReleased != 12000002 || f.receipt.Slice != nil) {
				t.Fatal("final actual one-atom carry not retained")
			}
			_, book, ok := v.CurrentBook()
			if !ok || len(book) != 1 || book[0].Account != "unrelated-owner" {
				t.Fatal("actual current surviving order missing")
			}
			// All original exit replay bytes remain intact after later activity, but
			// the original post-image is not reactivated.
			f.r.CurrentSourceSequence++
			f.r.CurrentSourceSHA256 = modeFixtureHashV3("e")
			v, e = f.verify(t)
			if e != nil {
				t.Fatal("verified historical original", e)
			}
			if _, ok = v.OriginalReceipt(); !ok {
				t.Fatal("historical original lost")
			}
			if _, _, ok = v.CurrentBook(); ok {
				t.Fatal("stale exit image accepted")
			}
		})
	}
}
func TestAtomicV3SignedExitRecoveryRejectsResidualAndScopeMismatch(t *testing.T) {
	for _, kind := range []string{"PARTIAL_PAIRED_CLOSE", "WHOLE_PAIRED_CLOSE", "CANCEL"} {
		t.Run(kind, func(t *testing.T) {
			f := newExitRecoveryFixtureV3(t, kind)
			// Resign a syntactically valid image with contradictory recovery state.
			// No signature can substitute for exact original partial/final/cancel.
			var s ownerModeRecoverySourceImageV3
			if e := json.Unmarshal(mustDecodeRecoveryFixtureV3(f.r.PostSourceBytes), &s); e != nil {
				t.Fatal(e)
			}
			if kind == "PARTIAL_PAIRED_CLOSE" {
				var lot ownerModeRecoveryLotV3
				if e := json.Unmarshal(s.Positions[0], &lot); e != nil {
					t.Fatal(e)
				}
				lot.EntryNotionalRaw = json.Number(newIntString(f.receipt.Slice.Long.BasisAfter - 1))
				s.Positions[0] = recoveryJSONV3(t, lot)
			} else if kind == "WHOLE_PAIRED_CLOSE" {
				p, e := DecodeAtomicV3ExitPlan(f.plan)
				if e != nil {
					t.Fatal(e)
				}
				s.Positions = recoveryRowsV3(t, ownerModeRecoveryLotV3{p.First.LotID, p.First.OwnerID, p.First.Side, 1, 100, json.Number("1"), 1, 0, 1, p.First.OrderID})
			} else {
				s.Effects = []json.RawMessage{}
			}
			raw := recoveryJSONV3(t, s)
			f.r.PostSourceBytes = base64.StdEncoding.EncodeToString(raw)
			f.r.PostSourceSHA256 = ownerModeDigestV3(raw)
			f.r.CurrentSourceSHA256 = f.r.PostSourceSHA256
			if _, e := f.verify(t); e == nil {
				t.Fatal("incorrect residual/source membership accepted")
			}
		})
	}
	f := newExitRecoveryFixtureV3(t, "PARTIAL_PAIRED_CLOSE")
	pin, raw, m, sig := f.sealed(t)
	pin.CurrentBookSHA256 = modeFixtureHashV3("e")
	if _, e := VerifyAtomicV3ExitRecovery(pin, f.plan, raw, m, sig, 115); e == nil {
		t.Fatal("wrong independent current head")
	}
	duplicate := append([]byte("{\"version\":3,"), mustDecodeRecoveryFixtureV3(f.r.OutcomeBytes)[1:]...)
	if _, e := DecodeAtomicV3ExitReceipt(duplicate, f.plan); e == nil {
		t.Fatal("duplicate stored receipt key accepted")
	}
}
