package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

type bi2xExitRecoveryTestReader struct {
	raw        []byte
	planDigest string
	scope      futuresV2Scope
	calls      int
	change     bool
}

func (r *bi2xExitRecoveryTestReader) ReadOriginalBI2XOwnerExit(ctx context.Context, lease wallet.BI2XAtomicRecoveryLeaseV1, digest string) ([]byte, error) {
	if ctx.Err() != nil || digest != r.planDigest || !lease.Matches(r.scope.Symbol, r.scope.Writer, r.scope.Epoch) {
		return nil, wallet.ErrUnknown
	}
	r.calls++
	b := bytes.Clone(r.raw)
	if r.change && r.calls == 2 {
		b = append(b, ' ')
	}
	return b, nil
}
func bi2xExitRecoveryTestAttempt(t *testing.T, stale, change bool) (*standardBI2XExitRecoveryAttempt, *bi2xExitRecoveryTestReader, []byte) {
	t.Helper()
	now := time.Now().UTC().Unix()
	s := standardExecutionScope()
	s.Symbol = "BI2X-BI2XUSD"
	token := strings.Repeat("a", 43)
	lease, e := wallet.NewBI2XAtomicRecoveryLeaseV1(s.Symbol, s.Writer, s.Epoch, token)
	if e != nil {
		t.Fatal(e)
	}
	d := strings.Repeat("a", 64)
	p := wallet.AtomicBI2XExitCoreV4{Version: 4, ActionRef: "exit-fixture-action", EffectID: "exit-fixture-effect", Kind: "CANCEL", ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch,
		ApprovalRef: "fixture-approval", ApprovalSHA256: d, CheckpointRef: s.Checkpoint, SourceSequence: 1, BookSequence: 1, SourceSHA256: d, BookSHA256: d, ObservedUnix: now - 3, ExpiresUnix: now + 30,
		First: wallet.AtomicV3ExitLeg{OwnerID: "fixture-canceled-owner", OrderID: wallet.OwnerModeOrderIDV3(s.Symbol, s.Release, "fixture-canceled-owner", "canceled-client"), Side: "LONG", Version: 2,
			QtyRaw: 5, RiskRaw: 2, FeeRaw: 1, CustodyRef: "fixture-canceled-custody", CustodyVersion: 1, CustodySHA256: d, PolicyRef: "fixture-canceled-policy", PolicySHA256: d}}
	plan, e := wallet.EncodeBI2XAtomicExitPlanV1(wallet.BI2XAtomicExitPlanV1{Version: 1, CustodyLane: wallet.BI2XAtomicCustodyLaneV1, Plan: p})
	if e != nil {
		t.Fatal(e)
	}
	planSHA := v3RecoveryTestDigest(plan)
	receipt := v3RecoveryTestJSON(t, wallet.BI2XAtomicExitReceiptV1{Version: 4, CustodyLane: wallet.BI2XAtomicCustodyLaneV1, Kind: "CANCEL", ActionRef: p.ActionRef, EffectID: p.EffectID, PlanSHA256: planSHA, Status: "COMMITTED",
		WriterGeneration: s.Epoch, DecisionUnix: now - 2, QtyRaw: p.First.QtyRaw, CanceledOrderID: p.First.OrderID, CanceledVersion: p.First.Version + 1, CancelHeldReleased: 3})
	if _, e = wallet.DecodeBI2XAtomicExitReceiptV1(receipt, plan); e != nil {
		t.Fatal(e)
	}
	receiptSHA := v3RecoveryTestDigest(receipt)
	row := wallet.OwnerModeRecoveryBookRowV3{ID: wallet.OwnerModeOrderIDV3(s.Symbol, s.Release, "fixture-survivor", "rest"), Account: "fixture-survivor", ClientID: "rest",
		Side: "SHORT", PriceRaw: 101, MaxPriceRaw: 101, QtyRaw: 2, RemainingRaw: 2, Leverage: 10, HeldRaw: json.Number("1"), HeldRiskRaw: 1, CreatedNS: 123, Version: 1,
		PolicyRef: "fixture-survivor-policy", PolicySHA256: d, CustodyRef: "fixture-survivor-custody", CustodyVersion: 1, CustodySHA256: d}
	b := v3RecoveryTestJSON(t, map[string]any{"version": 4, "custodyLane": wallet.BI2XAtomicCustodyLaneV1, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "bookSequence": 2, "orders": []wallet.OwnerModeRecoveryBookRowV3{row}})
	bSHA := v3RecoveryTestDigest(b)
	src := v3RecoveryTestJSON(t, map[string]any{"version": 4, "custodyLane": wallet.BI2XAtomicCustodyLaneV1, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "writerId": s.Writer, "writerGeneration": s.Epoch,
		"sourceSequence": 2, "bookSequence": 2, "bookSha256": bSHA,
		"custody": []any{map[string]any{"ownerId": row.Account, "custodyRef": row.CustodyRef, "version": row.CustodyVersion, "custodySha256": row.CustodySHA256},
			map[string]any{"ownerId": p.First.OwnerID, "custodyRef": p.First.CustodyRef, "version": p.First.CustodyVersion + 1, "custodySha256": strings.Repeat("b", 64)}},
		"positions": []any{map[string]any{"id": "prior-opening:LONG", "account": p.First.OwnerID, "side": "LONG", "qtyRaw": 1, "entryPriceRaw": 100, "entryNotionalRaw": 1, "riskRaw": 1, "feeRaw": 0, "version": 1, "originOrderId": p.First.OrderID}},
		"effects":   []any{map[string]any{"effectId": p.EffectID, "planSha256": planSHA, "receiptSha256": receiptSHA}},
		"outcomes":  []any{map[string]any{"planSha256": planSHA, "outcomeSha256": receiptSHA}}, "outbox": []any{map[string]any{"planSha256": planSHA, "eventSha256": d}}})
	srcSHA := v3RecoveryTestDigest(src)
	currentSourceSeq := int64(2)
	currentSourceSHA := srcSHA
	if stale {
		currentSourceSeq = 3
		currentSourceSHA = strings.Repeat("c", 64)
	}
	raw := v3RecoveryTestJSON(t, map[string]any{"version": 4, "custodyLane": wallet.BI2XAtomicCustodyLaneV1, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "writerId": s.Writer, "writerGeneration": s.Epoch,
		"planSha256": planSHA, "outcomeSha256": receiptSHA, "outcomeBytes": base64.StdEncoding.EncodeToString(receipt), "preSourceSequence": 1, "preBookSequence": 1, "preSourceSha256": d, "preBookSha256": d,
		"postSourceSequence": 2, "postBookSequence": 2, "postSourceSha256": srcSHA, "postBookSha256": bSHA, "postSourceBytes": base64.StdEncoding.EncodeToString(src), "postBookBytes": base64.StdEncoding.EncodeToString(b),
		"currentSourceSequence": currentSourceSeq, "currentBookSequence": 2, "currentSourceSha256": currentSourceSHA, "currentBookSha256": bSHA})
	s.Checkpoint = "fixture-post-exit-checkpoint"
	seed := sha256.Sum256([]byte("synthetic dedicated exit engine recovery fixture only"))
	key := ed25519.NewKeyFromSeed(seed[:])
	pin := wallet.BI2XAtomicRecoveryPinV1{OwnerModeRecoveryPinV3: wallet.OwnerModeRecoveryPinV3{ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch,
		CurrentCheckpointRef: s.Checkpoint, CurrentSourceSequence: currentSourceSeq, CurrentBookSequence: 2, CurrentSourceSHA256: currentSourceSHA, CurrentBookSHA256: bSHA,
		LeaseSHA256: v3RecoveryTestDigest([]byte(token)), RecoverySignerRef: "fixture-exit-recovery", CheckpointSignerRef: "fixture-pre-checkpoint", CheckpointSignerSHA256: d,
		RecoverySigner: key.Public().(ed25519.PublicKey), ExpiresUnix: now + 40}}
	m := v3RecoveryTestJSON(t, wallet.BI2XAtomicExitRecoveryManifestV1{Version: 4, CustodyLane: wallet.BI2XAtomicCustodyLaneV1, SignerRef: pin.RecoverySignerRef, ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol,
		WriterID: s.Writer, WriterGeneration: s.Epoch, CurrentCheckpointRef: s.Checkpoint, ActionRef: p.ActionRef, EffectID: p.EffectID, Kind: p.Kind, PlanSHA256: planSHA, OutcomeSHA256: receiptSHA, ReaderSHA256: v3RecoveryTestDigest(raw),
		PreSourceSequence: 1, PreBookSequence: 1, PreSourceSHA256: d, PreBookSHA256: d, PostSourceSequence: 2, PostBookSequence: 2, PostSourceSHA256: srcSHA, PostBookSHA256: bSHA,
		CurrentSourceSequence: currentSourceSeq, CurrentBookSequence: 2, CurrentSourceSHA256: currentSourceSHA, CurrentBookSHA256: bSHA, ObservedUnix: now - 1, ExpiresUnix: now + 30})
	sig := ed25519.Sign(key, append([]byte(wallet.BI2XAtomicExitRecoveryDomainV1), m...))
	reader := &bi2xExitRecoveryTestReader{raw: raw, scope: s, planDigest: planSHA, change: change}
	a, e := newStandardBI2XExitRecoveryAttempt(standardBI2XExitRecoveryBinding{s, 9, lease, reader}, pin, plan, m, sig)
	if e != nil {
		t.Fatal(e)
	}
	return a, reader, receipt
}
func TestStandardBI2XExitRecoveryAdoptsOnlyVerifiedCurrent(t *testing.T) {
	ctx := context.Background()
	a, reader, want := bi2xExitRecoveryTestAttempt(t, false, false)
	m, e := a.restoreCurrent(ctx)
	if e != nil || m == nil {
		t.Fatal("exact current exit restore", e)
	}
	defer m.Close()
	actual := m.ref.AllOrders()
	if len(actual) != 1 || actual[0].AccountID != "fixture-survivor" || actual[0].Quantity != 2 || reader.calls != 2 {
		t.Fatal("native cancelled remainder remained or unrelated order lost")
	}
	orig, ok := m.OriginalReceipt()
	if !ok || !bytes.Equal(orig, want) {
		t.Fatal("original exact exit receipt changed")
	}
	for _, mode := range []string{"stale", "changed second read", "typed nil"} {
		t.Run(mode, func(t *testing.T) {
			a, _, want := bi2xExitRecoveryTestAttempt(t, mode == "stale", mode == "changed second read")
			if mode == "typed nil" {
				a.binding.reader = (*bi2xExitRecoveryTestReader)(nil)
			}
			m, e := a.restoreCurrent(ctx)
			if m != nil || !errors.Is(e, wallet.ErrUnknown) {
				if m != nil {
					m.Close()
				}
				t.Fatal("stale or unverified exit image adopted", e)
			}
			if mode == "stale" {
				orig, e := a.originalReplay(ctx)
				if e != nil || !bytes.Equal(orig, want) {
					t.Fatal("original replay unavailable", e)
				}
			}
		})
	}
}

func TestStandardBI2XExitRecoveryMarkFreeCancelAndBoundedPin(t *testing.T) {
	a, r, _ := bi2xExitRecoveryTestAttempt(t, false, false)
	if len(a.pin.OriginalMarkSigner) != 0 {
		t.Fatal("cancel requires unrelated mark")
	}
	wrong := a.pin
	wrong.OriginalMarkSigner = make([]byte, 33)
	if x, e := newStandardBI2XExitRecoveryAttempt(a.binding, wrong, a.plan, a.manifest, a.signature); x != nil || e == nil || r.calls != 0 {
		t.Fatal("oversized optional mark pin admitted", e)
	}
}

func TestStandardBI2XCloseClaimsSameProtectedMarkOnce(t *testing.T) {
	now := time.Now().UTC()
	h := strings.Repeat("a", 64)
	key := ed25519.NewKeyFromSeed([]byte(strings.Repeat("m", 32)))
	leg := func(owner, side string) wallet.AtomicV3ExitLeg {
		return wallet.AtomicV3ExitLeg{OwnerID: owner, OrderID: wallet.OwnerModeOrderIDV3("BI2X-BI2XUSD", "fixture-release", owner, owner), LotID: owner + ":" + side, Side: side, Version: 1, QtyRaw: 300000000, RiskRaw: 30000001, FeeRaw: 6000001, EntryNotionalRaw: 300000001, CustodyRef: owner + "-custody", CustodyVersion: 2, CustodySHA256: h, PolicyRef: owner + "-policy", PolicySHA256: h, InstructionRef: owner + "-close", LimitRaw: 10000000000}
	}
	other := leg("short-owner", "SHORT")
	p := wallet.AtomicBI2XExitCoreV4{Version: 4, ActionRef: "exit-fixture-action", EffectID: "exit-fixture-effect", Kind: "PARTIAL_PAIRED_CLOSE", ReleaseRef: "fixture-release", ReleaseEpoch: 3, Symbol: "BI2X-BI2XUSD", WriterID: "fixture-writer", WriterGeneration: 4, ApprovalRef: "fixture-approval", ApprovalSHA256: h, CheckpointRef: "fixture-checkpoint", SourceSequence: 6, BookSequence: 5, SourceSHA256: h, BookSHA256: h, ObservedUnix: now.Unix(), ExpiresUnix: now.Add(3 * time.Second).Unix(), First: leg("long-owner", "LONG"), Second: &other, Clearing: &wallet.AtomicV3ExitClearing{OwnerID: "pool-owner", CustodyRef: "pool-custody", Version: 1, CustodySHA256: h, FundedRaw: 50000000, PrincipalRaw: 50000000}, PriceRaw: 10000000000, MakerSide: "LONG", TradeID: "fixture-trade", MatchEvidenceRef: "fixture-match", MatchEvidenceSHA256: h, CloseQtyRaw: 100000000}
	m := wallet.BI2XAtomicNativeMarkV1{Version: 1, CustodyLane: wallet.BI2XAtomicCustodyLaneV1, Symbol: p.Symbol, Asset: "BI2X", Quote: "BI2XUSD", RedisKey: "v2mark:BI2X", Source: "bitdxfeed:BI2X", HostRef: "fixture-host", ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, CheckpointRef: p.CheckpointRef, SourceSequence: p.SourceSequence, BookSequence: p.BookSequence, SourceHeadSHA256: h, BookHeadSHA256: h, PriceRaw: p.PriceRaw, OriginalTimestampMillis: now.Add(-100 * time.Millisecond).UnixMilli(), ReadAtMillis: now.Add(-50 * time.Millisecond).UnixMilli(), ExpiresMillis: now.Add(3 * time.Second).UnixMilli(), RawFrameSHA256: h, ReaderPolicySHA256: h, ReaderLeaseGeneration: 1, ReaderLeaseStartMillis: now.Add(-time.Second).UnixMilli(), ReaderLeaseEndMillis: now.Add(10 * time.Second).UnixMilli(), MarkSignerRef: "fixture-mark"}
	raw, e := wallet.BI2XAtomicMarkSignBytesV1(m)
	if e != nil {
		t.Fatal(e)
	}
	marked := wallet.BI2XAtomicExitPlanV1{Version: 1, CustodyLane: wallet.BI2XAtomicCustodyLaneV1, Plan: p, Mark: &m, MarkSHA256: v3RecoveryTestDigest(raw), MarkSignature: ed25519.Sign(key, raw)}
	obs := &standardBI2XAtomicObservation{pin: standardBI2XAtomicObservationPin{HostRef: m.HostRef, ReleaseRef: m.ReleaseRef, ReaderPolicySHA256: m.ReaderPolicySHA256, MarkSignerRef: m.MarkSignerRef, MarkSigner: key.Public().(ed25519.PublicKey)}, observation: wallet.BI2XStandingObservationV1{HostRef: m.HostRef, ReleaseRef: m.ReleaseRef, ReaderPolicySHA256: m.ReaderPolicySHA256, ReaderLeaseGeneration: m.ReaderLeaseGeneration, ReaderLeaseStartMillis: m.ReaderLeaseStartMillis, ReaderLeaseEndMillis: m.ReaderLeaseEndMillis, PriceRaw: m.PriceRaw, SourceTimestampMillis: m.OriginalTimestampMillis, ReadAtMillis: m.ReadAtMillis, RawFrameSHA256: m.RawFrameSHA256}, readerLease: []byte("synthetic-claim-only-envelope")}
	a, _, _ := bi2xExitRecoveryTestAttempt(t, false, false)
	cancel, e := wallet.DecodeBI2XAtomicExitPlanV1(a.plan)
	if e != nil {
		t.Fatal(e)
	}
	if raw, e := obs.claimExitMarkedPlan(cancel); raw != nil || e == nil || obs.used {
		t.Fatal("safety cancellation consumed a mark")
	}
	if raw, e := obs.claimExitMarkedPlan(marked); e != nil || !bytes.Equal(raw, obs.readerLease) {
		t.Fatal("valid synthetic close mark not claimed", e)
	}
	if raw, e := obs.claimExitMarkedPlan(marked); raw != nil || e == nil {
		t.Fatal("close mark reused")
	}
}
