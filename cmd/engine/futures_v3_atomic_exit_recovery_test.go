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

type v3ExitRecoveryTestReader struct {
	raw        []byte
	planDigest string
	scope      futuresV2Scope
	calls      int
	change     bool
}

func (r *v3ExitRecoveryTestReader) ReadOriginalOwnerExit(ctx context.Context, lease wallet.Lease, digest string) ([]byte, error) {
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
func v3ExitRecoveryTestAttempt(t *testing.T, stale, change bool) (*standardV3ExitRecoveryAttempt, *v3ExitRecoveryTestReader, []byte) {
	t.Helper()
	now := time.Now().UTC().Unix()
	s := standardExecutionScope()
	token := strings.Repeat("a", 43)
	lease, e := wallet.NewLease(s.Symbol, s.Writer, s.Epoch, token)
	if e != nil {
		t.Fatal(e)
	}
	d := strings.Repeat("a", 64)
	p := wallet.AtomicV3ExitPlan{Version: 3, ActionRef: "exit-fixture-action", EffectID: "exit-fixture-effect", Kind: "CANCEL", ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch,
		ApprovalRef: "fixture-approval", ApprovalSHA256: d, CheckpointRef: s.Checkpoint, SourceSequence: 1, BookSequence: 1, SourceSHA256: d, BookSHA256: d, ObservedUnix: now - 3, ExpiresUnix: now + 30,
		First: wallet.AtomicV3ExitLeg{OwnerID: "fixture-canceled-owner", OrderID: wallet.OwnerModeOrderIDV3(s.Symbol, s.Release, "fixture-canceled-owner", "canceled-client"), Side: "LONG", Version: 2,
			QtyRaw: 5, RiskRaw: 2, FeeRaw: 1, CustodyRef: "fixture-canceled-custody", CustodyVersion: 1, CustodySHA256: d, PolicyRef: "fixture-canceled-policy", PolicySHA256: d}}
	plan, e := wallet.EncodeAtomicV3ExitPlan(p)
	if e != nil {
		t.Fatal(e)
	}
	planSHA := v3RecoveryTestDigest(plan)
	receipt := v3RecoveryTestJSON(t, wallet.AtomicV3ExitReceipt{Version: 3, Kind: "CANCEL", ActionRef: p.ActionRef, EffectID: p.EffectID, PlanSHA256: planSHA, Status: "COMMITTED",
		WriterGeneration: s.Epoch, DecisionUnix: now - 2, QtyRaw: p.First.QtyRaw, CanceledOrderID: p.First.OrderID, CanceledVersion: p.First.Version + 1, CancelHeldReleased: 3})
	if _, e = wallet.DecodeAtomicV3ExitReceipt(receipt, plan); e != nil {
		t.Fatal(e)
	}
	receiptSHA := v3RecoveryTestDigest(receipt)
	row := wallet.OwnerModeRecoveryBookRowV3{ID: wallet.OwnerModeOrderIDV3(s.Symbol, s.Release, "fixture-survivor", "rest"), Account: "fixture-survivor", ClientID: "rest",
		Side: "SHORT", PriceRaw: 101, MaxPriceRaw: 101, QtyRaw: 2, RemainingRaw: 2, Leverage: 10, HeldRaw: json.Number("1"), HeldRiskRaw: 1, CreatedNS: 123, Version: 1,
		PolicyRef: "fixture-survivor-policy", PolicySHA256: d, CustodyRef: "fixture-survivor-custody", CustodyVersion: 1, CustodySHA256: d}
	b := v3RecoveryTestJSON(t, map[string]any{"version": 3, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "bookSequence": 2, "orders": []wallet.OwnerModeRecoveryBookRowV3{row}})
	bSHA := v3RecoveryTestDigest(b)
	src := v3RecoveryTestJSON(t, map[string]any{"version": 3, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "writerId": s.Writer, "writerGeneration": s.Epoch,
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
	raw := v3RecoveryTestJSON(t, map[string]any{"version": 3, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "writerId": s.Writer, "writerGeneration": s.Epoch,
		"planSha256": planSHA, "outcomeSha256": receiptSHA, "outcomeBytes": base64.StdEncoding.EncodeToString(receipt), "preSourceSequence": 1, "preBookSequence": 1, "preSourceSha256": d, "preBookSha256": d,
		"postSourceSequence": 2, "postBookSequence": 2, "postSourceSha256": srcSHA, "postBookSha256": bSHA, "postSourceBytes": base64.StdEncoding.EncodeToString(src), "postBookBytes": base64.StdEncoding.EncodeToString(b),
		"currentSourceSequence": currentSourceSeq, "currentBookSequence": 2, "currentSourceSha256": currentSourceSHA, "currentBookSha256": bSHA})
	s.Checkpoint = "fixture-post-exit-checkpoint"
	seed := sha256.Sum256([]byte("synthetic dedicated exit engine recovery fixture only"))
	key := ed25519.NewKeyFromSeed(seed[:])
	pin := wallet.OwnerModeRecoveryPinV3{ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch,
		CurrentCheckpointRef: s.Checkpoint, CurrentSourceSequence: currentSourceSeq, CurrentBookSequence: 2, CurrentSourceSHA256: currentSourceSHA, CurrentBookSHA256: bSHA,
		LeaseSHA256: v3RecoveryTestDigest([]byte(token)), RecoverySignerRef: "fixture-exit-recovery", CheckpointSignerRef: "fixture-pre-checkpoint", CheckpointSignerSHA256: d,
		RecoverySigner: key.Public().(ed25519.PublicKey), ExpiresUnix: now + 40}
	m := v3RecoveryTestJSON(t, wallet.AtomicV3ExitRecoveryManifest{Version: 3, SignerRef: pin.RecoverySignerRef, ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol,
		WriterID: s.Writer, WriterGeneration: s.Epoch, CurrentCheckpointRef: s.Checkpoint, ActionRef: p.ActionRef, EffectID: p.EffectID, Kind: p.Kind, PlanSHA256: planSHA, OutcomeSHA256: receiptSHA, ReaderSHA256: v3RecoveryTestDigest(raw),
		PreSourceSequence: 1, PreBookSequence: 1, PreSourceSHA256: d, PreBookSHA256: d, PostSourceSequence: 2, PostBookSequence: 2, PostSourceSHA256: srcSHA, PostBookSHA256: bSHA,
		CurrentSourceSequence: currentSourceSeq, CurrentBookSequence: 2, CurrentSourceSHA256: currentSourceSHA, CurrentBookSHA256: bSHA, ObservedUnix: now - 1, ExpiresUnix: now + 30})
	sig := ed25519.Sign(key, append([]byte(wallet.AtomicV3ExitRecoveryDomain), m...))
	reader := &v3ExitRecoveryTestReader{raw: raw, scope: s, planDigest: planSHA, change: change}
	a, e := newStandardV3ExitRecoveryAttempt(standardV3ExitRecoveryBinding{s, 9, lease, reader}, pin, plan, m, sig)
	if e != nil {
		t.Fatal(e)
	}
	return a, reader, receipt
}
func TestStandardV3ExitRecoveryAdoptsOnlyVerifiedCurrent(t *testing.T) {
	ctx := context.Background()
	a, reader, want := v3ExitRecoveryTestAttempt(t, false, false)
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
			a, _, want := v3ExitRecoveryTestAttempt(t, mode == "stale", mode == "changed second read")
			if mode == "typed nil" {
				a.binding.reader = (*v3ExitRecoveryTestReader)(nil)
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
