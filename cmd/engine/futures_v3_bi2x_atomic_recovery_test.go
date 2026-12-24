package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"strings"
	"testing"
	"time"
)

type bi2xRecoveryTestReader struct {
	raw          []byte
	planDigest   string
	scope        futuresV2Scope
	calls        int
	changeSecond bool
	deadline     time.Time
	cancelSecond context.CancelFunc
}

func (r *bi2xRecoveryTestReader) ReadOriginalBI2XOwnerMode(ctx context.Context, lease wallet.BI2XAtomicRecoveryLeaseV1, digest string) ([]byte, error) {
	if ctx.Err() != nil || digest != r.planDigest || !lease.Matches(r.scope.Symbol, r.scope.Writer, r.scope.Epoch) {
		return nil, wallet.ErrUnknown
	}
	r.calls++
	r.deadline, _ = ctx.Deadline()
	if r.cancelSecond != nil && r.calls == 2 {
		r.cancelSecond()
	}
	b := bytes.Clone(r.raw)
	if r.changeSecond && r.calls == 2 {
		b = append(b, ' ')
	}
	return b, nil
}

func bi2xRecoveryTestAttempt(t *testing.T, stale, changeSecond bool) (*standardBI2XRecoveryAttempt, *bi2xRecoveryTestReader, []byte) {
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
	i := wallet.OwnerModeIntentV3{Version: 4, Symbol: s.Symbol, ReleaseRef: s.Release, ReleaseEpoch: 9,
		OwnerID: "synthetic-owner", ClientID: "fixture-client", IntentRef: "fixture-intent", PolicyRef: "fixture-policy", PolicySHA256: d,
		CustodyRef: "fixture-custody", CustodyVersion: 1, CustodySHA256: d, Side: "LONG", OrderType: "LIMIT", TimeInForce: "GTC", MarginMode: "ISOLATED",
		QtyRaw: 5, Leverage: 10, LimitPriceRaw: 100, MaxPriceRaw: 100, PostOnly: true, NotBeforeUnix: now - 10, ExpiresUnix: now + 40}
	i.OrderID = wallet.OwnerModeOrderIDV3(i.Symbol, i.ReleaseRef, i.OwnerID, i.ClientID)
	intentSHA, e := wallet.BI2XAtomicIntentDigestV1(i)
	if e != nil {
		t.Fatal(e)
	}
	p := wallet.OwnerModePlanV3{Version: 4, PlanRef: "fixture-plan", Intent: i, IntentSHA256: intentSHA, ApprovalRef: "fixture-approval", ApprovalSHA256: d,
		WriterID: s.Writer, WriterGeneration: s.Epoch, CheckpointRef: s.Checkpoint, CheckpointSequence: 1,
		SourceHeadSHA256: d, BookHeadSHA256: d, BookSequence: 1, ObservedUnix: now - 3, ExpiresUnix: now,
		Reserve: &wallet.OwnerModeEffectV3{EffectID: "fixture-reserve", CommandSHA256: d}, Fills: []wallet.OwnerModeFillV3{}}
	markKey := ed25519.NewKeyFromSeed([]byte(strings.Repeat("m", 32)))
	mark := wallet.BI2XAtomicNativeMarkV1{Version: 1, CustodyLane: "BI2X_ONLY", Symbol: s.Symbol, Asset: "BI2X", Quote: "BI2XUSD", RedisKey: "v2mark:BI2X", Source: "bitdxfeed:BI2X", HostRef: "fixture-host", ReleaseRef: s.Release, ReleaseEpoch: 9, WriterID: s.Writer, WriterGeneration: s.Epoch, CheckpointRef: p.CheckpointRef, SourceSequence: p.CheckpointSequence, BookSequence: p.BookSequence, SourceHeadSHA256: d, BookHeadSHA256: d, PriceRaw: 100, OriginalTimestampMillis: (now - 4) * 1000, ReadAtMillis: (now-4)*1000 + 1, ExpiresMillis: now * 1000, RawFrameSHA256: d, ReaderPolicySHA256: d, ReaderLeaseGeneration: 1, ReaderLeaseStartMillis: (now - 5) * 1000, ReaderLeaseEndMillis: (now + 1) * 1000, MarkSignerRef: "synthetic-mark"}
	markBytes, err := wallet.BI2XAtomicMarkSignBytesV1(mark)
	if err != nil {
		t.Fatal(err)
	}
	marked := wallet.BI2XAtomicPlanV1{Version: 1, CustodyLane: "BI2X_ONLY", Plan: p, Mark: mark, MarkSHA256: v3RecoveryTestDigest(markBytes), MarkSignature: ed25519.Sign(markKey, markBytes)}
	plan, e := wallet.EncodeBI2XAtomicPlanV1(marked)
	if e != nil {
		t.Fatal(e)
	}
	planSHA := v3RecoveryTestDigest(plan)
	stored, e := json.Marshal(wallet.OwnerModeStoredReceiptV3{Version: 4, EffectID: p.Reserve.EffectID, Kind: "reserve", Symbol: s.Symbol,
		PlanSHA256: planSHA, CommandSHA256: d, WriterGeneration: s.Epoch, QtyRaw: i.QtyRaw, ReceiptVersion: 1, Status: "applied"})
	if e != nil {
		t.Fatal(e)
	}
	out, e := wallet.EncodeBI2XAtomicOutcomeV1(wallet.BI2XAtomicOutcomeV1{Version: 1, CustodyLane: "BI2X_ONLY", Outcome: wallet.OwnerModeOutcomeV3{Version: 4, PlanSHA256: planSHA, Outcome: "COMMITTED", DecisionUnix: now - 2,
		WriterGeneration: s.Epoch, RestingRaw: i.QtyRaw, Reserve: &wallet.OwnerModeReceiptV3{Effect: *p.Reserve, ReceiptBytes: stored, ReceiptSHA256: v3RecoveryTestDigest(stored),
			WriterGeneration: s.Epoch, QtyRaw: i.QtyRaw}, Fills: []wallet.OwnerModeReceiptV3{}, AtomicCommitRef: "atomic-" + planSHA, DecisionEvidenceSHA256: d}}, marked)
	if e != nil {
		t.Fatal(e)
	}
	outSHA := v3RecoveryTestDigest(out)
	row := wallet.OwnerModeRecoveryBookRowV3{ID: i.OrderID, Account: i.OwnerID, ClientID: i.ClientID, Side: i.Side, PriceRaw: i.LimitPriceRaw, MaxPriceRaw: i.MaxPriceRaw,
		QtyRaw: i.QtyRaw, RemainingRaw: i.QtyRaw, Leverage: i.Leverage, HeldRaw: json.Number("1"), HeldRiskRaw: 1, CreatedNS: 123, Version: 1,
		PolicyRef: i.PolicyRef, PolicySHA256: i.PolicySHA256, CustodyRef: i.CustodyRef, CustodyVersion: 2, CustodySHA256: strings.Repeat("b", 64)}
	b := v3RecoveryTestJSON(t, map[string]any{"version": 4, "custodyLane": "BI2X_ONLY", "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "bookSequence": 2, "orders": []wallet.OwnerModeRecoveryBookRowV3{row}})
	bSHA := v3RecoveryTestDigest(b)
	src := v3RecoveryTestJSON(t, map[string]any{"version": 4, "custodyLane": "BI2X_ONLY", "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol,
		"writerId": s.Writer, "writerGeneration": s.Epoch, "sourceSequence": 2, "bookSequence": 2, "bookSha256": bSHA,
		"custody":   []any{map[string]any{"ownerId": row.Account, "custodyRef": row.CustodyRef, "version": row.CustodyVersion, "custodySha256": row.CustodySHA256}},
		"positions": []any{}, "effects": []any{map[string]any{"effectId": p.Reserve.EffectID, "planSha256": planSHA, "receiptSha256": v3RecoveryTestDigest(stored)}},
		"outcomes": []any{map[string]any{"planSha256": planSHA, "outcomeSha256": outSHA}},
		"outbox":   []any{map[string]any{"planSha256": planSHA, "eventSha256": d}}})
	srcSHA := v3RecoveryTestDigest(src)
	currentSourceSeq := int64(2)
	currentSourceSHA := srcSHA
	if stale {
		currentSourceSeq = 3
		currentSourceSHA = strings.Repeat("c", 64)
	}
	readRaw := v3RecoveryTestJSON(t, map[string]any{"version": 4, "custodyLane": "BI2X_ONLY", "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "writerId": s.Writer, "writerGeneration": s.Epoch,
		"planSha256": planSHA, "outcomeSha256": outSHA, "outcomeBytes": base64.StdEncoding.EncodeToString(out),
		"preSourceSequence": 1, "preBookSequence": 1, "preSourceSha256": d, "preBookSha256": d,
		"postSourceSequence": 2, "postBookSequence": 2, "postSourceSha256": srcSHA, "postBookSha256": bSHA,
		"postSourceBytes": base64.StdEncoding.EncodeToString(src), "postBookBytes": base64.StdEncoding.EncodeToString(b),
		"currentSourceSequence": currentSourceSeq, "currentBookSequence": 2, "currentSourceSha256": currentSourceSHA, "currentBookSha256": bSHA})
	s.Checkpoint = "fixture-new-post-checkpoint"
	seed := sha256.Sum256([]byte("isolated synthetic engine recovery fixture only"))
	key := ed25519.NewKeyFromSeed(seed[:])
	pin := wallet.BI2XAtomicRecoveryPinV1{OwnerModeRecoveryPinV3: wallet.OwnerModeRecoveryPinV3{ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch,
		CurrentCheckpointRef: s.Checkpoint, CurrentSourceSequence: currentSourceSeq, CurrentBookSequence: 2, CurrentSourceSHA256: currentSourceSHA, CurrentBookSHA256: bSHA,
		LeaseSHA256: v3RecoveryTestDigest([]byte(token)), RecoverySignerRef: "fixture-recovery", CheckpointSignerRef: "fixture-precheck", CheckpointSignerSHA256: d,
		RecoverySigner: key.Public().(ed25519.PublicKey), ExpiresUnix: now + 40}, OriginalMarkSignerRef: mark.MarkSignerRef, OriginalMarkHostRef: mark.HostRef, OriginalReaderPolicySHA256: mark.ReaderPolicySHA256, OriginalMarkSigner: markKey.Public().(ed25519.PublicKey)}
	manifest := v3RecoveryTestJSON(t, wallet.BI2XAtomicRecoveryManifestV1{Version: 4, CustodyLane: "BI2X_ONLY", SignerRef: pin.RecoverySignerRef, ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol,
		WriterID: s.Writer, WriterGeneration: s.Epoch, CurrentCheckpointRef: s.Checkpoint, OrderID: i.OrderID, PlanSHA256: planSHA, OutcomeSHA256: outSHA,
		ReaderSHA256: v3RecoveryTestDigest(readRaw), PreSourceSequence: 1, PreBookSequence: 1, PreSourceSHA256: d, PreBookSHA256: d,
		PostSourceSequence: 2, PostBookSequence: 2, PostSourceSHA256: srcSHA, PostBookSHA256: bSHA,
		CurrentSourceSequence: currentSourceSeq, CurrentBookSequence: 2, CurrentSourceSHA256: currentSourceSHA, CurrentBookSHA256: bSHA, ObservedUnix: now - 1, ExpiresUnix: now + 30})
	sig := ed25519.Sign(key, append([]byte(wallet.BI2XAtomicRecoveryDomainV1), manifest...))
	reader := &bi2xRecoveryTestReader{raw: readRaw, scope: s, planDigest: planSHA, changeSecond: changeSecond}
	a, e := newStandardBI2XRecoveryAttempt(standardBI2XRecoveryBinding{s, 9, lease, reader}, pin, plan, manifest, sig)
	if e != nil {
		t.Fatal(e)
	}
	return a, reader, out
}
func TestStandardBI2XRecoveryAdoptsOnlyVerifiedCurrentReadback(t *testing.T) {
	ctx := context.Background()
	a, reader, want := bi2xRecoveryTestAttempt(t, false, false)
	got, e := a.restoreCurrent(ctx)
	if e != nil || got == nil {
		t.Fatal("verified current restore", e)
	}
	defer got.Close()
	rows := got.ref.AllOrders()
	if len(rows) != 1 || rows[0].AccountID != "synthetic-owner" || rows[0].Quantity != 5 || rows[0].Filled != 0 || reader.calls != 2 || reader.deadline.IsZero() || time.Until(reader.deadline) > 5*time.Second {
		t.Fatal("actual restored Book readback differs")
	}
	orig, ok := got.OriginalOutcome()
	if !ok || !bytes.Equal(orig, want) {
		t.Fatal("original outcome changed")
	}
	got.signed.ExpiresUnix = time.Now().UTC().Unix()
	if _, ok := got.OriginalOutcome(); ok {
		t.Fatal("expired view exposed original as current verified observation")
	}
	for _, mode := range []string{"historical", "second read changed", "wrong lease", "typed nil reader", "canceled second read"} {
		t.Run(mode, func(t *testing.T) {
			x, reader, want := bi2xRecoveryTestAttempt(t, mode == "historical", mode == "second read changed")
			if mode == "wrong lease" {
				x.pin.LeaseSHA256 = strings.Repeat("d", 64)
			}
			if mode == "typed nil reader" {
				x.binding.reader = (*bi2xRecoveryTestReader)(nil)
			}
			recoveryCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			if mode == "canceled second read" {
				reader.cancelSecond = cancel
			}
			m, e := x.restoreCurrent(recoveryCtx)
			if m != nil || !errors.Is(e, wallet.ErrUnknown) {
				if m != nil {
					m.Close()
				}
				t.Fatal("unproved or stale image adopted", e)
			}
			if mode == "historical" {
				original, e := x.originalReplay(ctx)
				if e != nil || !bytes.Equal(original, want) {
					t.Fatal("original read-only replay unavailable", e)
				}
			}
		})
	}
}
