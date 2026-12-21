package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
)

func TestBI2XHeldOpeningExactSignedMarkAndRestingOnlyPlan(t *testing.T) {
	now := time.UnixMilli(1800000000200).UTC()
	markKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	intentKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{10}, ed25519.SeedSize))
	markPub, intentPub := markKey.Public().(ed25519.PublicKey), intentKey.Public().(ed25519.PublicKey)
	pins := bi2xHeldOpeningPins{MarkKey: markPub, IntentKey: intentPub, ApprovedMarkKeySHA: standardV2PreflightDigest(markPub),
		ApprovedIntentKeySHA: standardV2PreflightDigest(intentPub), RecoverySignerDigest: strings.Repeat("9", 64)}
	s := wallet.BI2XHeldRecoverySnapshot{Symbol: standardV2BI2XContract, Release: "fixture-held-release", Writer: "fixture-bi2x-writer",
		ReleaseEpoch: 11, WriterGeneration: 15, Sequence: 2, Checkpoint: "fixture-held-checkpoint", Digest: strings.Repeat("8", 64),
		Orders: []wallet.RecoveryOrder{{ID: "fixture-opposite", Account: "old-account", ClientID: "old", Side: "SHORT", PriceRaw: 8 * fixedpoint.Scale}}}
	obs := standardV2PlatformObservation{Price: 7 * fixedpoint.Scale, ObservedAt: now.Add(-200 * time.Millisecond)}
	m := bi2xHeldOpeningMark{Version: 1, Symbol: s.Symbol, Asset: "BI2X", Quote: standardV2BI2XQuote, RedisKey: standardV2BI2XRedisKey, Source: standardV2BI2XSource,
		Release: s.Release, Writer: s.Writer, Checkpoint: s.Checkpoint, SnapshotDigest: s.Digest,
		ReleaseEpoch: s.ReleaseEpoch, WriterGeneration: s.WriterGeneration, CheckpointSequence: s.Sequence,
		ObservedMillis: obs.ObservedAt.UnixMilli(), PriceRaw: int64(obs.Price), ExpiresMillis: now.Add(700 * time.Millisecond).UnixMilli()}
	i := bi2xHeldOpeningIntent{Version: 1, Purpose: bi2xHeldRestingOnly, IntentID: "fixture-exact-owner-intent", Symbol: s.Symbol,
		Mode: "ISOLATED_LIMIT", TimeInForce: "GTC", Release: s.Release, Writer: s.Writer, Checkpoint: s.Checkpoint, SnapshotDigest: s.Digest,
		ReleaseEpoch: s.ReleaseEpoch, WriterGeneration: s.WriterGeneration, CheckpointSequence: s.Sequence, Account: "fixture-bi2x-owner",
		ClientID: "fixture-order", Side: "LONG", PriceRaw: 7 * fixedpoint.Scale, QtyRaw: fixedpoint.Scale, Leverage: 5, ExpiresMillis: m.ExpiresMillis}
	sign := func(m bi2xHeldOpeningMark, i bi2xHeldOpeningIntent) signedBI2XOpeningInputs {
		raw := bi2xOpeningSignBytes("native-mark", m)
		i.MarkDigest = standardV2PreflightDigest(raw)
		return signedBI2XOpeningInputs{Mark: m, MarkSignature: ed25519.Sign(markKey, raw),
			Intent: i, IntentSignature: ed25519.Sign(intentKey, bi2xOpeningSignBytes("resting-intent", i))}
	}
	up := sign(m, i)
	got, e := bi2xExactOpeningInputs(up, pins, s, obs, now)
	if e != nil || !got.Valid() || got.Leverage != 5 || got.MarkDigest != up.Intent.MarkDigest || got.PriceRaw != int64(obs.Price) || got.SnapshotDigest != s.Digest {
		t.Fatal("independently signed exact non-crossing plan refused", e)
	}
	if r, e := prepareBI2XHeldOpeningReadiness(t.Context(), nil, nil, nil, nil, up, pins); r != (bi2xHeldOpeningReady{}) || e == nil {
		t.Fatal("synthetic local signatures acquired real dependencies")
	}
	for _, tc := range []struct {
		name string
		edit func(*bi2xHeldOpeningMark, *bi2xHeldOpeningIntent, *wallet.BI2XHeldRecoverySnapshot, *standardV2PlatformObservation, *bi2xHeldOpeningPins)
	}{
		{"legacy-quote", func(m *bi2xHeldOpeningMark, _ *bi2xHeldOpeningIntent, _ *wallet.BI2XHeldRecoverySnapshot, _ *standardV2PlatformObservation, _ *bi2xHeldOpeningPins) {
			m.Quote = "BIUSDB"
		}},
		{"stablecoin-alias", func(m *bi2xHeldOpeningMark, _ *bi2xHeldOpeningIntent, _ *wallet.BI2XHeldRecoverySnapshot, _ *standardV2PlatformObservation, _ *bi2xHeldOpeningPins) {
			m.Quote = "USDT"
		}},
		{"venue-alias", func(m *bi2xHeldOpeningMark, _ *bi2xHeldOpeningIntent, _ *wallet.BI2XHeldRecoverySnapshot, _ *standardV2PlatformObservation, _ *bi2xHeldOpeningPins) {
			m.Source = "binance"
		}},
		{"wrong-redis-key", func(m *bi2xHeldOpeningMark, _ *bi2xHeldOpeningIntent, _ *wallet.BI2XHeldRecoverySnapshot, _ *standardV2PlatformObservation, _ *bi2xHeldOpeningPins) {
			m.RedisKey = "price:BI2X"
		}},
		{"mark-observation-disagrees", func(_ *bi2xHeldOpeningMark, _ *bi2xHeldOpeningIntent, _ *wallet.BI2XHeldRecoverySnapshot, o *standardV2PlatformObservation, _ *bi2xHeldOpeningPins) {
			o.Price++
		}},
		{"stale-native-mark", func(m *bi2xHeldOpeningMark, _ *bi2xHeldOpeningIntent, _ *wallet.BI2XHeldRecoverySnapshot, o *standardV2PlatformObservation, _ *bi2xHeldOpeningPins) {
			o.ObservedAt = now.Add(-5 * time.Second)
			m.ObservedMillis = o.ObservedAt.UnixMilli()
		}},
		{"foreign-wallet-generation", func(_ *bi2xHeldOpeningMark, _ *bi2xHeldOpeningIntent, s *wallet.BI2XHeldRecoverySnapshot, _ *standardV2PlatformObservation, _ *bi2xHeldOpeningPins) {
			s.WriterGeneration++
		}},
		{"foreign-native-digest", func(_ *bi2xHeldOpeningMark, _ *bi2xHeldOpeningIntent, s *wallet.BI2XHeldRecoverySnapshot, _ *standardV2PlatformObservation, _ *bi2xHeldOpeningPins) {
			s.Digest = strings.Repeat("a", 64)
		}},
		{"wrong-signer-pin", func(_ *bi2xHeldOpeningMark, _ *bi2xHeldOpeningIntent, _ *wallet.BI2XHeldRecoverySnapshot, _ *standardV2PlatformObservation, p *bi2xHeldOpeningPins) {
			p.ApprovedMarkKeySHA = strings.Repeat("1", 64)
		}},
		{"reused-recovery-key", func(_ *bi2xHeldOpeningMark, _ *bi2xHeldOpeningIntent, _ *wallet.BI2XHeldRecoverySnapshot, _ *standardV2PlatformObservation, p *bi2xHeldOpeningPins) {
			p.RecoverySignerDigest = p.ApprovedIntentKeySHA
		}},
		{"cross-margin", func(_ *bi2xHeldOpeningMark, i *bi2xHeldOpeningIntent, _ *wallet.BI2XHeldRecoverySnapshot, _ *standardV2PlatformObservation, _ *bi2xHeldOpeningPins) {
			i.Mode = "CROSS_LIMIT"
		}},
		{"market", func(_ *bi2xHeldOpeningMark, i *bi2xHeldOpeningIntent, _ *wallet.BI2XHeldRecoverySnapshot, _ *standardV2PlatformObservation, _ *bi2xHeldOpeningPins) {
			i.Mode = "MARKET"
		}},
		{"input-leverage-outside-approved", func(_ *bi2xHeldOpeningMark, i *bi2xHeldOpeningIntent, _ *wallet.BI2XHeldRecoverySnapshot, _ *standardV2PlatformObservation, _ *bi2xHeldOpeningPins) {
			i.Leverage = 51
		}},
		{"crosses-at-equality", func(_ *bi2xHeldOpeningMark, i *bi2xHeldOpeningIntent, _ *wallet.BI2XHeldRecoverySnapshot, _ *standardV2PlatformObservation, _ *bi2xHeldOpeningPins) {
			i.PriceRaw = 8 * fixedpoint.Scale
		}},
		{"crosses-trade", func(_ *bi2xHeldOpeningMark, i *bi2xHeldOpeningIntent, _ *wallet.BI2XHeldRecoverySnapshot, _ *standardV2PlatformObservation, _ *bi2xHeldOpeningPins) {
			i.PriceRaw = 9 * fixedpoint.Scale
		}},
		{"expired-consent", func(_ *bi2xHeldOpeningMark, i *bi2xHeldOpeningIntent, _ *wallet.BI2XHeldRecoverySnapshot, _ *standardV2PlatformObservation, _ *bi2xHeldOpeningPins) {
			i.ExpiresMillis = now.UnixMilli()
		}},
		{"already-owned-order", func(_ *bi2xHeldOpeningMark, i *bi2xHeldOpeningIntent, s *wallet.BI2XHeldRecoverySnapshot, _ *standardV2PlatformObservation, _ *bi2xHeldOpeningPins) {
			s.Orders = append(s.Orders, wallet.RecoveryOrder{Account: i.Account, ClientID: i.ClientID, Side: "LONG", PriceRaw: 7 * fixedpoint.Scale})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, i, s, o, p := m, i, s, obs, pins
			tc.edit(&m, &i, &s, &o, &p)
			if _, e := bi2xExactOpeningInputs(sign(m, i), p, s, o, now); e == nil {
				t.Fatal("incorrect signed BI2X resting plan accepted")
			}
		})
	}
	up.MarkSignature[1] ^= 1
	if _, e := bi2xExactOpeningInputs(up, pins, s, obs, now); e == nil {
		t.Fatal("invalid native mark signature accepted")
	}
}

func TestBI2XHeldOpeningSameStageCannotClaimExitConcurrently(t *testing.T) {
	h, e := matching.NewHeldFuturesContracts(nil)
	if e != nil {
		t.Fatal(e)
	}
	r := matching.NewRegistryWithHeldFutures(nil, nil, nil, nil, h.WithBI2XReadOnlyHold())
	t.Cleanup(r.StopAll)
	s := futuresV2Scope{Symbol: standardV2BI2XContract, Release: "fixture-held-release", Checkpoint: "fixture-held-checkpoint", Writer: "fixture-writer", Epoch: 15}
	stage := &standardV2BI2XHeldStage{scope: s, releaseEpoch: 11}
	load := func(context.Context) (wallet.BI2XHeldRecoverySnapshot, error) {
		return wallet.BI2XHeldRecoverySnapshot{Symbol: s.Symbol, Release: s.Release, Checkpoint: s.Checkpoint, Writer: s.Writer,
			WriterGeneration: s.Epoch, ReleaseEpoch: 11, Sequence: 1, Digest: strings.Repeat("6", 64), Orders: []wallet.RecoveryOrder{}}, nil
	}
	a, e := stage.prepareExact(t.Context(), r, load)
	if e != nil {
		t.Fatal(e)
	}
	b, e := stage.prepareExact(t.Context(), r, load)
	if e != nil {
		a.book.Stop()
		t.Fatal(e)
	}
	defer a.book.Stop()
	defer b.book.Stop()
	var successes atomic.Int64
	var wg sync.WaitGroup
	for _, mirror := range []*standardV2BI2XHeldRecovered{a, b} {
		wg.Go(func() {
			if mirror.claimMutation() {
				successes.Add(1)
			}
		})
	}
	wg.Wait()
	if successes.Load() != 1 || a.claimMutation() || b.claimMutation() {
		t.Fatal("two projections acquired same opening/exit mutation scope")
	}
}
