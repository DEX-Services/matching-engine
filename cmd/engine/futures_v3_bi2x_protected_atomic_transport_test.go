//go:build linux || darwin

package main

import (
	"bytes"
	"crypto/ed25519"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"strings"
	"testing"
	"time"
)

func TestBI2XProtectedOpeningMirrorAndOneMarkClaim(t *testing.T) {
	a, _, _ := bi2xRecoveryTestAttempt(t, false, false)
	m, e := a.restoreCurrent(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	s := a.binding.scope
	h := m.signed
	now := time.Now().UTC()
	d := strings.Repeat("a", 64)
	key := ed25519.NewKeyFromSeed([]byte(strings.Repeat("m", 32)))
	i := wallet.OwnerModeIntentV3{Version: 4, Symbol: s.Symbol, ReleaseRef: s.Release, ReleaseEpoch: h.ReleaseEpoch, OwnerID: "native-other-owner", ClientID: "native-other-client", IntentRef: "fixture-intent", PolicyRef: "fixture-policy", PolicySHA256: d, CustodyRef: "fixture-other-custody", CustodyVersion: 1, CustodySHA256: d, Side: "SHORT", OrderType: "LIMIT", TimeInForce: "GTC", MarginMode: "ISOLATED", QtyRaw: 1, Leverage: 10, LimitPriceRaw: 101, MaxPriceRaw: 101, NotBeforeUnix: now.Add(-time.Second).Unix(), ExpiresUnix: now.Add(4 * time.Second).Unix()}
	i.OrderID = wallet.OwnerModeOrderIDV3(i.Symbol, i.ReleaseRef, i.OwnerID, i.ClientID)
	makeMarked := func(intent wallet.OwnerModeIntentV3, best int64, refused bool) wallet.BI2XAtomicPlanV1 {
		t.Helper()
		dig, e := wallet.BI2XAtomicIntentDigestV1(intent)
		if e != nil {
			t.Fatal(e)
		}
		p := wallet.OwnerModePlanV3{Version: 4, PlanRef: "fixture-plan", Intent: intent, IntentSHA256: dig, ApprovalRef: "fixture-approval", ApprovalSHA256: d, WriterID: s.Writer, WriterGeneration: s.Epoch, CheckpointRef: s.Checkpoint, CheckpointSequence: h.CurrentSourceSequence, BookSequence: h.CurrentBookSequence, SourceHeadSHA256: h.CurrentSourceSHA256, BookHeadSHA256: h.CurrentBookSHA256, ObservedUnix: now.Unix(), ExpiresUnix: now.Add(3 * time.Second).Unix(), BestOpposingPriceRaw: best, Reserve: &wallet.OwnerModeEffectV3{EffectID: "fixture-reserve", CommandSHA256: d}, Fills: []wallet.OwnerModeFillV3{}}
		if refused {
			p.Reserve = nil
			p.RefusalReason = "POST_ONLY_CROSS"
		}
		mark := wallet.BI2XAtomicNativeMarkV1{Version: 1, CustodyLane: wallet.BI2XAtomicCustodyLaneV1, Symbol: s.Symbol, Asset: "BI2X", Quote: "BI2XUSD", RedisKey: "v2mark:BI2X", Source: "bitdxfeed:BI2X", HostRef: "fixture-host", ReleaseRef: s.Release, ReleaseEpoch: h.ReleaseEpoch, WriterID: s.Writer, WriterGeneration: s.Epoch, CheckpointRef: s.Checkpoint, SourceSequence: h.CurrentSourceSequence, BookSequence: h.CurrentBookSequence, SourceHeadSHA256: h.CurrentSourceSHA256, BookHeadSHA256: h.CurrentBookSHA256, PriceRaw: 100, OriginalTimestampMillis: now.Add(-100 * time.Millisecond).UnixMilli(), ReadAtMillis: now.Add(-50 * time.Millisecond).UnixMilli(), ExpiresMillis: now.Add(3 * time.Second).UnixMilli(), RawFrameSHA256: d, ReaderPolicySHA256: d, ReaderLeaseGeneration: 1, ReaderLeaseStartMillis: now.Add(-time.Second).UnixMilli(), ReaderLeaseEndMillis: now.Add(10 * time.Second).UnixMilli(), MarkSignerRef: "fixture-mark"}
		raw, e := wallet.BI2XAtomicMarkSignBytesV1(mark)
		if e != nil {
			t.Fatal(e)
		}
		return wallet.BI2XAtomicPlanV1{Version: 1, CustodyLane: wallet.BI2XAtomicCustodyLaneV1, Plan: p, Mark: mark, MarkSHA256: standardV2PreflightDigest(raw), MarkSignature: ed25519.Sign(key, raw)}
	}
	marked := makeMarked(i, 100, false)
	if e := checkBI2XAtomicOpeningMirror(m.ref, s, h.ReleaseEpoch, marked, now.Unix()); e != nil {
		t.Fatal("actual noncrossing singleton mirror", e)
	}
	wrong := makeMarked(i, 99, false)
	if e := checkBI2XAtomicOpeningMirror(m.ref, s, h.ReleaseEpoch, wrong, now.Unix()); e == nil {
		t.Fatal("wrong best opposing price admitted")
	}
	i.PostOnly = true
	i.LimitPriceRaw = 100
	i.MaxPriceRaw = 100
	cross := makeMarked(i, 100, true)
	if e := checkBI2XAtomicOpeningMirror(m.ref, s, h.ReleaseEpoch, cross, now.Unix()); e != nil {
		t.Fatal("exact post-only refusal", e)
	}
	// Synthetic mark proof unit only. The separate actual-reader test proves
	// provenance; this is only the one-use lock and immutable raw byte claim.
	x := marked.Mark
	obs := &standardBI2XAtomicObservation{pin: standardBI2XAtomicObservationPin{HostRef: x.HostRef, ReleaseRef: x.ReleaseRef, ReaderPolicySHA256: x.ReaderPolicySHA256, MarkSignerRef: x.MarkSignerRef, MarkSigner: key.Public().(ed25519.PublicKey)}, observation: wallet.BI2XStandingObservationV1{HostRef: x.HostRef, ReleaseRef: x.ReleaseRef, ReaderPolicySHA256: x.ReaderPolicySHA256, ReaderLeaseGeneration: x.ReaderLeaseGeneration, ReaderLeaseStartMillis: x.ReaderLeaseStartMillis, ReaderLeaseEndMillis: x.ReaderLeaseEndMillis, PriceRaw: x.PriceRaw, SourceTimestampMillis: x.OriginalTimestampMillis, ReadAtMillis: x.ReadAtMillis, RawFrameSHA256: x.RawFrameSHA256}, readerLease: []byte("synthetic-original-envelope")}
	verify := func(raw []byte, sample wallet.BI2XStandingObservationV1) error {
		if !bytes.Equal(raw, obs.readerLease) || sample != obs.observation {
			return errV2LaneAuthority
		}
		return nil
	}
	raw, sample, e := obs.claimMarkedPlan(t.Context(), marked, verify)
	if e != nil || !bytes.Equal(raw, obs.readerLease) || sample != obs.observation {
		t.Fatal("one mark claim", e)
	}
	raw[0] ^= 1
	if bytes.Equal(raw, obs.readerLease) {
		t.Fatal("mutable original lease")
	}
	if raw, _, e := obs.claimMarkedPlan(t.Context(), marked, verify); raw != nil || e == nil {
		t.Fatal("second mark claim permitted")
	}
}
