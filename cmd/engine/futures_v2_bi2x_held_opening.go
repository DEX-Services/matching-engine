package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

const bi2xHeldRestingOnly = "BI2X_HELD_RESTING_PREPARE_ONLY"

type bi2xHeldOpeningMark struct {
	Version                                            int
	Symbol, Asset, Quote, RedisKey, Source             string
	Release, Writer, Checkpoint, SnapshotDigest        string
	ReleaseEpoch, WriterGeneration, CheckpointSequence int64
	PriceRaw, ObservedMillis, ExpiresMillis            int64
}

type bi2xHeldOpeningIntent struct {
	Version                                            int
	Purpose, IntentID, Symbol, Mode, TimeInForce       string
	Release, Writer, Checkpoint, SnapshotDigest        string
	Account, ClientID, Side, MarkDigest                string
	ReleaseEpoch, WriterGeneration, CheckpointSequence int64
	PriceRaw, QtyRaw, Leverage, ExpiresMillis          int64
}

type signedBI2XOpeningInputs struct {
	Mark            bi2xHeldOpeningMark
	MarkSignature   []byte
	Intent          bi2xHeldOpeningIntent
	IntentSignature []byte
}

type bi2xHeldOpeningPins struct {
	MarkKey, IntentKey                       ed25519.PublicKey
	ApprovedMarkKeySHA, ApprovedIntentKeySHA string
	RecoverySignerDigest                     string
}

func bi2xOpeningSignBytes(kind string, obj any) []byte {
	b, _ := json.Marshal(obj)
	return append([]byte("BITDX_FUTURES_V2_BI2X_HELD_OPENING_V1/"+kind+"\n"), b...)
}

func bi2xExactOpeningInputs(in signedBI2XOpeningInputs, p bi2xHeldOpeningPins, s wallet.BI2XHeldRecoverySnapshot, observed standardV2PlatformObservation, now time.Time) (wallet.BI2XHeldOpeningEvidenceRequest, error) {
	var z wallet.BI2XHeldOpeningEvidenceRequest
	m, i := in.Mark, in.Intent
	if now.IsZero() || !validOperatorPublicKey(p.MarkKey) || !validOperatorPublicKey(p.IntentKey) || p.MarkKey.Equal(p.IntentKey) ||
		!validStandardV2Digest(p.RecoverySignerDigest) || p.ApprovedMarkKeySHA != standardV2PreflightDigest(p.MarkKey) ||
		p.ApprovedIntentKeySHA != standardV2PreflightDigest(p.IntentKey) ||
		p.ApprovedMarkKeySHA == p.RecoverySignerDigest || p.ApprovedIntentKeySHA == p.RecoverySignerDigest ||
		s.Symbol != standardV2BI2XContract || !v2DispatchID.MatchString(s.Writer) || s.Orders == nil ||
		m.Version != 1 || m.Symbol != s.Symbol || m.Asset != "BI2X" || m.Quote != standardV2BI2XQuote ||
		m.RedisKey != standardV2BI2XRedisKey || m.Source != standardV2BI2XSource ||
		m.Release != s.Release || m.Writer != s.Writer || m.Checkpoint != s.Checkpoint || m.SnapshotDigest != s.Digest ||
		m.ReleaseEpoch != s.ReleaseEpoch || m.WriterGeneration != s.WriterGeneration || m.CheckpointSequence != s.Sequence ||
		m.PriceRaw <= 0 || m.PriceRaw != int64(observed.Price) || observed.ObservedAt.IsZero() ||
		m.ObservedMillis != observed.ObservedAt.UnixMilli() || m.ObservedMillis <= 0 || m.ObservedMillis > now.UnixMilli() ||
		m.ExpiresMillis <= now.UnixMilli() || m.ExpiresMillis-m.ObservedMillis > standardV2BI2XMarkAge.Milliseconds() ||
		!ed25519.Verify(p.MarkKey, bi2xOpeningSignBytes("native-mark", m), in.MarkSignature) {
		return z, errV2LaneAuthority
	}
	markDigest := standardV2PreflightDigest(bi2xOpeningSignBytes("native-mark", m))
	if i.Version != 1 || i.Purpose != bi2xHeldRestingOnly || i.Symbol != s.Symbol || i.Mode != "ISOLATED_LIMIT" || i.TimeInForce != "GTC" ||
		i.Release != s.Release || i.Writer != s.Writer || i.Checkpoint != s.Checkpoint || i.SnapshotDigest != s.Digest ||
		i.ReleaseEpoch != s.ReleaseEpoch || i.WriterGeneration != s.WriterGeneration || i.CheckpointSequence != s.Sequence ||
		i.MarkDigest != markDigest || i.ExpiresMillis <= now.UnixMilli() || i.ExpiresMillis > m.ExpiresMillis ||
		!v2DispatchID.MatchString(i.Account) || !clientOrderIDPattern.MatchString(i.ClientID) ||
		!ed25519.Verify(p.IntentKey, bi2xOpeningSignBytes("resting-intent", i), in.IntentSignature) {
		return z, errV2LaneAuthority
	}
	id := standardV2OrderID(futuresV2Scope{Symbol: s.Symbol, Release: s.Release}, futuresV2Request{Account: i.Account, ClientID: i.ClientID})
	r := wallet.BI2XHeldOpeningEvidenceRequest{Symbol: s.Symbol, ReleaseRef: s.Release, ReleaseEpoch: s.ReleaseEpoch,
		WriterGeneration: s.WriterGeneration, CheckpointRef: s.Checkpoint, CheckpointSequence: s.Sequence, SnapshotDigest: s.Digest,
		Account: i.Account, ClientID: i.ClientID, OrderID: id, IntentID: i.IntentID, Side: i.Side,
		PriceRaw: i.PriceRaw, QtyRaw: i.QtyRaw, Leverage: i.Leverage, MarkDigest: markDigest}
	r.CandidateDigest = r.Digest()
	if !r.Valid() {
		return z, errV2LaneAuthority
	}
	// The matcher never calls legacy Book.Submit. Reject any crossed,
	// equal-price, existing own-ID or self-cross candidate. The snapshot
	// may only be used for this one explicitly approved inspection and
	// is never itself wallet collateral or a placement.
	for _, old := range s.Orders {
		if old.ID == id || (old.Account == i.Account && old.ClientID == i.ClientID) ||
			old.PriceRaw <= 0 || (old.Side != "LONG" && old.Side != "SHORT") ||
			(i.Side == "LONG" && old.Side == "SHORT" && i.PriceRaw >= old.PriceRaw) ||
			(i.Side == "SHORT" && old.Side == "LONG" && i.PriceRaw <= old.PriceRaw) {
			return z, errV2LaneAuthority
		}
	}
	return r, nil
}

// This is not a route, an admission method, or a Book. It may only be returned
// after reading the scoped native authority's positive readiness. It carries
// an original exact candidate for diagnostics, never a user-visible order.
type bi2xHeldOpeningReady struct {
	request wallet.BI2XHeldOpeningEvidenceRequest
	expires time.Time
}

func prepareBI2XHeldOpeningReadiness(ctx context.Context, reg *matching.Registry, stage *standardV2BI2XHeldStage, price *standardV2PlatformFeed,
	client *wallet.BI2XHeldOpeningEvidenceClient, in signedBI2XOpeningInputs, p bi2xHeldOpeningPins) (bi2xHeldOpeningReady, error) {
	var z bi2xHeldOpeningReady
	if ctx == nil || ctx.Err() != nil || reg == nil || stage == nil || stage.w == nil || price == nil ||
		stage.recoverySignerDigest != p.RecoverySignerDigest ||
		!errors.Is(reg.CheckLegacyBook(standardV2BI2XContract, models.Futures), matching.ErrFuturesBookHeld) ||
		!client.Matches(stage.scope.Release, stage.scope.Writer, stage.releaseEpoch, stage.scope.Epoch, stage.writerURI) {
		return z, errV2LaneAuthority
	}
	expires := time.UnixMilli(in.Intent.ExpiresMillis)
	checked, cancel := context.WithDeadline(ctx, expires)
	defer cancel()
	mirror, e := stage.prepare(checked, reg)
	if e != nil {
		return z, errV2LaneAuthority
	}
	defer mirror.book.Stop()
	observed, e := price.read(checked)
	if e != nil {
		return z, errV2LaneAuthority
	}
	r, e := bi2xExactOpeningInputs(in, p, mirror.snapshot, observed, time.Now().UTC())
	if e != nil || checked.Err() != nil {
		return z, errV2LaneAuthority
	}
	got, e := client.Inspect(checked, r)
	if e != nil || got.State != "ready" || checked.Err() != nil || !time.Now().UTC().Before(expires) ||
		!errors.Is(reg.CheckLegacyBook(standardV2BI2XContract, models.Futures), matching.ErrFuturesBookHeld) || !mirror.claimMutation() {
		return z, errV2LaneAuthority
	}
	// Claim conservatively consumes this snapshot for any later mutable
	// rollout. A separately approved fresh staged checkpoint is needed
	// for another action, not another projection of the same old stage.
	return bi2xHeldOpeningReady{request: r, expires: expires}, nil
}
