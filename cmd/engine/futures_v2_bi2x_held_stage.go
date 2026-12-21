package main

import (
	"context"
	"errors"
	"sync/atomic"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

type standardV2OperatorBI2XHeld struct {
	Version                                     int
	HostRef, Release                            string
	Symbol, Asset, MarkKey, MarkSource          string
	HeldOnly                                    bool
	Wallet                                      standardV2OperatorTLS
	ServerSPKI, Writer, LeaseToken, LeaseSHA256 string
	WriterGeneration                            int64
	Recovery                                    wallet.RecoveryExpectation
}

func (standardV2OperatorBI2XHeld) String() string {
	return "protected BI2X shared-wallet recovery staging"
}
func (p standardV2OperatorBI2XHeld) GoString() string { return p.String() }

type standardV2BI2XHeldStage struct {
	w                    *wallet.BI2XHeldRecoveryClient
	scope                futuresV2Scope
	releaseEpoch         int64
	writerURI            string
	recoverySignerDigest string
	mutation             atomic.Bool // shared by every projection from this protected checkpoint stage
}

type standardV2BI2XHeldRecovered struct {
	book     *matching.Engine                // never installed in either router/registry
	snapshot wallet.BI2XHeldRecoverySnapshot // native positions/effects/outbox; read-only, no publish provenance
	mutation *atomic.Bool                    // protected checkpoint stage, not a per-projection capability
}

func (r *standardV2BI2XHeldRecovered) claimMutation() bool {
	return r != nil && r.mutation != nil && r.mutation.CompareAndSwap(false, true)
}

func newStandardV2BI2XHeldStage(w standardV2OperatorBI2XHeld, h standardV2OperatorHold) (*standardV2BI2XHeldStage, error) {
	if w.Version != 1 || !w.HeldOnly || w.HostRef != h.HostRef || w.Release != h.Release ||
		w.Symbol != standardV2BI2XContract || w.Asset != standardV2BI2XQuote || w.MarkKey != standardV2BI2XRedisKey ||
		w.MarkSource != standardV2BI2XSource || w.Recovery.ReleaseRef != h.Release {
		return nil, errV2OperatorProvision
	}
	peer := w.Wallet
	client, e := wallet.NewBI2XHeldRecoveryClient(wallet.Config{Origin: peer.Origin, ServerName: peer.ServerName, WalletURI: peer.AuthorityURI,
		WriterURI: peer.ClientURI, Symbol: w.Symbol, Writer: w.Writer, ServerCAPEM: peer.AuthorityCAPEM, WriterCertPEM: peer.ClientCertPEM,
		WriterKeyPEM: peer.ClientKeyPEM}, w.ServerSPKI, w.WriterGeneration, w.LeaseToken, w.LeaseSHA256, w.Recovery)
	if e != nil {
		return nil, errV2OperatorProvision
	}
	return &standardV2BI2XHeldStage{w: client, scope: futuresV2Scope{Symbol: w.Symbol, Release: w.Release, Writer: w.Writer,
		Checkpoint: w.Recovery.CheckpointRef, Epoch: w.WriterGeneration}, releaseEpoch: w.Recovery.ReleaseEpoch, writerURI: peer.ClientURI, recoverySignerDigest: standardV2PreflightDigest(w.Recovery.Signer)}, nil
}
func (s *standardV2BI2XHeldStage) close() {
	if s != nil {
		s.w.Close()
	}
}

type standardV2BI2XHeldNoSettle struct{}

func (standardV2BI2XHeldNoSettle) Settle(*models.Trade) error { return errV2LaneAuthority }

func (s *standardV2BI2XHeldStage) prepare(ctx context.Context, legacy *matching.Registry) (*standardV2BI2XHeldRecovered, error) {
	if s == nil {
		return nil, errV2LaneAuthority
	}
	return s.prepareExact(ctx, legacy, s.w.Read)
}

func (s *standardV2BI2XHeldStage) prepareForExit(ctx context.Context, legacy *matching.Registry, cancelled bool) (*standardV2BI2XHeldRecovered, error) {
	if s == nil {
		return nil, errV2LaneAuthority
	}
	if cancelled {
		return s.prepareExact(ctx, legacy, s.w.ReadForCancel)
	}
	return s.prepareExact(ctx, legacy, s.w.Read)
}

func (s *standardV2BI2XHeldStage) prepareForClose(ctx context.Context, legacy *matching.Registry) (*standardV2BI2XHeldRecovered, error) {
	if s == nil {
		return nil, errV2LaneAuthority
	}
	return s.prepareExact(ctx, legacy, s.w.ReadForClose)
}

func (s *standardV2BI2XHeldStage) prepareExact(ctx context.Context, legacy *matching.Registry, read func(context.Context) (wallet.BI2XHeldRecoverySnapshot, error)) (*standardV2BI2XHeldRecovered, error) {
	if s == nil || legacy == nil || s.scope.Symbol != standardV2BI2XContract ||
		!errors.Is(legacy.CheckLegacyBook(s.scope.Symbol, models.Futures), matching.ErrFuturesBookHeld) {
		return nil, errV2LaneAuthority
	}
	snap, e := read(ctx)
	if e != nil {
		return nil, errV2LaneAuthority
	}
	projected, e := standardV2OwnedRecoveryProjection(s.scope, wallet.RecoverySnapshot{Symbol: snap.Symbol, ReleaseRef: snap.Release,
		ReleaseEpoch: snap.ReleaseEpoch, CheckpointRef: snap.Checkpoint, Writer: snap.Writer, WriterGeneration: snap.WriterGeneration, Sequence: snap.Sequence,
		SnapshotSHA256: snap.Digest, Orders: snap.Orders})
	if e != nil {
		return nil, errV2LaneAuthority
	}
	orders := make([]*models.Order, 0, len(projected.Orders))
	for _, row := range projected.Orders {
		orders = append(orders, row.mirror())
	}
	mirror := matching.NewEngine(s.scope.Symbol, models.Futures, standardV2MirrorEvents{}, standardV2BI2XHeldNoSettle{}, nil, 0)
	if e = mirror.Restore(orders); e != nil || len(mirror.AllOrders()) != len(orders) {
		mirror.Stop()
		return nil, errV2LaneAuthority
	}
	return &standardV2BI2XHeldRecovered{book: mirror, snapshot: snap, mutation: &s.mutation}, nil
}
