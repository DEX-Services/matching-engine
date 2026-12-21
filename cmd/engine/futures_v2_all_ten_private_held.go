package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"slices"
	"sync/atomic"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

const allTenHeldRuntimePurpose = "PRIVATE_HELD_EXITS_ONLY"

// This protocol is for an explicitly unbound private exit candidate. A
// separate future normal-start binder needs a live independently verified
// V1 fence and must not infer permission from this bounded staging artifact.
type allTenHeldRuntimePlan struct {
	Version                                             int
	Purpose, Host, Release, Fence, RetirementBundleHash string
	ReleaseEpoch, LegacyGeneration, Expires             int64
	BI2XExit, BI2XSnapshotDigest                        string
	BI2XSequence, BI2XCursor                            int64
	StockExitGateway, StockPairedGateway, BI2XGateway   standardV2PrivateGatewayIdentity
	Lanes                                               []allTenHeldRuntimePin
}

type allTenHeldRuntimePin struct {
	Symbol, Checkpoint, Writer string
	WriterGeneration           int64
}

type allTenHeldRuntimeSeal struct {
	Plan                                     allTenHeldRuntimePlan
	OperatorSignature, CustodyFenceSignature []byte
}

type allTenHeldRuntimeTrust struct {
	PlanSHA, RetirementPinsSHA string
	Operator, CustodyFence     ed25519.PublicKey
}

func allTenHeldRuntimeSignBytes(kind string, p allTenHeldRuntimePlan) []byte {
	payload, _ := json.Marshal(p)
	return append([]byte("BITDX_ALL_TEN_PRIVATE_HELD_RUNTIME_V1/"+kind+"\n"), payload...)
}

func verifyAllTenHeldRuntimePlan(v allTenHeldRuntimeSeal, trust allTenHeldRuntimeTrust, retirementPinsRaw, retirementBundle []byte, now time.Time) error {
	p := v.Plan
	d := standardV2PreflightDigest(allTenHeldRuntimeSignBytes("plan", p))
	r, e := verifyV1RetirementExports(retirementPinsRaw, trust.RetirementPinsSHA, retirementBundle, now)
	var retired retirementPins
	if e != nil || standardV2PreflightDecode(retirementPinsRaw, &retired) != nil || d != trust.PlanSHA ||
		!validOperatorPublicKey(trust.Operator) || !validOperatorPublicKey(trust.CustodyFence) || trust.Operator.Equal(trust.CustodyFence) ||
		p.Version != 1 || p.Purpose != allTenHeldRuntimePurpose || !v2DispatchID.MatchString(p.Host) ||
		p.Release != r.Release || p.ReleaseEpoch != r.ReleaseEpoch || p.LegacyGeneration != r.LegacyGeneration ||
		p.Fence != retired.FenceDigest || p.RetirementBundleHash != standardV2PreflightDigest(retirementBundle) ||
		p.Expires <= now.Unix() || p.Expires > retired.ExpiresUnix || p.Expires-now.Unix() > 120 ||
		(p.BI2XExit != "cancel" && p.BI2XExit != "paired-close") || !validStandardV2Digest(p.BI2XSnapshotDigest) ||
		p.BI2XSequence < 1 || p.BI2XCursor < 0 || len(p.Lanes) != len(r.Contracts) ||
		!ed25519.Verify(trust.Operator, allTenHeldRuntimeSignBytes("operator", p), v.OperatorSignature) ||
		!ed25519.Verify(trust.CustodyFence, allTenHeldRuntimeSignBytes("fence", p), v.CustodyFenceSignature) {
		return errV2ReleaseComposition
	}
	for _, a := range retired.Sources {
		if bytes.Equal(a.PublicKey, trust.Operator) || bytes.Equal(a.PublicKey, trust.CustodyFence) {
			return errV2ReleaseComposition
		}
	}
	peers := []standardV2PrivateGatewayIdentity{p.StockExitGateway, p.StockPairedGateway, p.BI2XGateway}
	for i, a := range peers {
		if !strictlyPrivateIdentity(a.URI) || !validStandardV2Digest(a.PublicKeyDigest) {
			return errV2ReleaseComposition
		}
		for _, b := range peers[:i] {
			if b.URI == a.URI || b.PublicKeyDigest == a.PublicKeyDigest {
				return errV2ReleaseComposition
			}
		}
	}
	for i, lane := range p.Lanes {
		if lane.Symbol != r.Contracts[i] || !v2DispatchID.MatchString(lane.Checkpoint) ||
			!v2DispatchID.MatchString(lane.Writer) || lane.WriterGeneration < 1 {
			return errV2ReleaseComposition
		}
	}
	return nil
}

type allTenBI2XHeldExit struct {
	cancel *wallet.BI2XHeldCancelClient
	close  *wallet.BI2XHeldCloseClient
	pins   standardV2PairedClosePins
}

type allTenPrivateHeldRuntime struct {
	stock     *standardV2CandidateService
	platform  *standardV2PlatformFeed
	private   *http.Server // remains unbound; no startup/listen method
	closeBI2X func()
	closed    atomic.Bool
}

func (r *allTenPrivateHeldRuntime) stop(ctx context.Context) error {
	if r == nil || ctx == nil {
		return errV2ReleaseComposition
	}
	if !r.closed.CompareAndSwap(false, true) {
		return nil
	}
	r.closeBI2X()
	return r.stock.close(ctx)
}

func allTenHolds(reg *matching.Registry) bool {
	if reg == nil || !slices.Equal(reg.HeldFuturesSymbols(), retirementContractCatalog()) {
		return false
	}
	// The platform uses this same exact symbol for Spot. A Futures
	// retirement must never hold or recreate the unrelated Spot book.
	return reg.CheckLegacyBook(standardV2BI2XContract, models.Spot) == nil
}

func allTenHeldExitRouter(p allTenHeldRuntimePlan, ready func(*http.Request) bool, stock, bi2x http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.RawQuery != "" || r.URL.RawPath != "" || r.URL.ForceQuery {
			http.NotFound(w, r)
			return
		}
		var next http.Handler
		var peer standardV2PrivateGatewayIdentity
		switch r.URL.Path {
		case standardV2PrivateHeldCancelPath:
			next, peer = stock, p.StockExitGateway
		case standardV2PrivateHeldClosePath:
			next, peer = stock, p.StockPairedGateway
		case bi2xPrivateHeldCancelPath:
			if p.BI2XExit == "cancel" {
				next, peer = bi2x, p.BI2XGateway
			}
		case bi2xPrivateHeldClosePath:
			if p.BI2XExit == "paired-close" {
				next, peer = bi2x, p.BI2XGateway
			}
		}
		if next == nil {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !peer.matches(r) {
			http.Error(w, "private held gateway identity unavailable", http.StatusForbidden)
			return
		}
		if !ready(r) {
			http.Error(w, "private held release withheld", http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// The normal code has no BI2X opening authority. BI2X cancel and exact close
// cannot share a mutable recovered mirror, so each approved checkpoint grants
// exactly one of these existing concrete, fenced protocols. No listener or
// public dispatch is returned, and no legacy hold is changed here.
func prepareAllTenPrivateHeldRuntime(ctx context.Context, stock *standardV2CandidateService,
	stage *standardV2BI2XHeldStage, platform *standardV2PlatformFeed, publication *wallet.BI2XHeldPublication,
	exit allTenBI2XHeldExit, sealed allTenHeldRuntimeSeal, trust allTenHeldRuntimeTrust, pins, bundle []byte, now time.Time) (*allTenPrivateHeldRuntime, error) {
	p := sealed.Plan
	if ctx == nil || ctx.Err() != nil || verifyAllTenHeldRuntimePlan(sealed, trust, pins, bundle, now) != nil ||
		stock == nil || stock.http == nil || stock.http.TLSConfig == nil || stock.http.Handler == nil ||
		stock.startup == nil || stock.startup.dispatch == nil || stock.startup.dispatch.closed.Load() ||
		stock.hostRef != p.Host || stock.release != p.Release || stock.gateway != p.StockExitGateway || stock.closeGateway != p.StockPairedGateway ||
		!allTenHolds(stock.legacy) || !sameStandardStagedRelease(stock, p.Release) ||
		stage == nil || stage.w == nil || stage.scope.Release != p.Release || stage.releaseEpoch != p.ReleaseEpoch ||
		platform == nil || publication == nil ||
		(p.BI2XExit == "cancel" && (exit.cancel == nil || exit.close != nil)) ||
		(p.BI2XExit == "paired-close" && (exit.close == nil || exit.cancel != nil)) {
		return nil, errV2ReleaseComposition
	}
	serverCerts := stock.http.TLSConfig.Certificates
	if len(serverCerts) != 1 || serverCerts[0].Leaf == nil || len(serverCerts[0].Leaf.URIs) != 1 ||
		serverCerts[0].Leaf.URIs[0].String() == p.BI2XGateway.URI ||
		standardV2PreflightDigest(serverCerts[0].Leaf.RawSubjectPublicKeyInfo) == p.BI2XGateway.PublicKeyDigest ||
		p.BI2XGateway.URI == stage.writerURI {
		return nil, errV2ReleaseComposition
	}
	checked, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	var bi allTenHeldRuntimePin
	for _, pin := range p.Lanes {
		if pin.Symbol == standardV2BI2XContract {
			bi = pin
			continue
		}
		l, ok := stock.startup.dispatch.lanes[pin.Symbol]
		d := stock.startup.delivery[pin.Symbol]
		if !ok || d == nil || d.pins.ReleaseEpoch != p.ReleaseEpoch || l.scope.Checkpoint != pin.Checkpoint ||
			l.scope.Writer != pin.Writer || l.scope.Epoch != pin.WriterGeneration || l.authority.AssertCurrent(checked, l.scope) != nil {
			return nil, errV2ReleaseComposition
		}
	}
	if bi.Checkpoint != stage.scope.Checkpoint || bi.Writer != stage.scope.Writer || bi.WriterGeneration != stage.scope.Epoch {
		return nil, errV2ReleaseComposition
	}
	var mirror *standardV2BI2XHeldRecovered
	var err error
	if p.BI2XExit == "cancel" {
		mirror, err = stage.prepareForExit(checked, stock.legacy, true)
	} else {
		mirror, err = stage.prepareForClose(checked, stock.legacy)
	}
	if err != nil {
		return nil, errV2ReleaseComposition
	}
	adopted := false
	defer func() {
		if !adopted {
			mirror.book.Stop()
		}
	}()
	if mirror.snapshot.Digest != p.BI2XSnapshotDigest || mirror.snapshot.Sequence != p.BI2XSequence ||
		int64(len(mirror.snapshot.Outbox)) != p.BI2XCursor ||
		publication.AssertHeldCaughtUp(checked, mirror.snapshot, p.BI2XCursor) != nil {
		return nil, errV2ReleaseComposition
	}
	if _, err = platform.read(checked); err != nil || checked.Err() != nil || time.Now().Unix() >= p.Expires {
		return nil, errV2ReleaseComposition
	}
	r := &allTenPrivateHeldRuntime{stock: stock, platform: platform}
	var h http.HandlerFunc
	if p.BI2XExit == "cancel" {
		l, err := newBI2XHeldCancelLane(checked, stock.legacy, mirror, exit.cancel, time.Unix(p.Expires, 0))
		if err != nil {
			return nil, errV2ReleaseComposition
		}
		r.closeBI2X = l.close
		h, err = l.handler(p.BI2XGateway)
		if err != nil {
			r.closeBI2X()
			return nil, errV2ReleaseComposition
		}
	} else {
		l, err := newBI2XHeldCloseLane(stock.legacy, mirror, exit.close, exit.pins, false)
		if err != nil {
			return nil, errV2ReleaseComposition
		}
		r.closeBI2X = l.close
		h, err = l.handler(p.BI2XGateway)
		if err != nil {
			r.closeBI2X()
			return nil, errV2ReleaseComposition
		}
	}
	if !stock.bindState.CompareAndSwap(0, 2) {
		r.closeBI2X()
		return nil, errV2ReleaseComposition
	}
	if err := stock.drain(checked); err != nil {
		r.closeBI2X()
		stock.startup.Close()
		return nil, errV2ReleaseComposition
	}
	// Neither an abort nor an error may re-enable the consumed stock
	// listener. Active mutation transport remains unbound in every path.
	wrapped := allTenHeldExitRouter(p, func(req *http.Request) bool {
		return !r.closed.Load() && req.Context().Err() == nil && time.Now().Unix() < p.Expires &&
			!stock.startup.dispatch.closed.Load() && allTenHolds(stock.legacy)
	}, stock.http.Handler, h)
	r.private = &http.Server{Addr: stock.http.Addr, Handler: wrapped, TLSConfig: stock.http.TLSConfig.Clone(),
		ReadHeaderTimeout: stock.http.ReadHeaderTimeout, ReadTimeout: stock.http.ReadTimeout,
		WriteTimeout: stock.http.WriteTimeout, IdleTimeout: stock.http.IdleTimeout, MaxHeaderBytes: stock.http.MaxHeaderBytes, BaseContext: stock.http.BaseContext}
	adopted = true
	return r, nil
}
