package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"sync"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

const bi2xPrivateHeldClosePath = "/internal/v2/futures/bi2x/held/close-pair"

type bi2xHeldCloseLane struct {
	mu                            sync.Mutex
	legacy                        *matching.Registry
	mirror                        *standardV2BI2XHeldRecovered // nil only for explicit replay-only construction
	w                             *wallet.BI2XHeldCloseClient
	pins                          standardV2PairedClosePins
	replayOnly, attempted, closed bool
}

// This is separate from the standard prepared startup and deliberately
// unmounted in main. A successful close never enables trading/publication.
func newBI2XHeldCloseLane(legacy *matching.Registry, r *standardV2BI2XHeldRecovered, w *wallet.BI2XHeldCloseClient, p standardV2PairedClosePins, replayOnly bool) (*bi2xHeldCloseLane, error) {
	if legacy == nil || p.Scope.Symbol != standardV2BI2XContract || !validOperatorPublicKey(p.Key) ||
		!v2DispatchID.MatchString(p.ApprovalRef) || !v2DispatchID.MatchString(p.FeePolicyRef) ||
		!w.Matches(p.Scope.Release, p.Scope.Writer, p.ReleaseEpoch, p.Scope.Epoch) ||
		!errors.Is(legacy.CheckLegacyBook(standardV2BI2XContract, models.Futures), matching.ErrFuturesBookHeld) {
		return nil, errV2LaneAuthority
	}
	if replayOnly {
		if r != nil {
			return nil, errV2LaneAuthority
		}
	} else {
		if r == nil || r.book == nil || r.snapshot.Symbol != p.Scope.Symbol || r.snapshot.Release != p.Scope.Release ||
			r.snapshot.ReleaseEpoch != p.ReleaseEpoch || r.snapshot.Checkpoint != p.Scope.Checkpoint ||
			r.snapshot.Writer != p.Scope.Writer || r.snapshot.WriterGeneration != p.Scope.Epoch ||
			len(r.book.AllOrders()) != 0 || !r.claimedExit.CompareAndSwap(false, true) {
			return nil, errV2LaneAuthority
		}
	}
	p.Key = append(ed25519.PublicKey(nil), p.Key...)
	return &bi2xHeldCloseLane{legacy: legacy, mirror: r, w: w, pins: p, replayOnly: replayOnly}, nil
}
func (l *bi2xHeldCloseLane) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed {
		l.closed = true
		l.w.Close()
		if l.mirror != nil {
			l.mirror.book.Stop()
		}
	}
}
func (l *bi2xHeldCloseLane) verify(v standardV2SignedPairedClose) bool {
	return verifyExactHeldPairedApproval(l.pins, v, time.Now().UTC(), v.Approval.Pair.Scope.Symbol == standardV2BI2XContract &&
		v.Approval.Pair.validExact(l.pins.Scope)) == nil
}

type bi2xExactCloseAuthority struct {
	lane          *bi2xHeldCloseLane
	approved      standardV2SignedPairedClose
	approvalBytes []byte
}

func (a bi2xExactCloseAuthority) AssertCurrent(ctx context.Context, s futuresV2Scope) error {
	if ctx == nil || ctx.Err() != nil || a.lane.closed || s != a.lane.pins.Scope || !a.lane.verify(a.approved) ||
		!errors.Is(a.lane.legacy.CheckLegacyBook(s.Symbol, models.Futures), matching.ErrFuturesBookHeld) {
		return errV2LaneAuthority
	}
	// Canonical private Prepare/Execute/Confirm each independently fence
	// with current database writer, checkpoint and consent; this local
	// guard doesn't purport to substitute for any of those checks.
	return nil
}
func (a bi2xExactCloseAuthority) PreparePairedClose(ctx context.Context, c standardV2PairedCloseCandidate, d string) (standardV2PreparedExecution, error) {
	var z standardV2PreparedExecution
	if a.lane.replayOnly || c.Pair != a.approved.Approval.Pair || a.AssertCurrent(ctx, c.Pair.Scope) != nil ||
		standardV2Hash(c) != d {
		return z, errV2LaneAuthority
	}
	body, _ := json.Marshal(c)
	out, e := a.lane.w.Prepare(ctx, wallet.PairedCloseProof{Candidate: body, CandidateDigest: d, Approval: a.approvalBytes, ApprovalSignature: a.approved.Signature})
	if e != nil {
		return z, e
	}
	if out.EffectID != c.Pair.effectID() || out.TradeID != c.TradeID {
		return z, wallet.ErrUnknown
	}
	return standardV2PreparedExecution{Fence: c.Pair.Scope, CandidateDigest: d, EffectID: out.EffectID, EvidenceID: out.EvidenceID}, nil
}
func (a bi2xExactCloseAuthority) read(ctx context.Context) (wallet.PairedCloseCommit, error) {
	var z wallet.PairedCloseCommit
	p := a.approved.Approval.Pair
	if a.AssertCurrent(ctx, p.Scope) != nil {
		return z, errV2LaneAuthority
	}
	out, e := a.lane.w.Confirm(ctx, wallet.PairedCloseLookup{Symbol: p.Scope.Symbol, EffectID: p.effectID(), Approval: a.approvalBytes, ApprovalSignature: a.approved.Signature})
	if e != nil {
		return z, e
	}
	if out.State == "committed" {
		px := p.Short.LimitRaw
		if p.LongMaker {
			px = p.Long.LimitRaw
		}
		if out.PriceRaw != px || out.QtyRaw != p.QtyRaw {
			return z, wallet.ErrUnknown
		}
	}
	return out, nil
}
func (a bi2xExactCloseAuthority) ConfirmPairedClose(ctx context.Context, s futuresV2Scope, id string) (standardV2CommittedExecution, error) {
	var z standardV2CommittedExecution
	out, e := a.read(ctx)
	if e != nil || s != a.lane.pins.Scope || out.EffectID != id || out.State != "committed" || out.WriterGeneration != s.Epoch {
		return z, wallet.ErrUnknown
	}
	return standardV2CommittedExecution{Fence: s, CandidateDigest: out.CandidateDigest, EffectID: out.EffectID, EvidenceID: out.EvidenceID, TradeID: out.TradeID}, nil
}
func (a bi2xExactCloseAuthority) execute(ctx context.Context, c wallet.Command) (wallet.Receipt, error) {
	p := a.approved.Approval.Pair
	if a.lane.replayOnly || c.EffectID != p.effectID() || c.Symbol != p.Scope.Symbol || a.AssertCurrent(ctx, p.Scope) != nil {
		return wallet.Receipt{}, errV2LaneAuthority
	}
	return a.lane.w.Execute(ctx, c)
}
func (l *bi2xHeldCloseLane) matchesRecoveredFullLots(p standardV2ClosePair) bool {
	if l.mirror == nil || l.mirror.book.IsHalted() || len(l.mirror.book.AllOrders()) != 0 {
		return false
	}
	var long, short bool
	for _, v := range l.mirror.snapshot.Positions {
		if v.ID == p.Long.LotID {
			long = v.Side == "LONG" && v.Account == p.Long.Account && v.Version == p.Long.Version && v.QtyRaw == p.QtyRaw
		}
		if v.ID == p.Short.LotID {
			short = v.Side == "SHORT" && v.Account == p.Short.Account && v.Version == p.Short.Version && v.QtyRaw == p.QtyRaw
		}
	}
	return long && short
}
func (l *bi2xHeldCloseLane) execute(ctx context.Context, v standardV2SignedPairedClose) (standardV2PrivateCloseOutcome, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var z standardV2PrivateCloseOutcome
	if ctx == nil || l.closed || !l.verify(v) {
		return z, errV2LaneAuthority
	}
	ctx, stop := context.WithDeadline(ctx, time.Unix(v.Approval.Expires, 0))
	defer stop()
	p := v.Approval.Pair
	raw, _ := json.Marshal(v.Approval)
	a := bi2xExactCloseAuthority{lane: l, approved: v, approvalBytes: raw}
	out, e := a.read(ctx)
	if e != nil {
		return z, e
	}
	if out.State == "committed" {
		return ownedCloseOutcome(v, out, true), nil
	}
	if l.replayOnly || l.attempted || out.State != "absent" || !l.matchesRecoveredFullLots(p) {
		return z, errV2LaneAuthority
	}
	l.attempted = true // only this exact pair may now be reconciled; no rematch after preparation or uncertainty
	tr, e := matchExactHeldPairedBook(ctx, l.legacy, p, a, a.execute, standardV2MirrorEvents{})
	if e != nil {
		return z, e
	}
	c, e := a.read(ctx)
	if e != nil || tr == nil || c.State != "committed" || c.TradeID != tr.ID || c.PriceRaw != int64(tr.Price) ||
		c.QtyRaw != int64(tr.Quantity) || c.ExecutedAt != tr.ExecutedAt.UTC().Format(time.RFC3339Nano) ||
		c.WriterGeneration != p.Scope.Epoch {
		return z, wallet.ErrUnknown
	}
	return ownedCloseOutcome(v, c, false), nil
}
func (l *bi2xHeldCloseLane) handler(peer standardV2PrivateGatewayIdentity) (http.HandlerFunc, error) {
	if l == nil || !strictlyPrivateIdentity(peer.URI) || !validStandardV2Digest(peer.PublicKeyDigest) {
		return nil, errV2LaneAuthority
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path != bi2xPrivateHeldClosePath || r.URL.RawQuery != "" || r.URL.RawPath != "" || r.URL.ForceQuery {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", 405)
			return
		}
		if !peer.matches(r) {
			http.Error(w, "private close gateway identity unavailable", 403)
			return
		}
		mt, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e != nil || mt != "application/json" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 ||
			len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Origin")) != 0 ||
			len(r.Header.Values(futuresV2GatewayProofHeader)) != 0 {
			http.Error(w, "invalid exact signed pair", 400)
			return
		}
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
		var v standardV2SignedPairedClose
		if e != nil || standardV2PreflightDecode(raw, &v) != nil {
			http.Error(w, "invalid exact signed pair", 400)
			return
		}
		if !l.verify(v) {
			http.Error(w, "independent exact paired approval unavailable", 409)
			return
		}
		out, e := l.execute(r.Context(), v)
		if errors.Is(e, errV2Conflict) || wallet.IsOwnedCancelDenied(e) {
			http.Error(w, "held close refused", 409)
			return
		}
		if e != nil || out.Symbol != standardV2BI2XContract || out.ReleaseRef != v.Approval.Pair.Scope.Release ||
			out.ReleaseEpoch != v.Approval.ReleaseEpoch || out.EffectID != v.Approval.Pair.effectID() ||
			out.QtyRaw != v.Approval.Pair.QtyRaw || !v2DispatchID.MatchString(out.TradeID) {
			http.Error(w, "held close unconfirmed; preserve original pair", 503)
			return
		}
		writeJSON(w, 200, out)
	}, nil
}
