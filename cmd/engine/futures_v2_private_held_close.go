package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

const standardV2PrivateHeldClosePath = "/internal/v2/futures/held/close-pair"

type standardV2PrivatePairedWallet interface {
	PreparePairedClose(context.Context, wallet.Lease, wallet.PairedCloseProof) (wallet.PairedCloseEvidence, error)
	LookupPairedClose(context.Context, wallet.Lease, wallet.PairedCloseLookup) (wallet.PairedCloseCommit, error)
	ExecutePairedClose(context.Context, wallet.Lease, wallet.Command) (wallet.Receipt, error)
}

type standardV2CanonicalPairedClose struct {
	client   standardV2PrivatePairedWallet
	lease    wallet.Lease
	scope    futuresV2Scope
	approved standardV2SignedPairedClose
	current  func(context.Context, futuresV2Scope) error
}

func (a standardV2CanonicalPairedClose) AssertCurrent(ctx context.Context, s futuresV2Scope) error {
	if a.client == nil || a.current == nil || s != a.scope || !a.lease.Matches(s.Symbol, s.Writer, s.Epoch) {
		return errV2LaneAuthority
	}
	return a.current(ctx, s)
}

func (a standardV2CanonicalPairedClose) PrepareApprovedPairedClose(ctx context.Context, c standardV2PairedCloseCandidate, d string,
	v standardV2SignedPairedClose) (standardV2PreparedExecution, error) {
	var zero standardV2PreparedExecution
	if c.Pair != a.approved.Approval.Pair || v.Approval != a.approved.Approval || a.AssertCurrent(ctx, c.Pair.Scope) != nil ||
		standardV2Hash(c) != d {
		return zero, errV2LaneAuthority
	}
	candidate, e := json.Marshal(c)
	if e != nil {
		return zero, errV2LaneAuthority
	}
	approval, e := json.Marshal(v.Approval)
	if e != nil {
		return zero, errV2LaneAuthority
	}
	got, e := a.client.PreparePairedClose(ctx, a.lease, wallet.PairedCloseProof{Candidate: candidate, CandidateDigest: d, Approval: approval, ApprovalSignature: v.Signature})
	if e != nil {
		return zero, e
	}
	if got.EffectID != c.Pair.effectID() || got.TradeID != c.TradeID || got.CandidateDigest != d || !v2DispatchID.MatchString(got.EvidenceID) {
		return zero, wallet.ErrUnknown
	}
	return standardV2PreparedExecution{Fence: a.scope, CandidateDigest: got.CandidateDigest, EffectID: got.EffectID, EvidenceID: got.EvidenceID}, nil
}

func (a standardV2CanonicalPairedClose) lookup(ctx context.Context, s futuresV2Scope, id string) (wallet.PairedCloseCommit, error) {
	var zero wallet.PairedCloseCommit
	if id != a.approved.Approval.Pair.effectID() || a.AssertCurrent(ctx, s) != nil {
		return zero, errV2LaneAuthority
	}
	b, e := json.Marshal(a.approved.Approval)
	if e != nil {
		return zero, errV2LaneAuthority
	}
	out, e := a.client.LookupPairedClose(ctx, a.lease, wallet.PairedCloseLookup{Symbol: s.Symbol, EffectID: id, Approval: b, ApprovalSignature: a.approved.Signature})
	if e != nil {
		return zero, e
	}
	p := a.approved.Approval.Pair
	px := p.Short.LimitRaw
	if p.LongMaker {
		px = p.Long.LimitRaw
	}
	if out.EffectID != id || out.WriterGeneration < 1 || out.WriterGeneration > s.Epoch ||
		(out.State != "absent" && out.State != "committed") ||
		(out.State == "committed" && (!v2DispatchID.MatchString(out.TradeID) || !validStandardV2Digest(out.CandidateDigest) ||
			!v2DispatchID.MatchString(out.EvidenceID) || out.PriceRaw != px || out.QtyRaw != p.QtyRaw)) {
		return zero, wallet.ErrUnknown
	}
	return out, nil
}

func (a standardV2CanonicalPairedClose) ConfirmPairedClose(ctx context.Context, s futuresV2Scope, id string) (standardV2CommittedExecution, error) {
	got, e := a.lookup(ctx, s, id)
	if e != nil || got.State != "committed" || got.WriterGeneration != s.Epoch {
		return standardV2CommittedExecution{}, wallet.ErrUnknown
	}
	return standardV2CommittedExecution{Fence: s, CandidateDigest: got.CandidateDigest, EffectID: got.EffectID, EvidenceID: got.EvidenceID, TradeID: got.TradeID}, nil
}
func (a standardV2CanonicalPairedClose) Execute(ctx context.Context, _ wallet.Lease, c wallet.Command) (wallet.Receipt, error) {
	if c.EffectID != a.approved.Approval.Pair.effectID() || c.Symbol != a.scope.Symbol || a.AssertCurrent(ctx, a.scope) != nil {
		return wallet.Receipt{}, errV2LaneAuthority
	}
	return a.client.ExecutePairedClose(ctx, a.lease, c)
}

type standardV2PrivateCloseOutcome struct {
	ReleaseRef   string `json:"releaseRef"`
	ReleaseEpoch int64  `json:"releaseEpoch"`
	Symbol       string `json:"symbol"`
	EffectID     string `json:"effectId"`
	EvidenceID   string `json:"evidenceId"`
	TradeID      string `json:"tradeId"`
	PriceRaw     int64  `json:"priceRaw"`
	QtyRaw       int64  `json:"qtyRaw"`
	ExecutedAt   string `json:"executedAt"`
	Replayed     bool   `json:"replayed"`
}

func ownedCloseOutcome(v standardV2SignedPairedClose, c wallet.PairedCloseCommit, replayed bool) standardV2PrivateCloseOutcome {
	return standardV2PrivateCloseOutcome{v.Approval.Pair.Scope.Release, v.Approval.ReleaseEpoch, v.Approval.Pair.Scope.Symbol, c.EffectID, c.EvidenceID,
		c.TradeID, c.PriceRaw, c.QtyRaw, c.ExecutedAt, replayed}
}

// Protected by the caller's Book mutex. A cold retry reads the canonical
// committed trade, never creates a new trade ID. A positive absent result,
// current independent approval and empty held Book are all required to match.
func applyPrivatePairedClose(ctx context.Context, legacy *matching.Registry, pins standardV2PairedClosePins, v standardV2SignedPairedClose,
	a standardV2CanonicalPairedClose, blocked bool, mayPlace func() bool, hold func() error) (standardV2PrivateCloseOutcome, error) {
	var zero standardV2PrivateCloseOutcome
	verified := func() bool { return verifyStandardV2PairedCloseApproval(pins, v, time.Now().UTC()) == nil }
	if ctx == nil || legacy == nil || mayPlace == nil || hold == nil || a.scope != pins.Scope || a.approved.Approval != v.Approval ||
		!errors.Is(legacy.CheckLegacyBook(pins.Scope.Symbol, models.Futures), matching.ErrFuturesBookHeld) || !verified() {
		return zero, errV2LaneAuthority
	}
	ctx, stop := context.WithDeadline(ctx, time.Unix(v.Approval.Expires, 0))
	defer stop()
	id := v.Approval.Pair.effectID()
	pre, e := a.lookup(ctx, pins.Scope, id)
	if wallet.IsOwnedCancelDenied(e) {
		return zero, errV2Conflict
	}
	if e != nil {
		return zero, errV2LaneAuthority
	}
	if pre.State == "committed" {
		return ownedCloseOutcome(v, pre, true), nil
	}
	if pre.State != "absent" || blocked || !mayPlace() || !verified() {
		return zero, errV2LaneAuthority
	}
	tr, e := rehearseStandardV2PairedClose(ctx, legacy, v.Approval.Pair, boundStandardV2PairedCloseAuthority{a, v}, a, a.lease, standardV2MirrorEvents{})
	if e != nil {
		if errors.Is(e, wallet.ErrUnknown) {
			return zero, hold()
		}
		return zero, e
	}
	if tr == nil {
		return zero, hold()
	}
	after, e := a.lookup(ctx, pins.Scope, id)
	if e != nil || after.State != "committed" || after.TradeID != tr.ID || after.PriceRaw != int64(tr.Price) || after.QtyRaw != int64(tr.Quantity) ||
		after.ExecutedAt != tr.ExecutedAt.UTC().Format(time.RFC3339Nano) || after.WriterGeneration != pins.Scope.Epoch {
		return zero, hold()
	}
	// Require newly signed recovery before permitting further exposure.
	_ = hold()
	return ownedCloseOutcome(v, after, false), nil
}

type standardV2PrivateCloseLane struct {
	Pins  standardV2PairedClosePins
	Close func(context.Context, standardV2PairedClosePins, standardV2SignedPairedClose) (standardV2PrivateCloseOutcome, error)
}

func standardV2PrivateHeldCloseHTTP(d *futuresV2OrderDispatch, peer standardV2PrivateGatewayIdentity, lanes map[string]standardV2PrivateCloseLane) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path != standardV2PrivateHeldClosePath || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", 405)
			return
		}
		if !peer.matches(r) {
			http.Error(w, "private gateway identity unavailable", 403)
			return
		}
		mt, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e != nil || mt != "application/json" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 ||
			len(r.Header.Values(futuresV2GatewayProofHeader)) != 0 || len(r.Header.Values("Authorization")) != 0 ||
			len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Origin")) != 0 {
			http.Error(w, "invalid signed close approval", 400)
			return
		}
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
		var in standardV2SignedPairedClose
		if e != nil || standardV2PreflightDecode(raw, &in) != nil {
			http.Error(w, "invalid signed close approval", 400)
			return
		}
		scope := in.Approval.Pair.Scope
		if d == nil || d.closed.Load() || !errors.Is(d.legacy.CheckLegacyBook(scope.Symbol, models.Futures), matching.ErrFuturesBookHeld) {
			http.Error(w, "held close unavailable", 503)
			return
		}
		l, ok := lanes[scope.Symbol]
		recovered, found := d.lanes[scope.Symbol]
		if !ok || !found || l.Close == nil || scope != recovered.scope || verifyStandardV2PairedCloseApproval(l.Pins, in, time.Now().UTC()) != nil {
			http.Error(w, "exact signed held close approval not verified", 409)
			return
		}
		out, e := l.Close(r.Context(), l.Pins, in)
		if errors.Is(e, errV2Conflict) || wallet.IsOwnedCancelDenied(e) {
			http.Error(w, "held close refused", 409)
			return
		}
		if e != nil || out.ReleaseRef != scope.Release || out.ReleaseEpoch != l.Pins.ReleaseEpoch || out.Symbol != scope.Symbol ||
			out.EffectID != in.Approval.Pair.effectID() || !v2DispatchID.MatchString(out.TradeID) || out.QtyRaw != in.Approval.Pair.QtyRaw {
			http.Error(w, "held close unconfirmed; reconcile original pair", 503)
			return
		}
		writeJSON(w, 200, out)
	}
}

func (s *standardV2PreparedStartup) privateHeldCloseHandler(peer standardV2PrivateGatewayIdentity, pins map[string]standardV2PairedClosePins) (http.HandlerFunc, error) {
	if s == nil || s.dispatch == nil || s.dispatch.closed.Load() || len(s.dispatch.lanes) == 0 || len(pins) != len(s.dispatch.lanes) ||
		!strings.HasPrefix(peer.URI, "spiffe://") || !validStandardV2Digest(peer.PublicKeyDigest) {
		return nil, errV2LaneAuthority
	}
	lanes := make(map[string]standardV2PrivateCloseLane, len(pins))
	for symbol, r := range s.dispatch.lanes {
		b, ok := r.authority.(*standardV2OwnedBook)
		p, found := pins[symbol]
		if !ok || !found || b == nil || b.recoveryPin == nil || b.ownedAdmission == nil || b.ownedAdmission.ReleaseEpoch != p.ReleaseEpoch ||
			b.recoveryPin.approvalRef != p.ApprovalRef || p.Scope != r.scope {
			return nil, errV2LaneAuthority
		}
		client, ok := b.exec.(*wallet.Client)
		if !ok || !client.MatchesBinding(r.scope.Symbol, r.scope.Writer) {
			return nil, errV2LaneAuthority
		}
		lanes[symbol] = standardV2PrivateCloseLane{p, func(ctx context.Context, p standardV2PairedClosePins, v standardV2SignedPairedClose) (standardV2PrivateCloseOutcome, error) {
			b.mu.Lock()
			defer b.mu.Unlock()
			a := standardV2CanonicalPairedClose{client, b.lease, p.Scope, v, func(c context.Context, g futuresV2Scope) error {
				if s.dispatch.closed.Load() || b.ownedAdmission.ExpiresUnix <= time.Now().UTC().Unix() || b.ctx.Err() != nil {
					return errV2LaneAuthority
				}
				return b.AssertCurrent(c, g)
			}}
			w, stop := context.WithCancel(ctx)
			defer stop()
			shutdown := context.AfterFunc(b.ctx, stop)
			defer shutdown()
			return applyPrivatePairedClose(w, s.dispatch.legacy, p, v, a, b.blocked, func() bool {
				return b.ref != nil && !b.ref.IsHalted() && len(b.ref.AllOrders()) == 0
			}, b.hold)
		}}
	}
	return standardV2PrivateHeldCloseHTTP(s.dispatch, peer, lanes), nil
}
