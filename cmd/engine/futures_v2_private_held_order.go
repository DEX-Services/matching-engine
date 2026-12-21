package main

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

const standardV2PrivateHeldOrderPath = "/internal/v2/futures/held/order"

type standardV2PrivateHeldOrder struct {
	Symbol       string           `json:"symbol"`
	Account      string           `json:"account"`
	ClientID     string           `json:"clientId"`
	ReleaseRef   string           `json:"releaseRef"`
	ReleaseEpoch int64            `json:"releaseEpoch"`
	Side         models.OrderSide `json:"side"`
	PriceRaw     int64            `json:"priceRaw"`
	QtyRaw       int64            `json:"qtyRaw"`
	Leverage     int              `json:"leverage"`
}

type standardV2PrivateHeldOutcome struct {
	Symbol       string             `json:"symbol"`
	Account      string             `json:"account"`
	ClientID     string             `json:"clientId"`
	ReleaseRef   string             `json:"releaseRef"`
	ReleaseEpoch int64              `json:"releaseEpoch"`
	OrderID      string             `json:"orderId"`
	Status       models.OrderStatus `json:"status"`
	QuantityRaw  int64              `json:"quantityRaw"`
	FilledRaw    int64              `json:"filledRaw"`
	TradeIDs     []string           `json:"tradeIds"`
}

type standardV2PrivateGatewayIdentity struct{ URI, PublicKeyDigest string }

func (p standardV2PrivateGatewayIdentity) matches(r *http.Request) bool {
	if r == nil || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 ||
		!strings.HasPrefix(p.URI, "spiffe://") || !validStandardV2Digest(p.PublicKeyDigest) {
		return false
	}
	c := r.TLS.PeerCertificates[0]
	return len(c.URIs) == 1 && c.URIs[0].String() == p.URI && standardV2PreflightDigest(c.RawSubjectPublicKeyInfo) == p.PublicKeyDigest
}

type standardV2OwnedAdmissionContextKey struct{}
type standardV2OwnedAdmissionContext struct {
	Scope    futuresV2Scope
	Request  futuresV2Request
	Ticket   wallet.OwnedGatewayTicket
	Resolved wallet.ResolvedOwnedOrder
}
type standardV2PrivateOwnedAdmission struct {
	Authority    *wallet.OwnedAuthorityClient
	ReleaseEpoch int64
	ExpiresUnix  int64
}

func (b *standardV2OwnedBook) dispatchPrivateOwnedOrder(ctx context.Context, s futuresV2Scope, r futuresV2Request, proof string) (futuresV2Outcome, error) {
	var zero futuresV2Outcome
	a := b.ownedAdmission
	if a == nil || a.Authority == nil || a.ExpiresUnix <= time.Now().UTC().Unix() || !standardV2PlaceSupported(s, r) || b.AssertCurrent(ctx, s) != nil {
		return zero, errV2LaneAuthority
	}
	ticket, e := wallet.NewOwnedGatewayTicket(proof)
	if e != nil {
		return zero, errV2LaneAuthority
	}
	side := "LONG"
	if r.Side == models.Sell {
		side = "SHORT"
	}
	resolved, e := a.Authority.ResolveOpening(ctx, b.lease, ticket, wallet.OwnedOrderResolveRequest{Symbol: s.Symbol, Account: r.Account, ClientID: r.ClientID,
		Side: side, LimitPriceRaw: int64(r.Price), QtyRaw: int64(r.Qty), Leverage: int64(r.Leverage)})
	if e != nil || !resolved.ExpiresAt.After(time.Now().UTC()) || a.ExpiresUnix <= time.Now().UTC().Unix() {
		return zero, errV2LaneAuthority
	}
	out, e := b.Dispatch(context.WithValue(ctx, standardV2OwnedAdmissionContextKey{}, standardV2OwnedAdmissionContext{s, r, ticket, resolved}), s, r)
	if a.ExpiresUnix <= time.Now().UTC().Unix() || b.AssertCurrent(ctx, s) != nil {
		// The original database outcome may have committed; never return a
		// different order or reopen V1 if the authorization expires at reply.
		return zero, wallet.ErrUnknown
	}
	return out, e
}

type standardV2PrivateHeldLane struct {
	Epoch  int64
	Submit func(context.Context, futuresV2Scope, futuresV2Request, string) (futuresV2Outcome, error)
}

// Registered only by a dedicated private mTLS listener whose gateway peer
// has an independently pinned leaf. Never attach this factory to normal HTTP
// or the generic V1 route. Neither HTTP authentication nor a syntactically
// valid opaque ticket independently grants a wallet command.
func standardV2PrivateHeldOrderHTTP(d *futuresV2OrderDispatch, pin standardV2PrivateGatewayIdentity, lanes map[string]standardV2PrivateHeldLane) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path != standardV2PrivateHeldOrderPath || r.URL.RawQuery != "" || r.URL.RawPath != "" || r.URL.ForceQuery {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", 405)
			return
		}
		if !pin.matches(r) {
			http.Error(w, "private gateway identity unavailable", 403)
			return
		}
		proof := r.Header.Values(futuresV2GatewayProofHeader)
		mt, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if len(proof) != 1 || len(proof[0]) != 43 || e != nil || mt != "application/json" ||
			len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 ||
			len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Authorization")) != 0 {
			http.Error(w, "invalid exact owned opening input", 400)
			return
		}
		buf, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		var in standardV2PrivateHeldOrder
		if e != nil || standardV2PreflightDecode(buf, &in) != nil {
			http.Error(w, "invalid exact owned opening input", 400)
			return
		}
		if d == nil || d.closed.Load() || !errors.Is(d.legacy.CheckLegacyBook(in.Symbol, models.Futures), matching.ErrFuturesBookHeld) {
			http.Error(w, "owned lane unavailable", 503)
			return
		}
		entry, ok := d.lanes[in.Symbol]
		lane, configured := lanes[in.Symbol]
		if !ok || !configured || lane.Submit == nil || lane.Epoch != in.ReleaseEpoch || entry.scope.Release != in.ReleaseRef || entry.scope.DrainOnly {
			http.Error(w, "owned release unavailable", 503)
			return
		}
		c := futuresV2Request{Operation: futuresV2Place, Symbol: in.Symbol, Account: in.Account, ClientID: in.ClientID,
			Side: in.Side, Price: fixedpoint.Fixed(in.PriceRaw), Qty: fixedpoint.Fixed(in.QtyRaw), Leverage: in.Leverage}
		if !standardV2PlaceSupported(entry.scope, c) {
			http.Error(w, "unsupported owned order", 400)
			return
		}
		out, e := lane.Submit(r.Context(), entry.scope, c, proof[0])
		if errors.Is(e, errV2Conflict) {
			http.Error(w, "exact owned order refused", 409)
			return
		}
		if e != nil || !validFuturesV2Outcome(entry.scope, c, out) || out.OrderID != standardV2OrderID(entry.scope, c) || !out.Found {
			http.Error(w, "owned outcome unproved; reconcile original client ID", 503)
			return
		}
		writeJSON(w, 200, standardV2PrivateHeldOutcome{in.Symbol, in.Account, in.ClientID, in.ReleaseRef, in.ReleaseEpoch,
			out.OrderID, out.Status, int64(out.Quantity), int64(out.Filled), out.TradeIDs})
	}
}

func (s *standardV2PreparedStartup) privateHeldOrderHandler(pin standardV2PrivateGatewayIdentity) (http.HandlerFunc, error) {
	if s == nil || s.dispatch == nil || s.dispatch.closed.Load() || len(s.dispatch.lanes) == 0 || !strings.HasPrefix(pin.URI, "spiffe://") ||
		!validStandardV2Digest(pin.PublicKeyDigest) {
		return nil, errV2LaneAuthority
	}
	lanes := make(map[string]standardV2PrivateHeldLane, len(s.dispatch.lanes))
	for symbol, l := range s.dispatch.lanes {
		book, ok := l.authority.(*standardV2OwnedBook)
		if !ok || book.ownedAdmission == nil || book.ownedAdmission.Authority == nil {
			return nil, errV2LaneAuthority
		}
		lanes[symbol] = standardV2PrivateHeldLane{book.ownedAdmission.ReleaseEpoch, book.dispatchPrivateOwnedOrder}
	}
	return standardV2PrivateHeldOrderHTTP(s.dispatch, pin, lanes), nil
}
