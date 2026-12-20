package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"sync/atomic"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

const futuresV2GatewayProofHeader = "X-BitDx-V2-Gateway-Proof"

type futuresV2Operation uint8

const (
	futuresV2Place futuresV2Operation = iota + 1
	futuresV2Cancel
	futuresV2Status
)

// futuresV2Scope is the result of authoritative recovery, rather than a
// credential. The lane exclusively holds its wallet transport and lease.
type futuresV2Scope struct {
	Symbol, Release, Writer, Checkpoint string
	Epoch                               int64
	DrainOnly                           bool
}

type futuresV2Request struct {
	Operation                     futuresV2Operation
	Symbol, Account, ClientID, ID string
	Side                          models.OrderSide
	Price, Qty, QuoteBudget       fixedpoint.Fixed
	Leverage                      int
	ReduceOnly                    bool
}

// Scope each independently authorized capability to this exact request. A
// held lane can pass the same opaque ticket to the canonical wallet without
// keeping mutable cross-request ticket state or treating service auth as approval.
type futuresV2VerifiedGatewayKey struct{}

type futuresV2VerifiedGateway struct {
	scope futuresV2Scope
	order futuresV2Request
	proof string
}

func (g futuresV2VerifiedGateway) String() string {
	return "private scoped Futures V2 gateway authorization"
}

func v2RequestGatewayProof(ctx context.Context, s futuresV2Scope, r futuresV2Request) (string, bool) {
	if ctx == nil {
		return "", false
	}
	g, ok := ctx.Value(futuresV2VerifiedGatewayKey{}).(futuresV2VerifiedGateway)
	if !ok || g.scope != s || g.order != r || g.proof == "" {
		return "", false
	}
	return g.proof, true
}

type futuresV2Outcome struct {
	Scope            futuresV2Scope
	Request          futuresV2Request
	OrderID          string
	Status           models.OrderStatus
	Found            bool
	Quantity, Filled fixedpoint.Fixed
	TradeIDs         []string
}

var (
	errV2LaneAuthority = errors.New("Futures V2 recovery or writer authority is unavailable")
	errV2NotFound      = errors.New("Futures V2 order not found")
	errV2Conflict      = errors.New("Futures V2 order cannot be applied as requested")
	v2DispatchID       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,119}$`)
	v2DispatchDecimal  = regexp.MustCompile(`^(0|[1-9][0-9]{0,10})(\.[0-9]{1,8})?$`)
	v2DispatchBudget   = regexp.MustCompile(`^(0|[1-9][0-9]{0,10})(\.[0-9]{1,6})?$`)
	v2DispatchLeverage = regexp.MustCompile(`^[1-9][0-9]{0,2}$`)
)

// futuresV2OrderLane must authenticate an independently provisioned standard
// wallet, restore a sealed book and prove an exclusive current writer.
// Dispatch atomically revalidates that writer, custody, immutable order
// identity, product limits and current admission mode at the wallet/Book
// boundary. It may return success only after a durable receipt (or a proven
// owner-scoped status read). AssertCurrent verifies the wallet's current
// generation, not the matcher's clock. No lab, V1 or production implementation
// of this interface is installed by standard startup.
type futuresV2OrderLane interface {
	Recover(context.Context, string) (futuresV2Scope, error)
	// AuthorizeGateway validates a separately trusted gateway assertion bound
	// to the authenticated account, exact canonical request and current
	// contract/release. The legacy engine-service secret is not that proof.
	AuthorizeGateway(context.Context, futuresV2Scope, futuresV2Request, string) error
	AssertCurrent(context.Context, futuresV2Scope) error
	Dispatch(context.Context, futuresV2Scope, futuresV2Request) (futuresV2Outcome, error)
}

type recoveredFuturesV2Lane struct {
	authority futuresV2OrderLane
	scope     futuresV2Scope
}

type futuresV2OrderDispatch struct {
	legacy *matching.Registry
	lanes  map[string]recoveredFuturesV2Lane
	closed atomic.Bool
}

// recoverFuturesV2OrderDispatch never removes a legacy hold and never
// publishes a subset of lanes. A missing lane on a held contract remains
// unavailable; ordinary startup explicitly creates only an empty dispatcher.
// Startup still denies activation until the real wallet, registry cutover,
// publication, read-side and scheduler rollout gates have been integrated.
func recoverFuturesV2OrderDispatch(ctx context.Context, legacy *matching.Registry, lanes map[string]futuresV2OrderLane) (*futuresV2OrderDispatch, error) {
	if ctx == nil || legacy == nil {
		return nil, errV2LaneAuthority
	}
	d := &futuresV2OrderDispatch{legacy: legacy}
	if len(lanes) != 0 {
		d.lanes = make(map[string]recoveredFuturesV2Lane, len(lanes))
	}
	for symbol, lane := range lanes {
		if lane == nil || !errors.Is(legacy.CheckLegacyBook(symbol, models.Futures), matching.ErrFuturesBookHeld) {
			return nil, errV2LaneAuthority
		}
		scope, err := lane.Recover(ctx, symbol)
		if err != nil || scope.Symbol != symbol || scope.Epoch < 1 || !v2DispatchID.MatchString(scope.Release) ||
			!v2DispatchID.MatchString(scope.Writer) || !v2DispatchID.MatchString(scope.Checkpoint) ||
			lane.AssertCurrent(ctx, scope) != nil {
			return nil, errV2LaneAuthority
		}
		d.lanes[symbol] = recoveredFuturesV2Lane{authority: lane, scope: scope}
	}
	return d, nil
}

func (d *futuresV2OrderDispatch) wrap(op futuresV2Operation, legacy http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		proofs := r.Header.Values(futuresV2GatewayProofHeader)
		if !d.legacy.HasHeldFuturesContracts() {
			if len(proofs) != 0 {
				http.Error(w, errV2LaneAuthority.Error(), http.StatusServiceUnavailable)
				return
			}
			legacy(w, r)
			return
		}
		// ParseQuery returns useful fields even when another item is malformed.
		// Treat ambiguous scope as invalid rather than letting the legacy query
		// parser choose a version for an invalid request during any held scope.
		q, parseErr := url.ParseQuery(r.URL.RawQuery)
		if parseErr != nil || len(q["symbol"]) != 1 || len(q["market"]) != 1 || q.Get("symbol") == "" || q.Get("market") == "" {
			http.Error(w, "ambiguous order scope", http.StatusBadRequest)
			return
		}
		symbol, market := q.Get("symbol"), models.MarketType(q.Get("market"))
		if !canonicalFuturesDispatcherMarket(symbol, market) {
			http.Error(w, "exact engine symbol and market are required", http.StatusBadRequest)
			return
		}
		if d.legacy.CheckLegacyBook(symbol, market) == nil {
			if len(proofs) != 0 {
				http.Error(w, errV2LaneAuthority.Error(), http.StatusServiceUnavailable)
				return
			}
			legacy(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		method := http.MethodPost
		if op == futuresV2Status {
			method = http.MethodGet
		}
		if r.Method != method {
			http.Error(w, "method is not supported", http.StatusMethodNotAllowed)
			return
		}
		lane, ok := d.lanes[q.Get("symbol")]
		if !ok || d.closed.Load() {
			http.Error(w, errV2LaneAuthority.Error(), http.StatusServiceUnavailable)
			return
		}
		request, ok := parseFuturesV2Request(op, q)
		if !ok || r.ContentLength != 0 {
			http.Error(w, "unsupported or invalid Futures V2 order terms", http.StatusBadRequest)
			return
		}
		ctx := r.Context()
		if len(proofs) != 1 || len(proofs[0]) == 0 || len(proofs[0]) > 4096 ||
			lane.authority.AuthorizeGateway(ctx, lane.scope, request, proofs[0]) != nil {
			http.Error(w, "Futures V2 account authorization is unavailable", http.StatusForbidden)
			return
		}
		if lane.scope.DrainOnly && op == futuresV2Place && !request.ReduceOnly {
			http.Error(w, "new Futures V2 exposure is paused", http.StatusConflict)
			return
		}
		if lane.authority.AssertCurrent(ctx, lane.scope) != nil {
			http.Error(w, errV2LaneAuthority.Error(), http.StatusServiceUnavailable)
			return
		}
		ctx = context.WithValue(ctx, futuresV2VerifiedGatewayKey{}, futuresV2VerifiedGateway{lane.scope, request, proofs[0]})
		outcome, err := lane.authority.Dispatch(ctx, lane.scope, request)
		// A handoff while an ACK was outstanding is still unavailable, even
		// when the original write committed. The next owner must reconcile
		// the identity, never retry a new order or ask the legacy Book.
		if lane.authority.AssertCurrent(ctx, lane.scope) != nil {
			http.Error(w, errV2LaneAuthority.Error(), http.StatusServiceUnavailable)
			return
		}
		switch {
		case errors.Is(err, errV2NotFound):
			http.Error(w, errV2NotFound.Error(), http.StatusNotFound)
		case errors.Is(err, errV2Conflict):
			http.Error(w, errV2Conflict.Error(), http.StatusConflict)
		case err != nil || !validFuturesV2Outcome(lane.scope, request, outcome):
			http.Error(w, "Futures V2 order outcome unproved; keep the original order identity", http.StatusServiceUnavailable)
		case op == futuresV2Status:
			writeJSON(w, http.StatusOK, OrderStatusResponse{OrderID: outcome.OrderID, Found: outcome.Found, Resting: restingFuturesV2(outcome.Status),
				Status: string(outcome.Status), Filled: outcome.Filled.String()})
		default:
			writeJSON(w, http.StatusOK, OrderResponse{OrderID: outcome.OrderID, Status: string(outcome.Status), Filled: outcome.Filled.String(),
				Trades: len(outcome.TradeIDs), TradeIDs: outcome.TradeIDs})
		}
	}
}

// When any contract is assigned away from V1, neither the V2 nor the V1
// adapter may choose a lane by normalizing a display/case/quote alias later.
func canonicalFuturesDispatcherMarket(symbol string, market models.MarketType) bool {
	for _, listed := range currentMarkets {
		if listed.symbol == symbol && listed.market == market {
			return true
		}
	}
	return false
}

func parseFuturesV2Request(op futuresV2Operation, q url.Values) (futuresV2Request, bool) {
	c := futuresV2Request{Operation: op, Symbol: q.Get("symbol"), Account: q.Get("account")}
	if q.Get("market") != string(models.Futures) || !v2DispatchID.MatchString(c.Account) {
		return c, false
	}
	for key, vals := range q {
		if len(vals) != 1 {
			return c, false
		}
		switch key {
		case "symbol", "market", "account":
		case "type", "side", "price", "qty", "budget", "leverage", "marginMode", "clientOrderId", "reduceOnly":
			if op != futuresV2Place {
				return c, false
			}
		case "order_id":
			if op != futuresV2Cancel {
				return c, false
			}
		case "id":
			if op != futuresV2Status {
				return c, false
			}
		default:
			return c, false
		}
	}
	switch op {
	case futuresV2Cancel:
		c.ID = q.Get("order_id")
		return c, v2DispatchID.MatchString(c.ID)
	case futuresV2Status:
		c.ID = q.Get("id")
		return c, v2DispatchID.MatchString(c.ID)
	case futuresV2Place:
	default:
		return c, false
	}
	c.Side = models.OrderSide(q.Get("side"))
	c.ClientID = q.Get("clientOrderId")
	margin := q.Get("marginMode")
	if q.Get("type") != string(models.Limit) || (c.Side != models.Buy && c.Side != models.Sell) ||
		!clientOrderIDPattern.MatchString(c.ClientID) || (margin != "isolated" && margin != models.MarginIsolated) {
		return c, false
	}
	switch q.Get("reduceOnly") {
	case "", "false":
	case "true":
		c.ReduceOnly = true
	default:
		return c, false
	}
	var ok bool
	if c.Price, ok = v2ExactPositive(q.Get("price"), v2DispatchDecimal); !ok {
		return c, false
	}
	if raw := q.Get("budget"); raw != "" {
		if c.ReduceOnly || (q.Get("qty") != "" && q.Get("qty") != "0") {
			return c, false
		}
		c.QuoteBudget, ok = v2ExactPositive(raw, v2DispatchBudget)
	} else {
		c.Qty, ok = v2ExactPositive(q.Get("qty"), v2DispatchDecimal)
	}
	if !ok {
		return c, false
	}
	if raw := q.Get("leverage"); raw != "" {
		if !v2DispatchLeverage.MatchString(raw) {
			return c, false
		}
		c.Leverage, _ = strconv.Atoi(raw)
	} else if !c.ReduceOnly {
		return c, false
	}
	return c, true
}

func v2ExactPositive(s string, shape *regexp.Regexp) (fixedpoint.Fixed, bool) {
	if !shape.MatchString(s) {
		return 0, false
	}
	n, err := fixedpoint.FromString(s)
	return n, err == nil && n > 0
}

func restingFuturesV2(status models.OrderStatus) bool {
	return status == models.StatusOpen || status == models.StatusPartiallyFilled
}

func validFuturesV2Outcome(scope futuresV2Scope, in futuresV2Request, got futuresV2Outcome) bool {
	if got.Scope != scope || got.Request != in || !v2DispatchID.MatchString(got.OrderID) ||
		(in.ID != "" && got.OrderID != in.ID) || len(got.TradeIDs) > 4096 ||
		(in.Operation != futuresV2Place && len(got.TradeIDs) != 0) {
		return false
	}
	if !got.Found {
		return in.Operation == futuresV2Status && got.Status == "" && got.Quantity == 0 && got.Filled == 0
	}
	if got.Quantity <= 0 || got.Filled < 0 || got.Filled > got.Quantity || (in.Qty > 0 && got.Quantity != in.Qty) {
		return false
	}
	if in.Operation == futuresV2Cancel && got.Status != models.StatusCancelled {
		return false
	}
	seen := make(map[string]struct{}, len(got.TradeIDs))
	for _, id := range got.TradeIDs {
		if _, present := seen[id]; present || !v2DispatchID.MatchString(id) {
			return false
		}
		seen[id] = struct{}{}
	}
	switch got.Status {
	case models.StatusOpen:
		return got.Filled == 0 && len(got.TradeIDs) == 0
	case models.StatusPartiallyFilled:
		return got.Filled > 0 && got.Filled < got.Quantity
	case models.StatusFilled:
		return got.Filled == got.Quantity
	case models.StatusCancelled, models.StatusRejected, models.StatusExpired:
		return len(got.TradeIDs) == 0
	default:
		return false
	}
}
