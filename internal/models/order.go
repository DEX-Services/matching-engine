package models

import (
	"strings"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
)

// OrderSide represents buy or sell.
type OrderSide string

const (
	Buy  OrderSide = "BUY"
	Sell OrderSide = "SELL"
)

// OrderType defines order execution behaviour.
type OrderType string

const (
	Limit    OrderType = "LIMIT"
	Market   OrderType = "MARKET"
	Stop     OrderType = "STOP"
	IOC      OrderType = "IOC" // Immediate-Or-Cancel
	FOK      OrderType = "FOK" // Fill-Or-Kill
	PostOnly OrderType = "POST_ONLY"
)

// TimeInForce controls how long an order stays active.
type TimeInForce string

const (
	IOCInForce TimeInForce = "IOC" // Immediate-Or-Cancel, no resting remainder
	GTC        TimeInForce = "GTC" // Good-Till-Cancelled
	GTD        TimeInForce = "GTD" // Good-Till-Date
	GFD        TimeInForce = "GFD" // Good-For-Day
)

// Margin mode constants for futures positions.
const (
	MarginIsolated = "ISOLATED"
	MarginCross    = "CROSS"
)

// OrderStatus tracks the lifecycle of an order.
type OrderStatus string

const (
	StatusPending         OrderStatus = "PENDING"
	StatusOpen            OrderStatus = "OPEN"
	StatusPartiallyFilled OrderStatus = "PARTIALLY_FILLED"
	StatusFilled          OrderStatus = "FILLED"
	StatusCancelled       OrderStatus = "CANCELLED"
	StatusRejected        OrderStatus = "REJECTED"
	StatusExpired         OrderStatus = "EXPIRED"
)

// MarketType distinguishes Spot, Futures, Options, and ComboOptions books.
type MarketType string

const (
	Spot    MarketType = "SPOT"
	Futures MarketType = "FUTURES"
	Options MarketType = "OPTIONS"
	// ComboOptions is a native multi-leg (currently: 2-leg vertical spread)
	// order book, matching how real options exchanges (Deribit, CME, Binance
	// Options combos) implement spread trading: the combo is registered as
	// its own instrument with its own order book, quoted and matched as ONE
	// unit at a single net price — not two independently-submitted orders
	// coordinated by a client. A combo fill is atomic by construction (it is
	// a single trade on a single book) and fans out into two linked leg
	// trades at settlement time; see settlement.ComboSettlement.
	ComboOptions MarketType = "COMBO_OPTIONS"
)

// ComboLeg is one leg of a multi-leg options combo order (see
// Order.ComboLegs). Ratio's sign is relative to the combo's own BUY side:
// positive = long this leg when the combo order is a BUY, negative = short.
// Magnitude is how many contracts of this leg per 1 unit of the combo (1
// for a plain vertical/iron condor leg, 2 for a butterfly's short middle
// strike).
type ComboLeg struct {
	Symbol string `json:"symbol"`
	Ratio  int    `json:"ratio"`
}

// LegacyReduceOnlyGeneration is the only generation an unbound order
// restored from pre-upgrade state may close.
const LegacyReduceOnlyGeneration = "legacy"

// ProtectionPlan is the immutable instruction saved on an attached
// parent. It creates no child order until a parent fill actually settles.
type ProtectionPlan struct {
	TakeProfit fixedpoint.Fixed `json:"takeProfit,omitempty"`
	StopLoss   fixedpoint.Fixed `json:"stopLoss,omitempty"`
	StopEntry  bool             `json:"stopEntry,omitempty"`
}

// FuturesOrderHold is this order's owned slice of the pooled quote lock.
// It is persisted with a resting order so recovery never re-estimates it.
type FuturesOrderHold struct {
	Price     fixedpoint.Fixed `json:"price"`
	FeeRate   fixedpoint.Fixed `json:"feeRate"`
	Remaining fixedpoint.Fixed `json:"remaining"`
}

// SpotOrderHold is an owned base (sell) or quote including fees (buy)
// reservation. A native OCO exit instead uses its group's shared lock.
type SpotOrderHold struct {
	Price     fixedpoint.Fixed `json:"price"`
	FeeRate   fixedpoint.Fixed `json:"feeRate"`
	Remaining fixedpoint.Fixed `json:"remaining"`
}

// Order is the core struct shared by all asset classes.
// Futures/Options-specific fields live in their settlement handlers, not here.
type Order struct {
	ID            string      `json:"id"`
	ClientOrderID string      `json:"clientOrderId,omitempty"`
	Symbol        string      `json:"symbol"`
	Market        MarketType  `json:"market"`
	Side          OrderSide   `json:"side"`
	Type          OrderType   `json:"type"`
	TimeInForce   TimeInForce `json:"timeInForce"`

	Price    fixedpoint.Fixed `json:"price"` // zero for market orders
	Quantity fixedpoint.Fixed `json:"quantity"`
	Filled   fixedpoint.Fixed `json:"filled"`

	// Budget is the maximum spend including fees for a budget market order
	// (opening margin for futures, executed notional for Spot).
	// Zero leaves the existing quantity-based matching path unchanged.
	// The Spot ticket sends both caps when submitting a priced market buy.
	// These request terms are not durable resting-order state (it is IOC).
	SpotMaxPrice  string           `json:"-"`
	SpotMaxSpend  string           `json:"-"`
	Budget        fixedpoint.Fixed `json:"budget,omitempty"`
	BudgetFeeRate fixedpoint.Fixed `json:"-"`
	BudgetLotSize fixedpoint.Fixed `json:"-"`
	BudgetSpent   fixedpoint.Fixed `json:"-"`
	// SpotBudgetBuy is a distinct request mode, never a legacy fixed-quantity buy.
	// These execution terms are resolved by the engine, not supplied by the client.
	SpotBudgetBuy         bool             `json:"-"`
	SpotBudgetMaxQty      fixedpoint.Fixed `json:"-"`
	SpotBudgetMinNotional fixedpoint.Fixed `json:"-"`

	Status    OrderStatus `json:"status"`
	CreatedAt time.Time   `json:"createdAt"`
	UpdatedAt time.Time   `json:"updatedAt"`
	// PriorityAt is set when a same-ID amendment forfeits time priority.
	PriorityAt time.Time `json:"priorityAt,omitzero"`

	// Stop price for stop orders; zero otherwise.
	StopPrice fixedpoint.Fixed `json:"stopPrice,omitempty"`

	// ReduceOnly applies to futures; ignored by spot settlement.
	ReduceOnly bool `json:"reduceOnly,omitempty"`

	// ReduceOnlyGeneration binds a futures close to one position lifetime.
	// Persisted with resting orders; not accepted as order-entry input.
	ReduceOnlyGeneration string `json:"reduceOnlyGeneration,omitempty"`

	// AccountID is required for risk/balance checks (Phase 3+).
	AccountID string `json:"accountId"`

	// IsMarketMaker marks an order placed by one of the platform's own
	// market-maker desks (bots service, accountID prefix "mm:" — see
	// IsMarketMakerAccount) rather than a real user. Set once, at order
	// creation (cmd/engine's /order handler), from AccountID's prefix — not
	// user-supplied, not trusted from any request field, so it can't be
	// spoofed by a real user claiming to be a desk.
	//
	// Exists so publishEvent can route a desk's routine quote-refresh
	// churn (cancel+replace of its resting ladder roughly once per second,
	// per level — see bots/internal/strategy/marketmaker.go's OnTick) onto
	// a separate Kafka topic/writer from real user order events, instead of
	// both sharing one queue. Before this, a single busy desk's order
	// events could and did delay a real user's own trade from reaching
	// order_history/fills by tens of seconds to minutes under load — see
	// the incident writeups this was built to fix.
	IsMarketMaker bool `json:"isMarketMaker,omitempty"`

	// Leverage and MarginMode apply to futures only; ignored by spot/options.
	Leverage   int    `json:"leverage,omitempty"`
	MarginMode string `json:"marginMode,omitempty"` // "ISOLATED" | "CROSS"

	SpotHold    *SpotOrderHold    `json:"spotHold,omitempty"`
	FuturesHold *FuturesOrderHold `json:"futuresHold,omitempty"`

	// QuoteCurrency is the settlement currency for the order (e.g. "BI2XUSD").
	// For spot/futures it is derived from the symbol (BASE-QUOTE). For options
	// it is set by the order handler from the instrument's underlying config,
	// because option instrument symbols (BASE-STRIKE-EXPIRY-TYPE) do not
	// encode the quote currency. When empty, risk.assetFor falls back to
	// parsing the symbol.
	QuoteCurrency string `json:"quoteCurrency,omitempty"`

	// OptionType, StrikePrice, and Expiry apply to options only; ignored by spot/futures.
	OptionType  string           `json:"optionType,omitempty"` // "CALL" | "PUT"
	StrikePrice fixedpoint.Fixed `json:"strikePrice,omitempty"`
	Expiry      time.Time        `json:"expiry,omitempty"`

	// ComboLegs applies to ComboOptions orders only: the N option
	// instrument symbols making up this combo, each with a signed ratio —
	// positive means a BUY order on the combo book goes LONG that leg,
	// negative means it goes SHORT (a SELL order on the combo does the
	// exact reverse on every leg, i.e. closing/reversing the whole
	// position). 2 legs with ratios {+1,-1} is a vertical spread; 3 legs
	// {+1,-2,+1} is a butterfly; 4 legs {+1,-1,-1,+1} is an iron condor;
	// any other combination of ratios is a generalized ratio spread. Set
	// once at combo-instrument creation (see cmd/engine's combo.go) and
	// copied onto every order against that combo symbol so settlement can
	// resolve every leg without a Postgres round-trip per leg per trade.
	ComboLegs []ComboLeg `json:"comboLegs,omitempty"`

	// InternalLiquidation marks an order forced by the liquidation engine;
	// such orders bypass pre-trade risk checks (the position is already open).
	InternalLiquidation bool             `json:"-"`
	LiquidationFeeRate  fixedpoint.Fixed `json:"-"`

	// Submission reservation carried into atomic FOK settlement.
	FOKReservationAsset string           `json:"-"`
	FOKReservation      fixedpoint.Fixed `json:"-"`
	FOKReleaseJournaled bool             `json:"-"`

	// GroupID links a take-profit or stop-loss order back to the attached
	// order group it protects (see internal/attached). Empty for ordinary
	// orders. GroupRole distinguishes which leg this order is, so the OCO
	// listener knows which sibling to cancel when this one fills/triggers.
	GroupID   string `json:"groupId,omitempty"`
	GroupRole string `json:"groupRole,omitempty"` // "TP" | "SL"
	// AttachedParentID identifies protection resized by the book itself.
	AttachedParentID string          `json:"attachedParentId,omitempty"`
	ProtectionPlan   *ProtectionPlan `json:"protectionPlan,omitempty"`
	// SharedProtectionRelease is populated only when removing the last
	// active Spot leg, so its unused shared hold is released once.
	SharedProtectionRelease fixedpoint.Fixed `json:"-"`

	// RejectReason explains why the order ended in StatusRejected or
	// StatusCancelled (self-trade prevention, FOK not fillable, post-only
	// crossing, halted symbol, IOC/market unfilled remainder, explicit user
	// cancel, etc). Empty for orders that are still open/filled normally.
	RejectReason string `json:"rejectReason,omitempty"`
}

// RemainingQty returns the unfilled portion of the order.
func (o *Order) RemainingQty() fixedpoint.Fixed {
	return o.Quantity.Sub(o.Filled)
}

// IsTerminal returns true when the order can no longer be matched.
func (o *Order) IsTerminal() bool {
	switch o.Status {
	case StatusFilled, StatusCancelled, StatusRejected, StatusExpired:
		return true
	}
	return false
}

// IsBuy is a convenience helper.
func (o *Order) IsBuy() bool { return o.Side == Buy }

// IsMarketMakerAccount reports whether accountID belongs to one of the
// platform's own market-maker desks (bots service), by its wallet-address
// convention — see bots/internal/mm/service.go's walletFor: "mm:<BASE>:
// <market>" (e.g. "mm:BI2X:spot"), lowercase market segment. Not
// user-suppliable: a real user's account is always allocated as
// "DEXUSER_<n>" (Dex-Backend/internal/repo/users.go), so this prefix check
// can't be spoofed by a real user's own account ID.
//
// Used at order-creation time (cmd/engine's /order, /attached-order
// handlers) to set Order.IsMarketMaker — see that field's doc comment for
// why this distinction exists.
func IsMarketMakerAccount(accountID string) bool {
	return strings.HasPrefix(accountID, "mm:")
}

// TradingFeeExemptMarketMaker reports a platform-owned Spot/Futures order.
// The engine sets IsMarketMaker on trusted order-entry paths and persists it
// with the order. Bind that marker to the desk wallet for this specific
// market and base asset: an event-routing flag or a bare mm: prefix is not
// sufficient. Forced liquidation penalties are a separate policy.
func (o *Order) TradingFeeExemptMarketMaker() bool {
	if o == nil || !o.IsMarketMaker || o.InternalLiquidation ||
		(o.Market != Spot && o.Market != Futures) {
		return false
	}
	base, quote, ok := strings.Cut(o.Symbol, "-")
	return ok && base != "" && quote != "" &&
		o.AccountID == "mm:"+strings.ToUpper(base)+":"+strings.ToLower(string(o.Market))
}

// Copy isolates mutable hold and protection snapshots from the live book.
func (o *Order) Copy() *Order {
	if o == nil {
		return nil
	}
	c := *o
	if o.SpotHold != nil {
		hold := *o.SpotHold
		c.SpotHold = &hold
	}
	if o.FuturesHold != nil {
		hold := *o.FuturesHold
		c.FuturesHold = &hold
	}
	if o.ProtectionPlan != nil {
		plan := *o.ProtectionPlan
		c.ProtectionPlan = &plan
	}
	return &c
}
