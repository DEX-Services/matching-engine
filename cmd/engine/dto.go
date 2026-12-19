package main

import (
	"time"

	"github.com/dex/matching-engine/internal/models"
)

// DepthLevel is one aggregated price level in an order book snapshot.
type DepthLevel struct {
	Price string `json:"price"`
	Size  string `json:"size"`
	Total string `json:"total"`
}

// DepthResponse is the payload for GET /depth.
type DepthResponse struct {
	Symbol string       `json:"symbol"`
	Market string       `json:"market"`
	Bids   []DepthLevel `json:"bids"`
	Asks   []DepthLevel `json:"asks"`
}

// TradeDTO is one trade in a GET /trades response.
type TradeDTO struct {
	ID        string `json:"id"`
	Symbol    string `json:"symbol"`
	Market    string `json:"market"`
	Price     string `json:"price"`
	Quantity  string `json:"quantity"`
	Side      string `json:"side"`      // taker side: BUY or SELL
	Timestamp int64  `json:"timestamp"` // unix millis
}

// TradesResponse is the payload for GET /trades.
type TradesResponse struct {
	Symbol string     `json:"symbol"`
	Market string     `json:"market"`
	Trades []TradeDTO `json:"trades"`
}

// OrderResponse is the payload for POST /order and POST /cancel. TradeIDs lists
// the trades produced by this request, so a client can reconcile its fills.
type OrderResponse struct {
	OrderID  string   `json:"orderId"`
	Status   string   `json:"status"`
	Filled   string   `json:"filled"`
	Trades   int      `json:"trades"`
	TradeIDs []string `json:"tradeIds,omitempty"`
}

// OrderStatusResponse is the payload for GET /order/status. Found reports
// whether the order is known at all (live book or durable record); resting is
// true only while it is still in the live book. Callers use Filled to account
// the real filled quantity instead of assuming a vanished order filled in full.
type OrderStatusResponse struct {
	OrderID string `json:"orderId"`
	Found   bool   `json:"found"`
	Resting bool   `json:"resting"`
	Status  string `json:"status"`
	Filled  string `json:"filled"`
}

// OpenOrderDTO is one resting order in a GET /orders response.
type OpenOrderDTO struct {
	Type          string `json:"type"`
	StopPrice     string `json:"stopPrice,omitempty"`
	ReduceOnly    bool   `json:"reduceOnly"`
	Leverage      int    `json:"leverage,omitempty"`
	MarginMode    string `json:"marginMode,omitempty"`
	HasProtection bool   `json:"hasProtection"`
	ID            string `json:"id"`
	Symbol        string `json:"symbol"`
	Market        string `json:"market"`
	Side          string `json:"side"`
	Price         string `json:"price"`
	Qty           string `json:"qty"`
	Filled        string `json:"filled"`
	Status        string `json:"status"`
	AmendVersion  string `json:"amendVersion,omitempty"`
	// GroupID/GroupRole are set only for a take-profit or stop-loss leg
	// belonging to an attached order group (see internal/attached), so the
	// frontend can show its TP/SL lifecycle instead of listing it as an
	// ordinary standalone order. Empty for regular orders.
	GroupID   string `json:"groupId,omitempty"`
	GroupRole string `json:"groupRole,omitempty"` // "TP" | "SL"
}

// The order-history projection does not contain these executable terms.
// Surface only what the owner needs for a safe cancel-and-replace; never
// expose the internal lock or position-generation fields.
func openOrderDTO(o *models.Order) OpenOrderDTO {
	dto := OpenOrderDTO{
		ID: o.ID, Symbol: o.Symbol, Market: string(o.Market), Side: string(o.Side),
		Type: string(o.Type), Price: o.Price.String(), Qty: o.Quantity.String(),
		Filled: o.Filled.String(), Status: string(o.Status), ReduceOnly: o.ReduceOnly,
		Leverage: o.Leverage, MarginMode: o.MarginMode,
		GroupID: o.GroupID, GroupRole: o.GroupRole,
		HasProtection: o.ProtectionPlan != nil || o.AttachedParentID != "" || o.GroupID != "",
	}
	if o.Type == models.Stop {
		dto.StopPrice = o.StopPrice.String()
	}
	if o.Market == models.Spot && o.Type == models.Limit && o.SpotHold != nil &&
		!dto.HasProtection && !o.ReduceOnly && !o.IsMarketMaker && !o.UpdatedAt.IsZero() {
		dto.AmendVersion = o.UpdatedAt.UTC().Format(time.RFC3339Nano)
	}
	return dto
}

// OrdersResponse is the payload for GET /orders.
type OrdersResponse struct {
	Orders []OpenOrderDTO `json:"orders"`
}

type OrderHistoryResponse struct {
	Orders     []OrderHistoryDTO `json:"orders"`
	NextCursor string            `json:"nextCursor,omitempty"`
}
type OrderHistoryDTO struct {
	ID           string `json:"id"`
	Symbol       string `json:"symbol"`
	Market       string `json:"market"`
	Side         string `json:"side"`
	Type         string `json:"type"`
	Price        string `json:"price"`
	Quantity     string `json:"quantity"`
	Filled       string `json:"filled"`
	Status       string `json:"status"`
	RejectReason string `json:"rejectReason,omitempty"`
	// AvgFillPrice/FeePaid are aggregated across every fill that settled this
	// order (an order can be partially filled at several prices, each with
	// its own maker/taker fee). Both are "0" for an order with no fills.
	AvgFillPrice string `json:"avgFillPrice"`
	FeePaid      string `json:"feePaid"`
	CreatedAt    string `json:"createdAt"`
	UpdatedAt    string `json:"updatedAt"`
}

// FillsResponse is the payload for GET /fills.
type FillsResponse struct {
	Fills      []FillDTO `json:"fills"`
	NextCursor string    `json:"nextCursor,omitempty"`
}

// FillDTO is one individual trade execution belonging to the caller's
// account — the fill-level complement to OrderHistoryDTO's per-order
// aggregates.
type FillDTO struct {
	TradeID    string `json:"tradeId"`
	OrderID    string `json:"orderId"`
	Symbol     string `json:"symbol"`
	Market     string `json:"market"`
	Side       string `json:"side"`
	Price      string `json:"price"`
	Quantity   string `json:"quantity"`
	FeePaid    string `json:"feePaid"`
	ExecutedAt string `json:"executedAt"`
}

// BalanceResponse is the payload for GET /admin/balance.
type BalanceResponse struct {
	Account   string `json:"account"`
	Asset     string `json:"asset"`
	Balance   string `json:"balance"`
	Reserved  string `json:"reserved"`
	Available string `json:"available"`
}

// FuturesPositionDTO is one open futures position in a GET /positions response.
type FuturesPositionDTO struct {
	Symbol             string `json:"symbol"`
	Side               string `json:"side"`
	Size               string `json:"size"`
	EntryPrice         string `json:"entryPrice"`
	MarkPrice          string `json:"markPrice"`
	Margin             string `json:"margin"`
	Leverage           int    `json:"leverage"`
	MarginMode         string `json:"marginMode"`
	UnrealizedPnl      string `json:"unrealizedPnl"`
	LiquidationPending bool   `json:"liquidationPending,omitempty"`
}

// FundingHistoryResponse is the payload for GET /funding-history.
type FundingHistoryResponse struct {
	Payments   []FundingPaymentDTO `json:"payments"`
	NextCursor string              `json:"nextCursor,omitempty"`
}

// FundingPaymentDTO is one persisted funding settlement.
type FundingPaymentDTO struct {
	Symbol    string `json:"symbol"`
	Rate      string `json:"rate"`
	Amount    string `json:"amount"`
	CreatedAt string `json:"createdAt"`
}

// PnlHistoryResponse is the payload for GET /pnl-history.
type PnlHistoryResponse struct {
	Entries    []RealizedPnlDTO `json:"entries"`
	NextCursor string           `json:"nextCursor,omitempty"`
}

// RealizedPnlDTO is one persisted position-closing settlement (full or
// partial). IsLiquidation marks a forced close; this engine has no separate
// liquidation-fee concept — a liquidation pays the same taker fee as any
// other close, already reflected in the fee on the underlying fill.
type RealizedPnlDTO struct {
	Symbol         string `json:"symbol"`
	ClosedQty      string `json:"closedQty"`
	Pnl            string `json:"pnl"`
	MarginReturned string `json:"marginReturned"`
	IsLiquidation  bool   `json:"isLiquidation"`
	CreatedAt      string `json:"createdAt"`
}

// OptionsPositionDTO is one open options position in a GET /positions response.
type OptionsPositionDTO struct {
	Symbol      string `json:"symbol"`
	OptionType  string `json:"optionType"`
	StrikePrice string `json:"strikePrice"`
	Expiry      string `json:"expiry"`
	Size        string `json:"size"`
	Premium     string `json:"premium"`
}

// PositionsResponse is the payload for GET /positions.
type PositionsResponse struct {
	Futures []FuturesPositionDTO `json:"futures"`
	Options []OptionsPositionDTO `json:"options"`
	// OptionsGreeks is the account's aggregate options risk across every
	// open options position — each position's per-contract Greeks (from
	// Black-Scholes, priced against the live underlying mark and the vol
	// surface/flat-vol fallback), weighted by signed size and summed. Zero-
	// valued (all fields 0) when the account holds no options positions.
	OptionsGreeks PortfolioGreeksDTO `json:"optionsGreeks"`
}

// PortfolioGreeksDTO is one account's aggregate options Greeks across all its
// open positions — the roadmap's "Greeks-aware risk numbers" item (Phase 2
// item 4). Delta/Gamma/Vega are dimensionless-per-unit-underlying sums (a
// portfolio Delta of 5 behaves like being long 5 units of the underlying for
// small moves); Theta is aggregate daily time decay in quote currency.
type PortfolioGreeksDTO struct {
	Delta float64 `json:"delta"`
	Gamma float64 `json:"gamma"`
	Theta float64 `json:"theta"`
	Vega  float64 `json:"vega"`
}

// OptionChainEntry is one contract's live quote/greeks in a GET /option-chain response.
type OptionChainEntry struct {
	Symbol     string  `json:"symbol"`
	OptionType string  `json:"optionType"`
	Strike     string  `json:"strike"`
	Expiry     string  `json:"expiry"`
	Bid        string  `json:"bid"`
	Ask        string  `json:"ask"`
	Mid        string  `json:"mid"`
	IV         float64 `json:"iv"`
	Delta      float64 `json:"delta"`
	Gamma      float64 `json:"gamma"`
	Theta      float64 `json:"theta"`
	Vega       float64 `json:"vega"`
	Rho        float64 `json:"rho"`
}

// OptionChainResponse is the payload for GET /option-chain.
type OptionChainResponse struct {
	Underlying string             `json:"underlying"`
	Spot       string             `json:"spot"`
	Chain      []OptionChainEntry `json:"chain"`
	// MakerFeePct / TakerFeePct are the underlying's real configured options
	// fee (from symbol_configs, market=OPTIONS), as a percentage string —
	// same convention as MarketMetadata.MakerFeePct/TakerFeePct. Added so the
	// frontend can price options orders off the real per-instrument fee
	// instead of a hardcoded 0.001 literal (see TradePanel.tsx's feeRate).
	MakerFeePct string `json:"makerFeePct"`
	TakerFeePct string `json:"takerFeePct"`
}

// TickerResponse is the payload for GET /ticker. All price fields are
// order-book-derived (best bid/ask/mid) or settlement-derived (mark price,
// funding) — there is no 24h high/low/volume here, since the engine doesn't
// track rolling windows; the frontend gets those from the price-fetcher's
// Redis-backed index feed instead (see bots' /index/{base} endpoint).
type TickerResponse struct {
	// Futures-only matched position size, in base units. Empty is unavailable.
	OpenInterestQuantity string `json:"openInterestQuantity,omitempty"`
	Symbol               string `json:"symbol"`
	Market               string `json:"market"`
	BestBid              string `json:"bestBid"`
	BestAsk              string `json:"bestAsk"`
	MidPrice             string `json:"midPrice"`
	// MarkPrice is the blended price liquidation and funding are computed
	// against — order-book mid for spot, exchange-standard blend for
	// futures. Equal to MidPrice for markets where no separate blend exists.
	MarkPrice string `json:"markPrice"`
	// IndexPrice is only populated for FUTURES: the underlying spot market's
	// own mark price, i.e. what funding is computed against. Empty for
	// SPOT/OPTIONS, where there is no separate index.
	IndexPrice string `json:"indexPrice,omitempty"`
	Spread     string `json:"spread"`
	// FundingRatePct is only populated for FUTURES: the rate that WOULD be
	// applied at the next funding settlement given the current mark/index
	// spread (mirrors settlement/funding.go's own computation and cap, but
	// does not apply anything — this is a preview, not a payment). Empty for
	// SPOT/OPTIONS.
	FundingRatePct string `json:"fundingRatePct,omitempty"`
	// MakerFeePct / TakerFeePct come straight from the symbol's real fee
	// config (symbol_configs.maker_fee/taker_fee) rather than being
	// approximated client-side.
	MakerFeePct string `json:"makerFeePct,omitempty"`
	TakerFeePct string `json:"takerFeePct,omitempty"`
	// MaintenanceMarginRatePct is only populated for FUTURES — the real,
	// live MMR from symbol_configs, so the frontend's liquidation-price
	// preview can stop hardcoding it.
	MaintenanceMarginRatePct string `json:"maintenanceMarginRatePct,omitempty"`
	// Rolling 24h stats from the engine's trade window. Empty/Has24hData=false
	// until the engine has seen trades in the window. These ride along on the
	// periodic TICKER WebSocket frame so the market list needs no separate
	// /market-summary polling; the REST /ticker and /market-summary endpoints
	// return the same fields as a fallback.
	Change24hPct string `json:"change24hPct,omitempty"`
	Volume24h    string `json:"volume24h,omitempty"`
	Has24hData   bool   `json:"has24hData,omitempty"`
}
