// Package clientorder makes order submission exactly-once per
// (account, clientOrderId). A request's fingerprint is a versioned canonical
// JSON encoding of every field that changes how the order executes or
// settles. Numeric fields are encoded as their fixed-point integers, so
// equivalent spellings ("1", "1.0", "1.000000") produce the same fingerprint.
// JSON string encoding removes any delimiter ambiguity.
package clientorder

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

// FingerprintVersion is bumped whenever the canonical layout changes. It is
// part of the hashed payload, so fingerprints from different versions never
// compare equal.
const FingerprintVersion = 1

// Extras carries request inputs that are not stored on models.Order but do
// change behavior: the market-order slippage cap and the attached TP/SL legs.
type Extras struct {
	Attached bool
	// Slippage is the raw slippageBps query value. Empty means no cap.
	Slippage string
	// TakeProfit and StopLoss are set only for attached-order requests.
	TakeProfitPresent bool
	TakeProfitPrice   fixedpoint.Fixed
	StopLossPresent   bool
	StopLossPrice     fixedpoint.Fixed
}

type legJSON struct {
	Symbol string `json:"symbol"`
	Ratio  int    `json:"ratio"`
}

type canonical struct {
	V            int       `json:"v"`
	Symbol       string    `json:"symbol"`
	Market       string    `json:"market"`
	Side         string    `json:"side"`
	Type         string    `json:"type"`
	TimeInForce  string    `json:"timeInForce"`
	Price        int64     `json:"price"`
	Quantity     int64     `json:"quantity"`
	Budget       int64     `json:"budget"`
	StopPrice    int64     `json:"stopPrice"`
	ReduceOnly   bool      `json:"reduceOnly"`
	Leverage     int64     `json:"leverage"`
	MarginMode   string    `json:"marginMode"`
	Quote        string    `json:"quoteCurrency"`
	OptionType   string    `json:"optionType"`
	Strike       int64     `json:"strikePrice"`
	ExpiryNano   int64     `json:"expiryUnixNano"`
	ComboLegs    []legJSON `json:"comboLegs"`
	Attached     bool      `json:"attached"`
	Slippage     *int64    `json:"slippage"`
	TakeProfit   *int64    `json:"takeProfit"`
	StopLoss     *int64    `json:"stopLoss"`
	SpotMaxPrice *int64    `json:"spotMaxPrice,omitempty"`
	SpotMaxSpend *int64    `json:"spotMaxSpend,omitempty"`

	SpotBudgetBuy bool `json:"spotBudgetBuy,omitempty"`
}

// Fingerprint returns the canonical fingerprint of a request. It fails only
// when Extras.Slippage is not a valid number, because an unparseable value
// cannot be compared reliably.
func Fingerprint(o *models.Order, ex Extras) (string, error) {
	c := canonical{
		V:           FingerprintVersion,
		Symbol:      o.Symbol,
		Market:      string(o.Market),
		Side:        string(o.Side),
		Type:        string(o.Type),
		TimeInForce: string(o.TimeInForce),
		Price:       int64(o.Price),
		Quantity:    int64(o.Quantity),
		Budget:      int64(o.Budget),
		StopPrice:   int64(o.StopPrice),
		ReduceOnly:  o.ReduceOnly,
		Leverage:    int64(o.Leverage),
		MarginMode:  o.MarginMode,
		Quote:       o.QuoteCurrency,
		OptionType:  string(o.OptionType),
		Strike:      int64(o.StrikePrice),
		ExpiryNano:  expiryNano(o.Expiry),
		ComboLegs:   make([]legJSON, 0, len(o.ComboLegs)),
		Attached:    ex.Attached,

		SpotBudgetBuy: o.SpotBudgetBuy,
	}
	for _, guard := range []struct {
		raw  string
		dest **int64
	}{
		{o.SpotMaxPrice, &c.SpotMaxPrice}, {o.SpotMaxSpend, &c.SpotMaxSpend},
	} {
		if guard.raw != "" {
			v, err := fixedpoint.FromString(guard.raw)
			if err != nil {
				return "", fmt.Errorf("invalid Spot order cap: %w", err)
			}
			raw := int64(v)
			*guard.dest = &raw
		}
	}
	for _, l := range o.ComboLegs {
		c.ComboLegs = append(c.ComboLegs, legJSON{Symbol: l.Symbol, Ratio: l.Ratio})
	}
	if ex.Slippage != "" {
		v, err := fixedpoint.FromString(ex.Slippage)
		if err != nil {
			return "", fmt.Errorf("slippageBps %q: %w", ex.Slippage, err)
		}
		n := int64(v)
		c.Slippage = &n
	}
	if ex.TakeProfitPresent {
		n := int64(ex.TakeProfitPrice)
		c.TakeProfit = &n
	}
	if ex.StopLossPresent {
		n := int64(ex.StopLossPrice)
		c.StopLoss = &n
	}
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(payload)
	return fmt.Sprintf("v%d:%s", FingerprintVersion, hex.EncodeToString(sum[:])), nil
}

func expiryNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}
