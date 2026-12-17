package models

import (
	"fmt"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/google/uuid"
)

// ProtectionIntent is the immutable work created with a parent settlement.
// It retains only what is needed to arm this one fill's protection.
type ProtectionIntent struct {
	ID         string           `json:"id"`
	TradeID    string           `json:"tradeId"`
	Account    string           `json:"account"`
	Symbol     string           `json:"symbol"`
	Market     MarketType       `json:"market"`
	Side       OrderSide        `json:"side"`
	Parent     string           `json:"parent"`
	Plan       ProtectionPlan   `json:"plan"`
	Size       fixedpoint.Fixed `json:"size"`
	Generation string           `json:"generation,omitempty"`
}

func ProtectionID(parent, trade, role string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("dex-protection:"+parent+":"+trade+":"+role)).String()
}

func NewProtectionIntent(order *Order, trade string, opened OpenedProtection) (ProtectionIntent, bool) {
	if order == nil || order.ProtectionPlan == nil || !opened.Quantity.IsPositive() {
		return ProtectionIntent{}, false
	}
	return ProtectionIntent{
		ID: ProtectionID(order.ID, trade, "group"), TradeID: trade, Account: order.AccountID,
		Symbol: order.Symbol, Market: order.Market, Side: order.Side, Parent: order.ID,
		Plan: *order.ProtectionPlan, Size: opened.Quantity, Generation: opened.Generation,
	}, true
}

func (p ProtectionIntent) Validate() error {
	if p.ID != ProtectionID(p.Parent, p.TradeID, "group") || p.Account == "" || p.Parent == "" ||
		p.TradeID == "" || p.Symbol == "" || !p.Size.IsPositive() ||
		(!p.Plan.TakeProfit.IsPositive() && !p.Plan.StopLoss.IsPositive()) ||
		p.Plan.TakeProfit.IsNegative() || p.Plan.StopLoss.IsNegative() {
		return fmt.Errorf("invalid protection intent %q", p.ID)
	}
	if (p.Market == Spot && p.Side == Buy && p.Generation == "") ||
		(p.Market == Futures && (p.Side == Buy || p.Side == Sell) && p.Generation != "") {
		return nil
	}
	return fmt.Errorf("unproven market, side or position for protection %q", p.ID)
}
