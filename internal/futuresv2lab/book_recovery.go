//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

// RecoverySnapshot only authorizes reconstruction after validation by the
// signed wallet reader. Verified is not a client order or an approval flag. A
// single runtime owner must fence other writers before it fetches this snapshot.
type RecoverySnapshot struct {
	Version         int                  `json:"version"`
	Symbol          string               `json:"symbol"`
	ThroughSequence int64                `json:"throughSequence"`
	Verified        bool                 `json:"verified"`
	Orders          []RecoveryOrder      `json:"orders"`
	Lots            []RecoveryLot        `json:"lots"`
	Receipts        []RecoveryReceipt    `json:"receipts"`
	Seal            *RecoverySeal        `json:"seal,omitempty"`
	Restriction     *RecoveryRestriction `json:"restriction,omitempty"`
}

// RecoverySeal records the exact attested audit/custody view. It is not a
// lease: callers must maintain their exclusive owner fence through readiness.
type RecoverySeal struct {
	SnapshotID  string `json:"snapshotId"`
	StateDigest string `json:"stateDigest"`
	EventCount  int    `json:"eventCount"`
	ExpiresUnix int64  `json:"expiresUnix"`
}

// RecoveryRestriction is attested only on the dedicated pending-scope
// transcript. It is never an ordinary Book readiness flag or a payout.
type RecoveryRestriction struct {
	WindowID      string `json:"windowId"`
	WindowVersion int64  `json:"windowVersion"`
	PendingCount  int64  `json:"pendingCount"`
	LiabilityRaw  int64  `json:"liabilityRaw"`
	EscrowRaw     int64  `json:"escrowRaw"`
	ProofDigest   string `json:"proofDigest"`
}

func (r RecoveryRestriction) valid(through int64) bool {
	return recoveryID(r.WindowID) && r.WindowVersion > 0 && r.PendingCount > 0 && r.PendingCount <= through && r.LiabilityRaw > 0 &&
		r.EscrowRaw >= r.LiabilityRaw && recoveryHex64.MatchString(r.ProofDigest)
}

type RecoveryReceipt struct {
	Result
	RevenueRaw         int64 `json:"revenueRaw"`
	RecoveredProfitRaw int64 `json:"recoveredProfitRaw"`
	TreasuryRaw        int64 `json:"treasuryRaw"`
	UnfundedRaw        int64 `json:"unfundedRaw"`
}

type RecoveryOrder struct {
	OrderID             string    `json:"orderId"`
	UserID              string    `json:"userId"`
	Side                string    `json:"side"`
	PolicyID            string    `json:"policyId"`
	Version             int64     `json:"version"`
	QuantityRaw         int64     `json:"quantityRaw"`
	OriginalQuantityRaw int64     `json:"originalQuantityRaw"`
	LimitPriceRaw       int64     `json:"limitPriceRaw"`
	MaxPriceRaw         int64     `json:"maxPriceRaw"`
	Leverage            int64     `json:"leverage"`
	RiskRaw             int64     `json:"riskRaw"`
	FeeRaw              int64     `json:"feeRaw"`
	OpeningRaw          int64     `json:"openingRaw"`
	Priority            int64     `json:"priority"`
	TimeInForce         string    `json:"timeInForce"`
	CreatedAt           time.Time `json:"createdAt"`
	UpdatedAt           time.Time `json:"updatedAt"`
}

type RecoveryLot struct {
	LotID            string `json:"lotId"`
	UserID           string `json:"userId"`
	Side             string `json:"side"`
	PolicyID         string `json:"policyId"`
	Version          int64  `json:"version"`
	QuantityRaw      int64  `json:"quantityRaw"`
	EntryNotionalRaw int64  `json:"entryNotionalRaw"`
	RiskRaw          int64  `json:"riskRaw"`
	FeeRaw           int64  `json:"feeRaw"`
}

// ReleaseOpeningLotBase is deterministic for a native order, works for every
// accepted order ID length, and leaves room for the immutable execution ID.
func ReleaseOpeningLotBase(symbol, account, orderID string) string {
	h := sha256.Sum256([]byte(symbol + "\x00" + account + "\x00" + orderID))
	return "v2-lot-" + hex.EncodeToString(h[:20])
}

type RecoveredBook struct {
	markedMu     sync.Mutex
	markedLatest time.Time
	markedPrice  fixedpoint.Fixed
	Engine       *matching.Engine
	Settlement   *Settlement
	lots         map[string]RecoveryLot
}

func (r *RecoveredBook) RecoveredLot(lot string) (RecoveryLot, bool) {
	if r == nil {
		return RecoveryLot{}, false
	}
	v, ok := r.lots[lot]
	return v, ok
}

// RecoveredReduceOnly makes an IOC reducer for one observed lot generation.
// It does not bind or submit it: the owner must serialize intent with matching,
// revalidate the live lot version/quantity, and provide immutable evidence. No
// resting reduce-only order is implied or restored by this fixture.
func (r *RecoveredBook) RecoveredReduceOnly(id, user, lot string, quantity, price fixedpoint.Fixed) (*models.Order, Binding, error) {
	l, ok := r.RecoveredLot(lot)
	if !ok || l.UserID != user || quantity <= 0 || int64(quantity) > l.QuantityRaw || price <= 0 || !recoveryID(id) {
		return nil, Binding{}, errors.New("unproved V2 reduce-only origin")
	}
	side := models.Sell
	if l.Side == "SHORT" {
		side = models.Buy
	}
	b := Binding{OrderID: id, Account: user, LotID: l.LotID, Side: side, Version: l.Version, Remaining: fixedpoint.Fixed(l.QuantityRaw), Reduce: true}
	o := &models.Order{ID: id, AccountID: user, Symbol: r.Settlement.symbol, Market: models.Futures, Type: models.IOC, TimeInForce: models.IOCInForce,
		Side: side, Price: price, Quantity: quantity, ReduceOnly: true, ReduceOnlyGeneration: l.LotID, MarginMode: models.MarginIsolated,
		Status: models.StatusPending, CreatedAt: time.Now()}
	return o, b, nil
}

func recoveryID(s string) bool { return len(s) <= 101 && id.MatchString(s) }

// RestoreVerifiedBook publishes nothing and returns no engine on error. The
// native book sorts by time priority; epoch+nanos is a deterministic encoding of
// the durable monotonic priority rank (not a customer wall-clock timestamp).
func RestoreVerifiedBook(ctx context.Context, s RecoverySnapshot, writer EvidenceWriter, client *Client) (*RecoveredBook, error) {
	if s.Restriction != nil {
		return nil, ErrMarketWindowProof
	}
	return restoreVerifiedBook(ctx, s, writer, client, false)
}

func restoreVerifiedBook(ctx context.Context, s RecoverySnapshot, writer EvidenceWriter, client *Client, halted bool) (*RecoveredBook, error) {
	if (s.Restriction != nil) != halted || (halted && (s.Seal == nil || s.Seal.ExpiresUnix <= time.Now().Unix() || !s.Restriction.valid(s.ThroughSequence))) {
		return nil, ErrMarketWindowProof
	}
	if !s.Verified || s.Version != 2 || !recoveryID(s.Symbol) || s.ThroughSequence < 0 || s.ThroughSequence >= math.MaxInt64 || len(s.Orders) > 20000 || len(s.Lots) > 20000 {
		return nil, errors.New("unverified V2 book snapshot")
	}
	x, e := NewSettlement(ctx, s.Symbol, writer, client)
	if e != nil {
		return nil, e
	}
	orders := make([]*models.Order, 0, len(s.Orders))
	seen := make(map[string]*models.Order, len(s.Orders))
	priority := make(map[int64]bool, len(s.Orders))
	lots := make(map[string]RecoveryLot, len(s.Lots))
	var bestBuy, bestSell int64
	for _, row := range s.Orders {
		if !recoveryID(row.OrderID) || !recoveryID(row.UserID) || !recoveryID(row.PolicyID) || seen[row.OrderID] != nil || priority[row.Priority] ||
			row.Priority <= 0 || row.Priority > s.ThroughSequence || row.TimeInForce != "GTC" || row.Version < 1 || row.Version >= math.MaxInt64 ||
			row.QuantityRaw <= 0 || row.OriginalQuantityRaw < row.QuantityRaw || row.LimitPriceRaw <= 0 || row.MaxPriceRaw < row.LimitPriceRaw ||
			row.RiskRaw <= 0 || row.FeeRaw < 0 || row.OpeningRaw < 0 || row.Leverage < 1 || row.Leverage > 100000 {
			return nil, fmt.Errorf("invalid or unproved V2 resting order %s", row.OrderID)
		}
		// OPEN version 1 has no fills; subsequent open revisions represent
		// committed fills. Amend/restated-priority is not part of this mode.
		if (row.Version == 1) != (row.QuantityRaw == row.OriginalQuantityRaw) {
			return nil, fmt.Errorf("V2 order revision disagrees with filled size %s", row.OrderID)
		}
		side := models.Buy
		if row.Side == "SHORT" {
			side = models.Sell
			if bestSell == 0 || row.LimitPriceRaw < bestSell {
				bestSell = row.LimitPriceRaw
			}
		} else if row.Side == "LONG" && row.MaxPriceRaw == row.LimitPriceRaw {
			bestBuy = max(bestBuy, row.LimitPriceRaw)
		} else {
			return nil, fmt.Errorf("invalid V2 order direction or bound %s", row.OrderID)
		}
		status := models.StatusOpen
		filled := row.OriginalQuantityRaw - row.QuantityRaw
		if filled != 0 {
			status = models.StatusPartiallyFilled
		}
		rank := time.Unix(0, row.Priority).UTC()
		o := &models.Order{
			ID: row.OrderID, AccountID: row.UserID, Symbol: s.Symbol, Market: models.Futures,
			Type: models.Limit, TimeInForce: models.GTC, Side: side, Status: status,
			MarginMode: models.MarginIsolated, Leverage: int(row.Leverage), QuoteCurrency: "BI2XUSD",
			Price: fixedpoint.Fixed(row.LimitPriceRaw), Quantity: fixedpoint.Fixed(row.OriginalQuantityRaw), Filled: fixedpoint.Fixed(filled),
			PriorityAt: rank, CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt,
		}
		e = x.Bind(Binding{OrderID: o.ID, Account: o.AccountID, LotID: ReleaseOpeningLotBase(s.Symbol, o.AccountID, o.ID),
			Side: side, Version: row.Version, Remaining: fixedpoint.Fixed(row.QuantityRaw)})
		if e != nil {
			return nil, e
		}
		orders = append(orders, o)
		seen[o.ID] = o
		priority[row.Priority] = true
	}
	if bestBuy != 0 && bestSell != 0 && bestBuy >= bestSell {
		return nil, errors.New("refusing a crossed restored V2 book")
	}
	for _, l := range s.Lots {
		if !recoveryID(l.LotID) || !recoveryID(l.UserID) || !recoveryID(l.PolicyID) || l.Version < 1 || l.Version >= math.MaxInt64 ||
			l.QuantityRaw <= 0 || l.EntryNotionalRaw <= 0 || l.RiskRaw <= 0 || l.FeeRaw < 0 || (l.Side != "LONG" && l.Side != "SHORT") {
			return nil, fmt.Errorf("invalid V2 lot %s", l.LotID)
		}
		if _, dupe := lots[l.LotID]; dupe {
			return nil, errors.New("duplicate recovered V2 lot")
		}
		lots[l.LotID] = l
	}
	// Wallet journal sequence orders its financial transitions. It is not the
	// native event sequence, so no event/stream restart claim is made here.
	b := x.NewBook()
	if halted {
		b.Halt()
	}
	if e = b.Restore(orders); e != nil {
		b.Stop()
		return nil, e
	}
	actual := b.AllOrders()
	if len(actual) != len(orders) {
		b.Stop()
		return nil, errors.New("V2 book reconstruction omitted orders")
	}
	for _, o := range actual {
		want := seen[o.ID]
		if want == nil || o.AccountID != want.AccountID || o.Side != want.Side || o.Status != want.Status || o.Price != want.Price ||
			o.Quantity != want.Quantity || o.Filled != want.Filled || !o.PriorityAt.Equal(want.PriorityAt) || !o.CreatedAt.Equal(want.CreatedAt) || !o.UpdatedAt.Equal(want.UpdatedAt) {
			b.Stop()
			return nil, errors.New("V2 book reconstruction changed durable order terms")
		}
	}
	return &RecoveredBook{Engine: b, Settlement: x, lots: lots}, nil
}
