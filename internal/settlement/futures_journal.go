package settlement

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/settlejournal"
)

// ErrAccountBlocked means a settlement touches an account whose earlier
// backend outcome is uncertain. Trading for that account stays rejected until
// recovery proves the outcome or an operator resolves the journal row.
var ErrAccountBlocked = errors.New("futures settle: account blocked pending settlement reconciliation")

// fillFinalizeAttempts bounds the in-process retries of the atomic fill call.
// Every attempt reuses the same idempotency key, so a retry replays rather
// than applies twice.
const fillFinalizeAttempts = 5

// SetJournal enables durable settlement journaling. Batches settled after this
// call persist their complete intent before the in-memory commit and send one
// atomic backend fill call under a stable effect ID.
func (f *FuturesSettlement) SetJournal(j *settlejournal.Store) {
	f.journal = j
}

// WaitFinalized blocks until every in-flight journaled finalization has
// reached a durable outcome (applied or blocked). Tests and shutdown use it.
func (f *FuturesSettlement) WaitFinalized() {
	f.finalizers.Wait()
}

// BlockedAccounts returns the accounts currently refused for settlement.
func (f *FuturesSettlement) BlockedAccounts() []string {
	f.blockedMu.Lock()
	defer f.blockedMu.Unlock()
	out := make([]string, 0, len(f.blocked))
	for a := range f.blocked {
		out = append(out, a)
	}
	for a := range f.restartHeld {
		if _, seen := f.blocked[a]; !seen {
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return out
}

// AccountBlocked reports whether the account is refused for new trading until
// settlement reconciliation resolves its uncertain effect.
func (f *FuturesSettlement) AccountBlocked(account string) bool {
	f.blockedMu.Lock()
	defer f.blockedMu.Unlock()
	return f.accountBlockedLocked(account)
}

func (f *FuturesSettlement) checkNotBlocked(accounts []string) error {
	f.blockedMu.Lock()
	defer f.blockedMu.Unlock()
	for _, a := range accounts {
		if f.accountBlockedLocked(a) {
			return fmt.Errorf("%w: %s", ErrAccountBlocked, a)
		}
	}
	return nil
}

func (f *FuturesSettlement) accountBlockedLocked(account string) bool {
	_, blocked := f.blocked[account]
	_, needsRepair := f.restartHeld[account]
	return blocked || needsRepair
}

func (f *FuturesSettlement) holdUntilRestart(accounts []string) {
	f.blockedMu.Lock()
	defer f.blockedMu.Unlock()
	if f.restartHeld == nil {
		f.restartHeld = make(map[string]struct{})
	}
	for _, account := range accounts {
		f.restartHeld[account] = struct{}{}
	}
}

func (f *FuturesSettlement) blockAccounts(accounts []string) {
	f.blockedMu.Lock()
	defer f.blockedMu.Unlock()
	if f.blocked == nil {
		f.blocked = make(map[string]struct{})
	}
	for _, a := range accounts {
		f.blocked[a] = struct{}{}
	}
}

func (f *FuturesSettlement) unblockAccounts(accounts []string) {
	f.blockedMu.Lock()
	defer f.blockedMu.Unlock()
	for _, a := range accounts {
		delete(f.blocked, a)
	}
}

// intentPayload is the exact fill intent persisted before settlement. Replay
// sends these legs and fees under the stored effect ID, never recomputed ones.
type intentPayload struct {
	Legs     []backendclient.FillLeg `json:"legs"`
	Fees     []backendclient.FillFee `json:"fees"`
	TradeIDs []string                `json:"trade_ids,omitempty"`
	// Post is the state of the orders and positions this effect leaves behind.
	// Recovery applies it to a state store that is missing the effect, so an
	// engine that died after the backend committed can be repaired from
	// evidence instead of being held.
	Post       *PostState                `json:"post,omitempty"`
	Protection []models.ProtectionIntent `json:"protection,omitempty"`
}

// PostState is the order and position state after an effect.
type PostState struct {
	Orders          []PostOrder    `json:"orders"`
	Positions       []PostPosition `json:"positions"`
	ForcedReduction bool           `json:"forced_reduction,omitempty"`
}

// PostOrder is an order's fill state after an effect.
type PostOrder struct {
	ID                   string             `json:"id"`
	Filled               fixedpoint.Fixed   `json:"filled"`
	Status               models.OrderStatus `json:"status"`
	Quantity             *fixedpoint.Fixed  `json:"quantity,omitempty"`
	Type                 models.OrderType   `json:"type,omitempty"`
	SpotHoldRemaining    *fixedpoint.Fixed  `json:"spotHoldRemaining,omitempty"`
	FuturesHoldRemaining *fixedpoint.Fixed  `json:"futuresHoldRemaining,omitempty"`
}

// PostPosition is a position after an effect. Position is nil when closed.
type PostPosition struct {
	Key      string    `json:"key"`
	Position *Position `json:"position,omitempty"`
}

// batchEffectID derives a stable effect ID from the trade IDs of the batch, so
// the same batch always maps to the same journal row and backend key.
func batchEffectID(trades []*models.Trade) string {
	ids := make([]string, 0, len(trades))
	for _, t := range trades {
		ids = append(ids, t.ID)
	}
	sum := sha256.Sum256([]byte(strings.Join(ids, "|")))
	return "settle-batch:" + hex.EncodeToString(sum[:])
}

func encodeIntent(legs []backendclient.FillLeg, fees []backendclient.FillFee) (payload, fingerprint string, err error) {
	return encodeIntentWithTrades(legs, fees, nil, nil, nil)
}

// encodeIntentWithTrades also records the trade IDs the effect settles, so a
// restart can prove that the restored order state includes every settled fill.
func encodeIntentWithTrades(legs []backendclient.FillLeg, fees []backendclient.FillFee, tradeIDs []string, post *PostState, protection []models.ProtectionIntent) (payload, fingerprint string, err error) {
	raw, err := json.Marshal(intentPayload{Legs: legs, Fees: fees, TradeIDs: tradeIDs, Post: post, Protection: protection})
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(raw)
	return string(raw), hex.EncodeToString(sum[:]), nil
}

// journalBegin durably records the intent. It is called after the in-memory
// legs are built and before the ledger commit. An existing row for the effect
// means this batch was already settled or is in progress, so it is refused.
func (f *FuturesSettlement) journalBegin(effectID string, accounts []string, tradeIDs []string, post *PostState, legs []backendclient.FillLeg, fees []backendclient.FillFee, protection []models.ProtectionIntent) error {
	payload, fp, err := encodeIntentWithTrades(legs, fees, tradeIDs, post, protection)
	if err != nil {
		return fmt.Errorf("futures journal encode: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	inserted, state, err := f.journal.BeginWithProtection(ctx, effectID, accounts, fp, payload, protection)
	if err != nil {
		return fmt.Errorf("futures journal begin: %w", err)
	}
	if !inserted {
		return fmt.Errorf("futures journal: effect %s already recorded in state %s", effectID, state)
	}
	return nil
}

// journalAbort records that the in-memory commit failed after the intent was
// persisted. No backend effect was ever sent, so the row must not replay. If
// the abort itself cannot be recorded, the accounts are blocked in memory and
// the row stays pending for operator reconciliation.
func (f *FuturesSettlement) journalAbort(effectID string, accounts []string, cause error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := f.journal.MarkAborted(ctx, effectID, cause.Error()); err != nil {
		slog.Error("futures journal: abort not recorded; blocking accounts", "effect", effectID, "err", err)
		f.blockAccounts(accounts)
	}
}

// finalizeFill sends the atomic fill call in the background and records its
// durable outcome. Exhausted retries block the affected accounts rather than
// leaving the in-memory ledger and backend silently diverged.
func (f *FuturesSettlement) finalizeFill(effectID string, accounts []string, legs []backendclient.FillLeg, fees []backendclient.FillFee) {
	f.finalizers.Add(1)
	f.openInterestPending.Add(1)
	go func() {
		defer f.finalizers.Done()
		defer f.openInterestPending.Add(-1)
		err := f.sendFill(effectID, legs, fees)
		if err == nil {
			f.markApplied(effectID, accounts)
			return
		}
		slog.Error("futures settlement: outcome uncertain, blocking accounts", "effect", effectID, "err", err)
		f.blockAccounts(accounts)
		f.markBlocked(effectID, err.Error())
	}()
}

func (f *FuturesSettlement) sendFill(effectID string, legs []backendclient.FillLeg, fees []backendclient.FillFee) error {
	if len(legs) == 0 && len(fees) == 0 {
		// Valid zero-equity settles can change only the position. Keep the
		// journaled post-state without a fake wallet call or amount.
		return nil
	}
	var err error
	for attempt := 0; attempt < fillFinalizeAttempts; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(100<<uint(attempt)) * time.Millisecond)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err = f.backend.SettleFillIdempotent(ctx, legs, fees, effectID)
		cancel()
		if err == nil {
			return nil
		}
	}
	return err
}

func (f *FuturesSettlement) markApplied(effectID string, accounts []string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := f.journal.MarkApplied(ctx, effectID); err != nil {
		// The backend already applied the effect, so the accounts stay blocked
		// until the row is reconciled. Recovery re-sends the same key, which
		// the backend replays as a no-op.
		slog.Error("futures journal: applied not recorded; keeping accounts blocked", "effect", effectID, "err", err)
		f.blockAccounts(accounts)
		return
	}
	f.unblockAccountsIfResolved(accounts)
}

func (f *FuturesSettlement) markBlocked(effectID, detail string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := f.journal.MarkBlocked(ctx, effectID, detail); err != nil {
		slog.Error("futures journal: blocked not recorded", "effect", effectID, "err", err)
	}
}

// unblockAccountsIfResolved clears only accounts with no remaining unresolved
// journal row. Journaled batches for the same account may still be pending.
func (f *FuturesSettlement) unblockAccountsIfResolved(accounts []string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	open, err := f.journal.BlockedAccounts(ctx)
	if err != nil {
		slog.Error("futures journal: cannot check open rows; keeping accounts blocked", "err", err)
		return
	}
	var clear []string
	for _, a := range accounts {
		if _, stillOpen := open[a]; !stillOpen {
			clear = append(clear, a)
		}
	}
	f.unblockAccounts(clear)
}

// ReplayEffect re-sends one unresolved journal row under its original effect
// ID and fingerprint, for operator-triggered reconciliation. The backend
// treats the same key as a no-op if it already applied the effect, so this
// cannot apply an amount twice. Applied rows are refused.
func (f *FuturesSettlement) ReplayEffect(ctx context.Context, effectID string) error {
	if strings.HasPrefix(effectID, fundingPrefix) {
		return fmt.Errorf("funding is retried by the scheduler or during startup before balance backfill")
	}
	if f.journal == nil {
		return fmt.Errorf("futures replay: no journal configured")
	}
	e, err := f.journal.Get(ctx, effectID)
	if err != nil {
		return err
	}
	if e.State == settlejournal.StateApplied || e.State == settlejournal.StateAborted {
		return fmt.Errorf("settlement replay: effect %s is %s", effectID, e.State)
	}
	if !strings.HasPrefix(e.EffectID, spotJournalPrefix) {
		_, post, decodeErr := DecodeIntent(e.Payload)
		if decodeErr != nil {
			return fmt.Errorf("settlement replay: cannot validate post-state: %w", decodeErr)
		}
		if strings.HasPrefix(e.EffectID, atomicSpotPrefix) || (post != nil && post.ForcedReduction) {
			// A running engine may have rolled back this fill and its
			// maker/position state. Only startup can atomically prove the
			// wallet effect, backfill balances and repair the saved state.
			f.holdUntilRestart(e.Accounts)
			return fmt.Errorf("settlement requires restart to prove wallet and repair engine state")
		}
	}
	if err := f.replayTradeEffect(e); err != nil {
		f.blockAccounts(e.Accounts)
		f.markBlocked(e.EffectID, err.Error())
		return fmt.Errorf("futures replay: %s still unproven: %w", effectID, err)
	}
	f.markApplied(e.EffectID, e.Accounts)
	return nil
}

// Recover replays every unresolved journal row with its stored payload and
// effect ID, then rebuilds the blocked set from the rows that remain open. A
// row that still cannot be applied stays blocked for operator reconciliation.
// It never recomputes effects, so a replay cannot change the amounts.
func (f *FuturesSettlement) Recover(ctx context.Context) error {
	if f.journal == nil {
		return nil
	}
	entries, err := f.journal.ListUnresolved(ctx)
	if err != nil {
		return fmt.Errorf("futures recover: list: %w", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.EffectID, fundingPrefix) {
			// No local posting here: the wallet backfill that follows this
			// recovery already contains every committed funding transfer.
			if _, err := f.finishFunding(ctx, e); err != nil {
				return fmt.Errorf("cannot prove funding %s before wallet backfill: %w", e.EffectID, err)
			}
			continue
		}
		if err := f.replayTradeEffect(e); err != nil {
			f.blockAccounts(e.Accounts)
			f.markBlocked(e.EffectID, err.Error())
			continue
		}
		f.markApplied(e.EffectID, e.Accounts)
	}
	return nil
}

func (f *FuturesSettlement) replayTradeEffect(e settlejournal.Entry) error {
	if (strings.HasPrefix(e.EffectID, spotJournalPrefix) || strings.HasPrefix(e.EffectID, atomicSpotPrefix)) && !f.backend.Enabled() {
		return errors.New("cannot prove spot settlement without the wallet")
	}
	if strings.HasPrefix(e.EffectID, spotJournalPrefix) {
		var p spotIntentPayload
		if err := json.Unmarshal([]byte(e.Payload), &p); err != nil {
			return err
		}
		if len(p.Legs) == 0 || len(p.Legs) != len(p.TradeIDs) {
			return fmt.Errorf("spot recovery: incomplete immutable legs")
		}
		return replaySpotLegs(f.backend, p.Legs)
	}
	var p intentPayload
	if err := json.Unmarshal([]byte(e.Payload), &p); err != nil {
		return err
	}
	if strings.HasPrefix(e.EffectID, spotFOKRejectPrefix) {
		if !f.backend.Enabled() {
			return errors.New("cannot prove Spot FOK cleanup without the wallet")
		}
		if err := validateSpotFOKRejectUnlock(e, p); err != nil {
			return err
		}
	}
	if strings.HasPrefix(e.EffectID, atomicSpotPrefix) && (len(p.TradeIDs) == 0 || len(p.Legs) < 4*len(p.TradeIDs) || p.Post == nil) {
		return errors.New("spot recovery: incomplete atomic payload")
	}
	return f.sendFill(e.EffectID, p.Legs, p.Fees)
}

// DecodeIntent reads the trade IDs and post-effect state out of a journaled
// intent. Rows written before post state was recorded return a nil PostState.
func DecodeIntent(payload string) (tradeIDs []string, post *PostState, err error) {
	var p intentPayload
	if err := json.Unmarshal([]byte(payload), &p); err != nil {
		return nil, nil, fmt.Errorf("decode settlement intent: %w", err)
	}
	return p.TradeIDs, p.Post, nil
}

// capturePost records the state the batch leaves behind: each order's fill
// after all the batch's trades, and each touched account's position. It runs
// after the positions were updated in memory and before the ledger commit, with
// settleMu held, so the positions are exactly the batch's result.
func capturePostOrders(trades []*models.Trade, exhausted func(*models.Order) bool) []PostOrder {
	filled := map[string]fixedpoint.Fixed{}
	orders := map[string]*models.Order{}
	quantity := map[string]fixedpoint.Fixed{}
	var ids []string
	include := func(o *models.Order) {
		if _, ok := orders[o.ID]; !ok {
			orders[o.ID] = o
			filled[o.ID] = o.Filled
			ids = append(ids, o.ID)
		}
	}
	for _, t := range trades {
		for _, o := range []*models.Order{t.BuyOrder, t.SellOrder} {
			include(o)
			filled[o.ID] = filled[o.ID].Add(t.Quantity)
		}
		for _, adj := range t.PeerReductions {
			include(adj.Order)
			quantity[adj.Order.ID] = adj.Quantity
		}
	}
	var post []PostOrder
	for _, id := range ids {
		o := orders[id]
		st := models.StatusPartiallyFilled
		if newQty, reduced := quantity[id]; reduced {
			st = o.Status
			if !newQty.GreaterThan(filled[id]) {
				st = models.StatusCancelled
			}
			post = append(post, PostOrder{ID: id, Filled: filled[id], Status: st, Quantity: &newQty})
			continue
		}
		if !o.Quantity.GreaterThan(filled[id]) {
			st = models.StatusFilled
		} else if o.Type == models.Market || o.Type == models.IOC {
			// A process kill cannot resume an in-flight, non-resting
			// remainder, including an activated stop-market order.
			st = models.StatusCancelled
		} else if o.ReduceOnly && exhausted != nil && exhausted(o) {
			// A futures fill that exhausts the position also cancels the surplus.
			st = models.StatusCancelled
		}
		after := PostOrder{ID: id, Filled: filled[id], Status: st}
		if o.SpotBudgetBuy {
			actual := o.Quantity
			after.Quantity = &actual
		}
		if o.StopPrice.IsPositive() && o.Type == models.Limit {
			// A stop-limit that filled after triggering is live at its
			// limit; restoring it as another stop would trigger it twice.
			after.Type = models.Limit
		}
		post = append(post, after)
	}
	return post
}

func (f *FuturesSettlement) capturePost(trades []*models.Trade, accounts []string, symbol string) *PostState {
	post := &PostState{Orders: capturePostOrders(trades, func(o *models.Order) bool {
		available, _ := f.reduceOnlyCapacity(o, symbol, o.Side)
		return !available.IsPositive()
	})}
	seen := map[string]bool{}
	f.mu.RLock()
	defer f.mu.RUnlock()
	for _, a := range accounts {
		if seen[a] {
			continue
		}
		seen[a] = true
		key := a + ":" + symbol
		pp := PostPosition{Key: key}
		if pos, ok := f.positions[key]; ok {
			cp := *pos
			pp.Position = &cp
		}
		post.Positions = append(post.Positions, pp)
	}
	return post
}
