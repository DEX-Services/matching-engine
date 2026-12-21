package settlement

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/config"
	"github.com/dex/matching-engine/internal/events"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/marketdata"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/settlejournal"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/shopspring/decimal"
)

// fundingRateCap bounds the funding rate per interval to avoid runaway payments.
var fundingRateCap = fixedpoint.MustFromString("0.0075") // 0.75%

// maxMarkStaleness bounds how long ago a market's last real trade may have
// been before its mark price is refused for a funding settlement — this
// engine previously had no staleness guard anywhere in liquidation/funding
// (unlike bots/prediction-service, which already refuse to act on an
// external index price older than a few seconds). 5 minutes is generous
// relative to funding's own 1-hour-or-longer cadence, so it only trips for a
// genuinely quiet/frozen market, never a normal trading lull.
const maxMarkStaleness = 5 * time.Minute

// CurrentFundingRate computes the funding rate that WOULD be applied at the
// next settlement given the current mark/index spread, without applying
// anything. Exported so callers outside this package (e.g. the /ticker
// handler, for display) use the exact same formula and cap that
// the scheduler actually pays out — computing this independently anywhere
// else risks the displayed rate silently drifting from the real one.
func CurrentFundingRate(markPrice, indexPrice fixedpoint.Fixed) fixedpoint.Fixed {
	if indexPrice.IsZero() {
		return fixedpoint.Zero
	}
	rate := markPrice.Sub(indexPrice).Div(indexPrice)
	if rate.GreaterThan(fundingRateCap) {
		return fundingRateCap
	}
	if rate.LessThan(fundingRateCap.Neg()) {
		return fundingRateCap.Neg()
	}
	return rate
}

// FundingScheduler periodically applies funding payments between longs and
// shorts on every registered futures market, based on the premium of mark
// price over index (spot) price.
type FundingScheduler struct {
	futures             *FuturesSettlement
	marketdata          *marketdata.Service
	symbols             *config.Registry
	bus                 *events.Bus
	pool                *pgxpool.Pool
	Ready               func() bool                // gate new snapshots until wallet and position recovery are proven
	LegacyMarketAllowed func(string) bool          // immutable engine ownership gate; independent of the current quote or config
	pending             map[string]*pendingFunding // owned by Run; retained across retries
	log                 *slog.Logger
}

// NewFundingScheduler requires both durable storage and a live wallet bridge to pay.
func NewFundingScheduler(futures *FuturesSettlement, md *marketdata.Service, symbols *config.Registry, bus *events.Bus, pool *pgxpool.Pool) *FundingScheduler {
	return &FundingScheduler{
		futures:    futures,
		marketdata: md,
		symbols:    symbols,
		bus:        bus,
		pool:       pool,
		log:        slog.Default(),
		pending:    make(map[string]*pendingFunding),
	}
}

const fundingPrefix = "funding:"

type fundingBatch struct {
	Symbol   string           `json:"symbol"`
	Asset    string           `json:"asset"`
	Payments []models.Funding `json:"payments"`
}

type pendingFunding struct {
	entry    settlejournal.Entry
	batch    fundingBatch
	hold     *risk.FundingHold
	recorded bool
}

func (f *FundingScheduler) Run(ctx context.Context, checkInterval time.Duration) {
	ticker := time.NewTicker(checkInterval)
	defer ticker.Stop()
	var last map[string]time.Time
	for {
		select {
		case <-ticker.C:
			if last == nil {
				var err error
				last, err = f.loadLastRun(ctx)
				if err != nil {
					f.log.Error("cannot load funding schedule; no settlement until retry", "error", err)
					continue
				}
			}
			f.tick(ctx, last)
		case <-ctx.Done():
			return
		}
	}
}

// The journal also records successful zero-rate and empty intervals. Legacy
// history remains the initial clock for markets that predate journaling.
func (f *FundingScheduler) loadLastRun(ctx context.Context) (map[string]time.Time, error) {
	if f.pool == nil || f.futures.journal == nil || !f.futures.backend.Enabled() {
		return nil, fmt.Errorf("funding requires durable journal and backend wallet")
	}
	rows, err := f.pool.Query(ctx, `
        SELECT symbol, max(at_time) FROM (
            SELECT symbol, max(created_at) AS at_time FROM funding_payments GROUP BY symbol
            UNION ALL
            SELECT payload::jsonb->>'symbol', created_at FROM settlement_journal
            WHERE effect_id LIKE 'funding:%' AND state='applied'
        ) runs GROUP BY symbol`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]time.Time)
	for rows.Next() {
		var symbol string
		var at time.Time
		if err := rows.Scan(&symbol, &at); err != nil {
			return nil, err
		}
		out[symbol] = at
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (f *FundingScheduler) tick(ctx context.Context, last map[string]time.Time) {
	// A lost acknowledgement must replay the original batch, including when
	// the mark has since gone stale or the symbol config has been removed.
	for symbol, p := range f.pending {
		if f.LegacyMarketAllowed != nil && !f.LegacyMarketAllowed(symbol) {
			continue // never replay or release a legacy market's effect during a protected handoff
		}
		f.post(ctx, last, p)
	}
	if f.Ready != nil && !f.Ready() {
		f.log.Warn("funding deferred: wallet or position recovery not verified")
		return
	}
	for _, cfg := range f.symbols.All() {
		if cfg.Market != models.Futures || cfg.FundingIntervalHours <= 0 ||
			(f.LegacyMarketAllowed != nil && !f.LegacyMarketAllowed(cfg.Symbol)) || f.pending[cfg.Symbol] != nil {
			continue
		}
		prior := last[cfg.Symbol]
		if time.Now().Before(prior.Add(time.Duration(cfg.FundingIntervalHours) * time.Hour)) {
			continue
		}
		t, err := f.marketdata.Ticker(cfg.Symbol, models.Futures)
		if err != nil || !t.MarkPrice.IsPositive() || !t.MarkPriceFresh(maxMarkStaleness) {
			f.log.Warn("funding deferred: missing or stale futures mark", "symbol", cfg.Symbol)
			continue
		}
		index, err := f.marketdata.Ticker(cfg.UnderlyingSymbol, models.Spot)
		if err != nil || !index.MarkPrice.IsPositive() || !index.MarkPriceFresh(maxMarkStaleness) {
			f.log.Warn("funding deferred: missing or stale independent index", "symbol", cfg.Symbol)
			continue
		}
		p, err := f.futures.prepareFunding(cfg, prior, t.MarkPrice, CurrentFundingRate(t.MarkPrice, index.MarkPrice))
		if err != nil {
			f.log.Error("funding deferred; no payments posted, will retry", "symbol", cfg.Symbol, "error", err)
			continue
		}
		f.pending[cfg.Symbol] = p
		f.post(ctx, last, p)
	}
}

// Allocate the same total on each side at backend precision. Taking the
// difference of successive cumulative amounts carries sub-micro dust forward
// rather than independently rounding hundreds of payments out of balance.
func planFunding(cfg *config.SymbolConfig, positions []*Position, mark, rate fixedpoint.Fixed) (fundingBatch, error) {
	b := fundingBatch{Symbol: cfg.Symbol, Asset: cfg.QuoteCurrency, Payments: []models.Funding{}}
	sort.Slice(positions, func(i, j int) bool { return positions[i].AccountID < positions[j].AccountID })
	open := map[models.OrderSide]decimal.Decimal{}
	paid := map[models.OrderSide]decimal.Decimal{}
	unit := mark.ToDecimal().Mul(rate.Abs().ToDecimal())
	for _, p := range positions {
		if p.Symbol != cfg.Symbol || p.Size.IsZero() {
			continue
		}
		side := p.Side
		if p.AccountID == "" || p.Size.IsNegative() || (side != models.Buy && side != models.Sell) {
			return b, fmt.Errorf("invalid position in %s", cfg.Symbol)
		}
		open[side] = open[side].Add(p.Size.ToDecimal())
		total := open[side].Mul(unit).Truncate(backendclient.RawUnitScale)
		amount, err := fixedpoint.FromDecimal(total.Sub(paid[side]))
		if err != nil {
			return b, err
		}
		paid[side] = total
		if amount.IsZero() {
			continue
		}
		if (side == models.Buy) == rate.IsPositive() {
			amount = amount.Neg()
		}
		b.Payments = append(b.Payments, models.Funding{Symbol: b.Symbol, AccountID: p.AccountID, Rate: rate, Payment: amount})
	}
	if !open[models.Buy].Equal(open[models.Sell]) {
		return b, fmt.Errorf("unmatched long/short open interest: %s/%s", open[models.Buy], open[models.Sell])
	}
	return b, nil
}

func (f *FuturesSettlement) prepareFunding(cfg *config.SymbolConfig, prior time.Time, mark, rate fixedpoint.Fixed) (*pendingFunding, error) {
	f.settleMu.Lock()
	defer f.settleMu.Unlock()
	// An earlier fill may have changed available cash locally without
	// reaching the backend yet. Do not overtake it.
	f.WaitFinalized()
	f.mu.RLock()
	var positions []*Position
	for _, pos := range f.positions {
		if pos.Symbol == cfg.Symbol {
			cp := *pos
			positions = append(positions, &cp)
		}
	}
	f.mu.RUnlock()
	b, err := planFunding(cfg, positions, mark, rate)
	if err != nil {
		return nil, err
	}
	// One successor per previous durable clock, not per process or retry time.
	id := fmt.Sprintf("%s%x:%d", fundingPrefix, cfg.Symbol, prior.UnixMicro())
	accounts := make([]string, len(b.Payments))
	for i := range b.Payments {
		b.Payments[i].SettlementID = id
		accounts[i] = b.Payments[i].AccountID
	}
	if err := f.checkNotBlocked(accounts); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	hold, err := f.ledger.HoldFunding(b.Asset, b.Payments)
	if err != nil {
		return nil, err
	}
	e := settlejournal.Entry{EffectID: id, Accounts: accounts, Fingerprint: fmt.Sprintf("%x", sha256.Sum256(raw)), Payload: string(raw)}
	return &pendingFunding{entry: e, batch: b, hold: hold}, nil
}

func (f *FundingScheduler) post(ctx context.Context, last map[string]time.Time, p *pendingFunding) {
	e := p.entry
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if !p.recorded {
		_, state, err := f.futures.journal.Begin(ctx, e.EffectID, e.Accounts, e.Fingerprint, e.Payload)
		if err == nil && state == settlejournal.StateApplied {
			// The clock was stale, not an instruction to post a second time.
			// Discard only this duplicate hold; keep any unrelated locks.
			latest, loadErr := f.loadLastRun(ctx)
			if loadErr != nil || latest[p.batch.Symbol].IsZero() {
				f.log.Error("cannot reconcile duplicate funding interval", "id", e.EffectID, "error", loadErr)
				return
			}
			p.hold.Release()
			last[p.batch.Symbol] = latest[p.batch.Symbol]
			delete(f.pending, p.batch.Symbol)
			return
		}
		if err != nil || state != settlejournal.StatePending {
			f.log.Error("funding journal not confirmed; holding debits for reconciliation", "id", e.EffectID, "state", state, "error", err)
			return
		}
		p.recorded = true
	}
	at, err := f.futures.finishFunding(ctx, e)
	if err != nil {
		f.log.Error("funding pending; retrying identical settlement next tick", "id", e.EffectID, "error", err)
		return
	}
	p.hold.Commit()
	last[p.batch.Symbol] = at
	delete(f.pending, p.batch.Symbol)
	if f.bus != nil {
		for i := range p.batch.Payments {
			f.bus.Publish(&models.Event{Type: models.EventFunding, Symbol: p.batch.Symbol, Market: string(models.Futures),
				SequenceNumber: f.bus.NextOutOfBandSequence(), Funding: &p.batch.Payments[i]})
		}
	}
}

// finishFunding is common to runtime and startup. Only the wallet service
// writes wallet balances. It claims the key and applies all legs in one SQL
// transaction; retrying after an uncertain response cannot pay twice.
func (f *FuturesSettlement) finishFunding(ctx context.Context, e settlejournal.Entry) (time.Time, error) {
	if !f.backend.Enabled() || f.journal == nil {
		return time.Time{}, fmt.Errorf("funding wallet or journal unavailable")
	}
	if fmt.Sprintf("%x", sha256.Sum256([]byte(e.Payload))) != e.Fingerprint {
		return time.Time{}, settlejournal.ErrFingerprintMismatch
	}
	var b fundingBatch
	if err := json.Unmarshal([]byte(e.Payload), &b); err != nil {
		return time.Time{}, err
	}
	if b.Symbol == "" || b.Asset == "" || b.Payments == nil || len(e.Accounts) != len(b.Payments) {
		return time.Time{}, fmt.Errorf("invalid funding intent")
	}
	var legs []backendclient.FillLeg
	net := decimal.Zero
	for i, p := range b.Payments {
		if p.SettlementID != e.EffectID || p.Symbol != b.Symbol || p.AccountID != e.Accounts[i] || p.Payment.IsZero() || !p.Payment.ToDecimal().Equal(p.Payment.ToDecimal().Truncate(backendclient.RawUnitScale)) {
			return time.Time{}, fmt.Errorf("invalid funding payment %d", i)
		}
		op := "credit"
		if p.Payment.IsNegative() {
			op = "debit"
		}
		legs = append(legs, backendclient.FillLeg{UserID: p.AccountID, Market: string(models.Futures), Asset: b.Asset, Op: op, Amount: backendclient.ToRawUnits(p.Payment.Abs())})
		net = net.Add(p.Payment.ToDecimal())
	}
	if !net.IsZero() {
		return time.Time{}, fmt.Errorf("funding net is %s", net)
	}
	if len(legs) > 0 {
		if err := f.backend.SettleFillIdempotent(ctx, legs, nil, e.EffectID); err != nil {
			return time.Time{}, err
		}
	}
	return f.journal.FinishFunding(ctx, e.EffectID, e.Fingerprint)
}
