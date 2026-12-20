// Package config loads and hot-reloads symbol configuration.
// All values are loaded into RAM at startup; no per-order network calls are made.
package config

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/jackc/pgx/v5/pgxpool"
)

// SymbolConfig holds the static parameters for a single trading pair.
type SymbolConfig struct {
	Symbol        string
	Market        models.MarketType
	BaseCurrency  string
	QuoteCurrency string
	TickSize      fixedpoint.Fixed // minimum price increment
	LotSize       fixedpoint.Fixed // minimum quantity increment
	MinNotional   fixedpoint.Fixed // minimum order value
	MaxPrice      fixedpoint.Fixed // upper price limit
	MaxQuantity   fixedpoint.Fixed // upper quantity limit per order
	MakerFee      fixedpoint.Fixed // fraction (e.g. 0.001 = 0.1%)
	TakerFee      fixedpoint.Fixed
	Active        bool

	// Futures-only. Zero/unset for Spot and Options.
	MaxLeverage           int              // maximum leverage an account may select
	MaintenanceMarginRate fixedpoint.Fixed // fraction of notional required to avoid liquidation
	FundingIntervalHours  int              // hours between funding settlements

	// Options-only. Zero/unset for Spot and Futures.
	ContractMultiplier fixedpoint.Fixed // contract size multiplier (e.g. 1 BTC per contract)
	UnderlyingSymbol   string           // spot symbol used for mark/index price lookup
}

// Registry is the in-memory symbol configuration store.
// Configs are loaded from Postgres at startup and refreshed on a slow interval.
type Registry struct {
	mu       sync.RWMutex
	configs  map[string]*SymbolConfig // key: symbol+":"+market
	loadedAt time.Time
	pool     *pgxpool.Pool
	log      *slog.Logger
}

// NewInMemoryRegistry creates an empty Registry with no Postgres backing.
// Used when Postgres is disabled (e.g. local dev); Get/All simply behave as
// if no symbols are configured, rather than requiring a nil-pool check
// everywhere a Registry is used.
func NewInMemoryRegistry(seed ...*SymbolConfig) *Registry {
	r := &Registry{configs: make(map[string]*SymbolConfig), log: slog.Default()}
	for _, cfg := range seed {
		snapshot := *cfg
		r.configs[cfg.Symbol+":"+string(cfg.Market)] = &snapshot
	}
	return r
}

// NewRegistry creates a Registry and loads initial configuration from Postgres.
func NewRegistry(ctx context.Context, pool *pgxpool.Pool) (*Registry, error) {
	r := &Registry{
		configs: make(map[string]*SymbolConfig),
		pool:    pool,
		log:     slog.Default(),
	}
	if err := r.reload(ctx); err != nil {
		return nil, err
	}
	return r, nil
}

// Get returns the config for symbol/market, or an error if not found.
func (r *Registry) Get(symbol string, market models.MarketType) (*SymbolConfig, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cfg, ok := r.configs[symbol+":"+string(market)]
	if !ok {
		return nil, fmt.Errorf("no config for %s/%s", symbol, market)
	}
	return cfg, nil
}

// FreshFuturesConfig reports whether the quote-facing symbol data is backed
// by a recent, successful refresh. Existing engine Get behavior is unchanged.
func (r *Registry) FreshFuturesConfig(symbol string) (*SymbolConfig, bool, bool) {
	if r == nil {
		return nil, false, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.pool == nil || r.loadedAt.IsZero() || time.Since(r.loadedAt) > 2*time.Minute {
		return nil, false, false
	}
	cfg := r.configs[symbol+":"+string(models.Futures)]
	return cfg, cfg != nil && cfg.Active, true
}

// All returns all active symbol configurations.
func (r *Registry) All() []*SymbolConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*SymbolConfig, 0, len(r.configs))
	for _, c := range r.configs {
		if c.Active {
			out = append(out, c)
		}
	}
	return out
}

// StartHotReload begins periodic reloading at the given interval.
// Call in a goroutine; stops when ctx is cancelled.
func (r *Registry) StartHotReload(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if err := r.reload(ctx); err != nil {
				r.mu.Lock()
				r.loadedAt = time.Time{}
				r.mu.Unlock()
				r.log.Error("symbol config reload failed", "error", err)
			}
		case <-ctx.Done():
			return
		}
	}
}

func (r *Registry) reload(ctx context.Context) error {
	rows, err := r.pool.Query(ctx, `
		SELECT symbol, market, base_currency, quote_currency,
		       tick_size, lot_size, min_notional, max_price, max_quantity,
		       maker_fee, taker_fee, active,
		       max_leverage, maintenance_margin_rate, funding_interval_hours,
		       contract_multiplier, underlying_symbol
		FROM symbol_configs
		WHERE active = true`)
	if err != nil {
		return fmt.Errorf("query symbol_configs: %w", err)
	}
	defer rows.Close()

	fresh := make(map[string]*SymbolConfig)
	for rows.Next() {
		var c SymbolConfig
		var market string
		var tickSize, lotSize, minNotional, maxPrice, maxQuantity, makerFee, takerFee string
		var maintenanceMarginRate, contractMultiplier string
		if err := rows.Scan(&c.Symbol, &market, &c.BaseCurrency, &c.QuoteCurrency,
			&tickSize, &lotSize, &minNotional, &maxPrice, &maxQuantity,
			&makerFee, &takerFee, &c.Active,
			&c.MaxLeverage, &maintenanceMarginRate, &c.FundingIntervalHours,
			&contractMultiplier, &c.UnderlyingSymbol); err != nil {
			return fmt.Errorf("scan symbol_config row: %w", err)
		}
		c.Market = models.MarketType(market)
		c.TickSize, _ = fixedpoint.FromString(tickSize)
		c.LotSize, _ = fixedpoint.FromString(lotSize)
		c.MinNotional, _ = fixedpoint.FromString(minNotional)
		c.MaxPrice, _ = fixedpoint.FromString(maxPrice)
		c.MaxQuantity, _ = fixedpoint.FromString(maxQuantity)
		c.MakerFee, _ = fixedpoint.FromString(makerFee)
		c.TakerFee, _ = fixedpoint.FromString(takerFee)
		c.MaintenanceMarginRate, _ = fixedpoint.FromString(maintenanceMarginRate)
		c.ContractMultiplier, _ = fixedpoint.FromString(contractMultiplier)
		fresh[c.Symbol+":"+market] = &c
	}
	if err := rows.Err(); err != nil {
		return err
	}

	r.mu.Lock()
	r.configs = fresh
	r.loadedAt = time.Now()
	r.mu.Unlock()
	r.log.Info("symbol configs reloaded", "count", len(fresh))
	return nil
}

// EnsureSchema creates the symbol_configs table if it does not exist.
func EnsureSchema(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := pool.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS symbol_configs (
		    symbol         TEXT        NOT NULL,
		    market         TEXT        NOT NULL,
		    base_currency  TEXT        NOT NULL,
		    quote_currency TEXT        NOT NULL,
		    tick_size      NUMERIC     NOT NULL DEFAULT '0.01',
		    lot_size       NUMERIC     NOT NULL DEFAULT '0.00001',
		    min_notional   NUMERIC     NOT NULL DEFAULT '1',
		    max_price      NUMERIC     NOT NULL DEFAULT '1000000',
		    max_quantity   NUMERIC     NOT NULL DEFAULT '1000000',
		    maker_fee      NUMERIC     NOT NULL DEFAULT '0.001',
		    taker_fee      NUMERIC     NOT NULL DEFAULT '0.001',
		    active         BOOLEAN     NOT NULL DEFAULT true,
		    max_leverage             INTEGER NOT NULL DEFAULT 0,
		    maintenance_margin_rate  NUMERIC NOT NULL DEFAULT '0',
		    funding_interval_hours   INTEGER NOT NULL DEFAULT 0,
		    contract_multiplier      NUMERIC NOT NULL DEFAULT '0',
		    underlying_symbol        TEXT    NOT NULL DEFAULT '',
		    PRIMARY KEY (symbol, market)
		)`)
	if err != nil {
		return err
	}
	_, err = pool.Exec(ctx, `
		ALTER TABLE symbol_configs
		    ADD COLUMN IF NOT EXISTS max_quantity NUMERIC NOT NULL DEFAULT '1000000',
		    ADD COLUMN IF NOT EXISTS max_leverage INTEGER NOT NULL DEFAULT 0,
		    ADD COLUMN IF NOT EXISTS maintenance_margin_rate NUMERIC NOT NULL DEFAULT '0',
		    ADD COLUMN IF NOT EXISTS funding_interval_hours INTEGER NOT NULL DEFAULT 0,
		    ADD COLUMN IF NOT EXISTS contract_multiplier NUMERIC NOT NULL DEFAULT '0',
		    ADD COLUMN IF NOT EXISTS underlying_symbol TEXT NOT NULL DEFAULT ''`)
	return err
}

// EnsureOptionInstruments creates the option_instruments table, listing
// discrete tradeable option contracts (strike/expiry pairs) per underlying.
func EnsureOptionInstruments(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := pool.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS option_instruments (
		    symbol             TEXT      NOT NULL,
		    underlying_symbol  TEXT      NOT NULL,
		    strike_price       NUMERIC   NOT NULL,
		    expiry             TIMESTAMPTZ NOT NULL,
		    option_type        TEXT      NOT NULL,
		    active             BOOLEAN   NOT NULL DEFAULT true,
		    PRIMARY KEY (symbol, strike_price, expiry, option_type)
		)`)
	return err
}
