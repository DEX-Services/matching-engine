// cmd/engine/main.go wires together all phases and runs the matching engine.
package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/dex/matching-engine/internal/attached"
	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/cache"
	"github.com/dex/matching-engine/internal/clientorder"
	"github.com/dex/matching-engine/internal/config"
	"github.com/dex/matching-engine/internal/discounts"
	"github.com/dex/matching-engine/internal/events"
	"github.com/dex/matching-engine/internal/feeconfig"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/liquidation"
	"github.com/dex/matching-engine/internal/marketdata"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/orderbook"
	"github.com/dex/matching-engine/internal/persistence"
	"github.com/dex/matching-engine/internal/pricing"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/risk_admin"
	"github.com/dex/matching-engine/internal/settlejournal"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/dex/matching-engine/internal/statestore"
	"github.com/dex/matching-engine/internal/volsurface"
	"github.com/dex/matching-engine/internal/ws"
	"github.com/dex/matching-engine/internal/wsauth"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/joho/godotenv"
)

func main() {
	if len(os.Args) > 1 {
		if os.Args[1] == standardV2PreflightCommand {
			os.Exit(runStandardV2Preflight(os.Args[2:], time.Now().UTC(), os.Stdout, os.Stderr))
		}
		if os.Args[1] == retirementPreflightCommand {
			os.Exit(runV1RetirementPreflight(os.Args[2:], time.Now().UTC(), os.Stdout, os.Stderr))
		}
		fmt.Fprintln(os.Stderr, "Unknown matching-engine arguments; no service started. For read-only release review, use --futures-v2-preflight --help.")
		os.Exit(2)
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	if err := godotenv.Load(); err != nil {
		slog.Info("no .env file, using env vars")
	}

	// An ambient toggle cannot authorize a cutover. Only a protected
	// operator provision can prepare an independently proven held lane.
	// Load this before connections, workers, or any possible legacy Book.
	if err := requireSupportedFuturesV2LiveMode(os.Getenv(futuresV2LiveModeEnv)); err != nil {
		slog.Error("Futures V2 admission refused", "err", err)
		os.Exit(1)
	}

	v2Provision, err := loadStandardV2ProductionProvision(time.Now().UTC())
	if err != nil {
		slog.Error("Futures V2 protected provisioning refused; refusing legacy fallback")
		os.Exit(1)
	}
	defer v2Provision.close()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	ledgerSyncDedup := newLedgerSyncDedup()

	slog.Info("matching engine starting",
		"postgres_host", os.Getenv("POSTGRES_HOST"),
		"redis_host", os.Getenv("REDIS_HOST"),
		"kafka_host", os.Getenv("KAFKA_HOST"),
	)

	// Phase 4: Event Bus
	bus := events.NewBus()
	wsCh := bus.Subscribe(10_000)

	// Trade history ring buffer for GET /trades
	tradeHistory := marketdata.NewTradeHistory(500)
	tradeCh := bus.Subscribe(10_000)
	go tradeHistory.Run(tradeCh)

	// Phase 3: Risk Ledger
	ledger := risk.NewLedger()
	checker := risk.NewChecker(ledger)

	// Postgres balance-lock bridge: mirrors Reserve/Release/Debit into
	// Dex-Backend's real user_balances table so the wallet UI's "Available"
	// figure reflects held funds. No-ops if unconfigured.
	backend := backendclient.New()

	// Futures/Options settlement handlers are shared singletons (not one per
	// symbol) so the liquidation engine, funding scheduler, and expiry
	// processor can see every open position across all registered markets.
	// Phase 6: Settlement factory. Fee lookup is late-bound: symbolRegistry,
	// feeConfigRegistry, and discountRegistry are all loaded further down
	// (after Postgres init), so the closure reads them at settle time rather
	// than capturing nil values now.
	var symbolRegistryRef atomic.Pointer[config.Registry]
	var feeConfigRegistryRef atomic.Pointer[feeconfig.Registry]
	var discountRegistryRef atomic.Pointer[discounts.Registry]
	spotFeeSnapshot := func() (settlement.SpotFeeRates, error) {
		return settlement.ReadSpotFeeSnapshot(feeConfigRegistryRef.Load(), discountRegistryRef.Load())
	}

	// feeLookup returns maker/taker rates for symbol/market, with accountID's
	// active fee-tier discount applied. Per-symbol maker_fee/taker_fee in
	// symbol_configs (when non-zero) takes precedence as a promo override;
	// otherwise it falls back to feeconfig's global per-market-type rate. See
	// FEE-TIER-SYSTEM-PLAN.md §1a — every read here is a plain in-memory map
	// lookup, never a DB/network call, so this is safe on the settlement hot
	// path regardless of trade volume.
	feeLookup := func(symbol string, market models.MarketType, accountID string) (maker, taker fixedpoint.Fixed) {
		var makerRate, takerRate fixedpoint.Fixed
		if symReg := symbolRegistryRef.Load(); symReg != nil {
			if cfg, err := symReg.Get(symbol, market); err == nil && (cfg.MakerFee.IsPositive() || cfg.TakerFee.IsPositive()) {
				makerRate, takerRate = cfg.MakerFee, cfg.TakerFee
			}
		}
		if makerRate.IsZero() && takerRate.IsZero() {
			if feeReg := feeConfigRegistryRef.Load(); feeReg != nil {
				switch market {
				case models.Futures:
					makerRate, takerRate = feeReg.Rate(feeconfig.KeyFuturesMaker), feeReg.Rate(feeconfig.KeyFuturesTaker)
				default:
					makerRate, takerRate = feeReg.Rate(feeconfig.KeySpotMaker), feeReg.Rate(feeconfig.KeySpotTaker)
				}
			}
		}
		discount := fixedpoint.Zero
		if discReg := discountRegistryRef.Load(); discReg != nil {
			discount = discReg.ActiveDiscountFor(accountID)
		}
		return discountTradingFee(makerRate, discount), discountTradingFee(takerRate, discount)
	}

	futuresSettlement := settlement.NewFuturesSettlement(ledger, backend, bus, feeLookup)
	optionsSettlement := settlement.NewOptionsSettlement(ledger, backend)
	// comboSettlementRef is filled in once mdSvc/pgPool exist further down
	// (settlementFactory is only INVOKED lazily, when an engine is actually
	// created — by then this closure's captured comboSettlementRef will
	// already be set, same late-binding shape symbolRegistryRef uses for
	// feeLookup above).
	var comboSettlementRef atomic.Pointer[settlement.ComboSettlement]
	var fillJournal *settlejournal.Store
	settlementFactory := func(symbol string, market models.MarketType) matching.SettlementHandler {
		switch market {
		case models.Futures:
			return futuresSettlement
		case models.Options:
			return optionsSettlement
		case models.ComboOptions:
			if cs := comboSettlementRef.Load(); cs != nil {
				return cs
			}
			// Should never happen in practice (a combo engine is only ever
			// created via /spread, which runs long after main() finishes
			// wiring) but fail closed rather than nil-panic if it somehow does.
			return matching.NoopSettlement{}
		default:
			spot := settlement.NewSpotSettlement(ledger, backend, nil)
			spot.SetFeeSnapshot(spotFeeSnapshot)
			spot.SetJournal(fillJournal)
			spot.SetAccountGuard(futuresSettlement)
			return spot
		}
	}

	// Postgres connects here — earlier than the rest of "Phase 5" below —
	// specifically so newEngineSeqLookup can be built and handed to
	// NewRegistry before any engine is constructed. Every engine's event
	// sequence counter (matching.Engine.seq) MUST start from the highest
	// sequence_number already persisted for its symbol, not from zero: a
	// zero-valued counter after a restart reissues sequence numbers already
	// claimed by pre-restart events, and the Kafka→Postgres writer's
	// (symbol, sequence_number) idempotency claim then silently treats the
	// new event as a duplicate and drops its order/trade rows — see
	// SEQUENCE-RESET-HISTORY-LOSS-BUG.md at the workspace root for the full
	// incident this was found from, and matching.Engine.seq's own doc
	// comment. `Migrate` runs immediately after connecting so the `events`
	// table (and its sequence_number column) is guaranteed to exist before
	// newEngineSeqLookup's queries run, including for a brand-new symbol
	// that has never been registered before. Phase 5 further down reuses
	// this same pgPool/connectedPostgres rather than reconnecting.
	var pgPool *pgxpool.Pool
	var stateStore *statestore.Store
	var stateMeta statestore.Meta
	connectedPostgres := os.Getenv("POSTGRES_HOST") != ""
	if connectedPostgres {
		pool, err := persistence.NewPool(ctx)
		if err != nil {
			slog.Warn("postgres disabled", "reason", err)
			connectedPostgres = false
		} else {
			pgPool = pool
			// Schema changes are never made silently on startup. DDL runs
			// only when an operator sets ENGINE_APPLY_SCHEMA=1 for a
			// controlled deploy; otherwise the schema is verified read-only
			// and startup stops if anything required is missing.
			if os.Getenv("ENGINE_APPLY_SCHEMA") == "1" {
				if err := persistence.Migrate(ctx, pool); err != nil {
					slog.Error("ENGINE_APPLY_SCHEMA migration failed; refusing to start", "err", err)
					os.Exit(1)
				}
				slog.Warn("ENGINE_APPLY_SCHEMA=1: schema migration applied")
			}
			if err := persistence.VerifySchema(ctx, pool); err != nil {
				slog.Error("persistence schema verification failed; refusing to start", "err", err)
				os.Exit(1)
			}
			if os.Getenv("ENGINE_APPLY_SCHEMA") == "1" {
				if _, err := pool.Exec(ctx, settlejournal.Schema); err != nil {
					slog.Error("settlement journal migration failed; refusing to start", "err", err)
					os.Exit(1)
				}
			}
			if err := settlejournal.VerifySchema(ctx, pool); err != nil {
				slog.Error("settlement journal verification failed; refusing to start", "err", err)
				os.Exit(1)
			}
			fillJournal = settlejournal.New(pool)
			futuresSettlement.SetJournal(fillJournal)
			// Replay unresolved settlement effects before any order is accepted.
			// Accounts whose outcome still cannot be proven stay blocked.
			if err := futuresSettlement.Recover(ctx); err != nil {
				slog.Error("settlement recovery failed; refusing to start", "err", err)
				os.Exit(1)
			}
			if os.Getenv("ENGINE_APPLY_SCHEMA") == "1" {
				if _, err := pool.Exec(ctx, statestore.Schema); err != nil {
					slog.Error("state store migration failed; refusing to start", "err", err)
					os.Exit(1)
				}
			}
			if err := statestore.VerifySchema(ctx, pool); err != nil {
				slog.Error("state store verification failed; refusing to start", "err", err)
				os.Exit(1)
			}
			stateStore = statestore.New(pool, ledger, futuresSettlement)
			meta, err := stateStore.Begin(ctx)
			if err != nil {
				slog.Error("state store generation failed; refusing to start", "err", err)
				os.Exit(1)
			}
			stateMeta = meta
		}
	}
	release := func(o *models.Order) {
		checker.Release(o)
		if !backend.Enabled() {
			return
		}
		asset, amount := risk.SharedProtectionReleaseFor(o)
		key := o.GroupID + ":final-release"
		if o.SpotHold != nil {
			asset, amount = risk.ReleaseAmountFor(o)
			key = o.ID + ":spot-cancel-unlock"
		}
		if o.FuturesHold != nil {
			asset, amount = risk.ReleaseAmountFor(o)
			key = o.ID + ":futures-cancel-unlock"
		}
		if amount.IsPositive() {
			raw := backendclient.ToRawUnits(amount)
			account, market := o.AccountID, string(o.Market)
			backendclient.Async(backendclient.PendingSync{Op: "unlock", AccountID: account, Market: market, Asset: asset, Amount: raw, IdempotencyKey: key}, func(ctx context.Context) error {
				return backend.UnlockMarketIdempotent(ctx, account, market, asset, raw, key)
			})
		}
	}
	reg := matching.NewRegistryWithHeldFutures(bus, settlementFactory, release, newEngineSeqLookup(ctx, pgPool), v2Provision.hold)
	defer reg.StopAll()
	// Trading stays held until startup reconciliation proves the restored state
	// (see recoveryGate). Without a durable store there is nothing to prove.
	recovery := &recoveryGate{requireProof: stateStore != nil}
	recoveryGateRef = recovery
	if stateStore != nil {
		reg.SetStateCollector(stateStore)
	}

	// Phase 7: Halt Registry
	haltReg := risk_admin.NewRegistry()
	haltReg.HaltFunc = func(sym, mkt string) {
		if eng, err := reg.Get(sym, models.MarketType(mkt)); err == nil {
			eng.Halt()
		}
	}
	haltReg.ResumeFunc = func(sym, mkt string) {
		if eng, err := reg.Get(sym, models.MarketType(mkt)); err == nil {
			eng.Resume()
		}
	}
	// When an engine halts itself (e.g. a settlement failure), record it in
	// haltReg too so /admin/halted actually reports it instead of the halt
	// being invisible to admin tooling while every order on the symbol keeps
	// rejecting with "is halted". Must be set before Register/GetOrCreate
	// creates any engines below, since newEngine attaches it at construction.
	reg.OnAutoHalt = func(sym, mkt, reason, note string) {
		_ = haltReg.Halt(sym, mkt, risk_admin.HaltReason(reason), note)
	}

	// Register trading pairs. Options engines are created lazily per
	// instrument via GetOrCreate (see validateAndPrepareOption), not
	// pre-registered here, because each strike/expiry/type contract needs
	// its own order book.
	for _, p := range currentMarkets {
		if errors.Is(reg.CheckLegacyBook(p.symbol, p.market), matching.ErrFuturesBookHeld) {
			slog.Info("legacy Futures book withheld by protected release hold", "symbol", p.symbol)
			continue
		}
		if _, err := reg.Register(p.symbol, p.market); err != nil {
			slog.Error("register engine", "error", err)
			os.Exit(1)
		}
		slog.Info("engine registered", "symbol", p.symbol, "market", string(p.market))
	}

	// Phase 7: Market Data
	mdSvc := marketdata.NewService()
	// reservations enforces exactly-once submission per (account,
	// clientOrderId) durably in PostgreSQL. It fails closed: if Postgres is
	// missing or its schema cannot be set up, requests that carry a
	// clientOrderId get 503 and are not matched. Requests without one are
	// unaffected and remain unprotected.
	var reservations clientorder.Store = clientorder.Unavailable{Reason: errors.New("postgres not connected")}
	if pgPool != nil {
		if err := clientorder.VerifySchema(ctx, pgPool); err != nil {
			slog.Error("clientorder schema unavailable; clientOrderId orders will be rejected", "err", err)
			reservations = clientorder.Unavailable{Reason: err}
		} else {
			pending, err := clientorder.PendingReport(ctx, pgPool)
			if err != nil {
				slog.Error("clientorder pending report failed", "err", err)
			}
			for _, p := range pending {
				slog.Warn("clientOrderId reservation pending; retries get 409 until reconciled",
					"account", p.AccountID, "clientOrderId", p.ClientOrderID, "orderRowExists", p.OrderID != "")
			}
			reservations = clientorder.NewPostgresStore(pgPool)
		}
	}
	for _, p := range currentMarkets {
		eng, _ := reg.Get(p.symbol, p.market)
		mdSvc.Register(p.symbol, p.market, eng)
	}

	// Record last trade prices for mark-price computation. The mark price
	// blends the book mid-price with the most recent trade (capped to ±1%
	// deviation) so a thin book cannot be manipulated to trigger spurious
	// liquidations or skew funding.
	priceCh := bus.Subscribe(10_000)
	go func() {
		for evt := range priceCh {
			if evt.Type == models.EventTrade && evt.Trade != nil {
				mdSvc.RecordTrade(evt.Symbol, models.MarketType(evt.Market), evt.Trade.Price, evt.Trade.Quantity, evt.Trade.ExecutedAt)
			}
		}
	}()

	// Options writer margin needs a live underlying mark price (see
	// risk.shortOptionMargin) — wire it up now that mdSvc exists. The
	// Checker was constructed earlier (before mdSvc) so this is a late
	// setter rather than a constructor argument; nil-safe until this runs,
	// so order checks before this line still see cash-secured behavior.
	risk.SetMarkSource(mdSvc)

	// Phase 4: WebSocket
	wsVerifier := wsauth.NewVerifier(os.Getenv("JWT_SECRET"))
	hub := ws.NewHub(wsCh, wsVerifier)
	go hub.Run()

	// Phase 4: Kafka Publisher
	var kafkaPub *events.KafkaPublisher
	if os.Getenv("KAFKA_HOST") != "" {
		var err error
		kafkaPub, err = events.NewKafkaPublisher(bus)
		if err != nil {
			slog.Warn("kafka publisher disabled", "reason", err)
		} else {
			go kafkaPub.Run(ctx)
			slog.Info("kafka publisher started")
		}
	}

	// Phase 5: Postgres — connection + migration already happened above
	// (before Registry construction, so engines' sequence counters could be
	// restored); everything else Postgres-backed is wired up here as before.
	var symbolRegistry *config.Registry
	if connectedPostgres {
		pool := pgPool
		if writer, err := persistence.NewWriter(pool); err == nil {
			go writer.Run(ctx)
			slog.Info("postgres writer started")
		}
		// Second, independent writer for market-maker desk order events
		// (events.TopicMMEvents — see that constant's doc comment). Its own
		// consumer group, its own goroutine, its own pace: whatever backlog
		// MM desk churn produces here can never delay the writer above from
		// persisting a real user's order.
		if mmWriter, err := persistence.NewMMWriter(pool); err == nil {
			go mmWriter.Run(ctx)
			slog.Info("postgres mm-events writer started")
		}

		// Durable outbox: give the (already-started) Kafka publisher a
		// fallback for events a broker outage kept out of Kafka
		// entirely (see KafkaPublisher.publish's doc comment), and start
		// the sweeper that drains event_outbox back into the normal
		// tables. Postgres is set up after Kafka in this boot sequence
		// (see Phase 4 above), so this wiring has to happen here rather
		// than at KafkaPublisher construction.
		if kafkaPub != nil {
			kafkaPub.SetOutbox(persistence.NewOutboxWriter(pool))
		}
		go persistence.NewOutboxSweeper(pool, 10*time.Second).Run(ctx)

		// M3: give Async a durable fallback for a balance-sync call that
		// exhausts its retries (Dex-Backend down or unreachable for longer
		// than a few seconds), and start the sweeper that replays those
		// calls once Dex-Backend is reachable again — closing the
		// engine-Postgres drift a sustained outage used to leave behind with
		// no automatic recovery.
		pendingSyncWriter := persistence.NewPendingSyncWriter(pool)
		backendclient.OnAsyncExhausted = pendingSyncWriter.Write
		if !reg.HasHeldFuturesContracts() {
			go persistence.NewPendingSyncSweeper(pool, backend, 10*time.Second).Run(ctx)
		} else {
			// Legacy retry rows are market/account scoped, not contract
			// scoped. They cannot safely replay against held V2 collateral.
			slog.Warn("legacy pending wallet replay withheld during Futures candidate staging")
		}

		if err := config.EnsureSchema(ctx, pool); err != nil {
			slog.Error("ensure symbol_configs schema", "error", err)
		} else if err := config.EnsureOptionInstruments(ctx, pool); err != nil {
			slog.Error("ensure option_instruments schema", "error", err)
		} else if err := volsurface.EnsureSchema(ctx, pool); err != nil {
			slog.Error("ensure iv_snapshots schema", "error", err)
		} else if err := ensureComboSchema(ctx, pool); err != nil {
			slog.Error("ensure combo_instruments schema", "error", err)
		} else if err := feeconfig.EnsureSchema(ctx, pool); err != nil {
			slog.Error("ensure fee_config schema", "error", err)
		} else if err := discounts.EnsureSchema(ctx, pool); err != nil {
			slog.Error("ensure fee_tiers/user_fee_subscriptions schema", "error", err)
		} else {
			seedSymbolConfigs(ctx, pool)
			feeconfig.SeedDefaults(ctx, pool)
			discounts.SeedTiers(ctx, pool)
			if feeReg, err := feeconfig.NewRegistry(ctx, pool); err != nil {
				slog.Error("load fee config registry", "error", err)
			} else {
				feeConfigRegistryRef.Store(feeReg)
				go feeReg.StartHotReload(ctx, 10*time.Second)
			}
			if discReg, err := discounts.NewRegistry(ctx, pool); err != nil {
				slog.Error("load discount registry", "error", err)
			} else {
				discountRegistryRef.Store(discReg)
				go discReg.StartHotReload(ctx, 10*time.Second)
			}
			// See markets.go's optionsEnabled: seeding option_instruments
			// rows and running the 6h re-seed ticker are pure overhead
			// for a market nothing can trade on while it's flagged off.
			if optionsEnabled {
				seedOptionInstruments(ctx, pool)
				// Re-check periodically, not just at boot: a long-lived
				// process can outlive its seeded contracts' expiries (the
				// shortest is 7 days) without ever restarting to trigger the
				// boot-time reseed above.
				go func() {
					ticker := time.NewTicker(6 * time.Hour)
					defer ticker.Stop()
					for {
						select {
						case <-ctx.Done():
							return
						case <-ticker.C:
							seedOptionInstruments(ctx, pool)
						}
					}
				}()
			}
			if cfgReg, err := config.NewRegistry(ctx, pool); err != nil {
				slog.Error("load symbol config registry", "error", err)
			} else {
				symbolRegistry = cfgReg
				go cfgReg.StartHotReload(ctx, time.Minute)
			}
		}
	}
	if symbolRegistry == nil {
		// Postgres disabled (local/dev without a DB): fall back to an empty
		// in-memory registry so futures maintenance-margin/funding config
		// simply reads as "not configured" instead of nil-panicking.
		symbolRegistry = config.NewInMemoryRegistry()
	}
	symbolRegistryRef.Store(symbolRegistry)
	if feeConfigRegistryRef.Load() == nil {
		// Postgres disabled: fall back to an in-memory registry seeded with
		// the platform's launch default rates (see feeconfig.defaultRates)
		// rather than reading back as all-zero fees.
		feeConfigRegistryRef.Store(feeconfig.NewInMemoryRegistry())
	}
	if discountRegistryRef.Load() == nil {
		// Postgres disabled: every account reads back a zero discount.
		discountRegistryRef.Store(discounts.NewInMemoryRegistry())
	}

	// IV surface store for /option-chain: nil-pool-safe (NewStore tolerates
	// pgPool == nil, e.g. Postgres disabled locally), so this is always safe
	// to construct even when the schema-ensure above never ran.
	ivStore := volsurface.NewStore(pgPool)

	// Combo (multi-leg spread) settlement: fans a native combo book's trades
	// out into two linked option-leg trades against the SAME optionsSettlement
	// standalone option orders use. See settlement.ComboSettlement's doc
	// comment for why this is genuinely atomic, unlike the old /spread
	// endpoint's two-independent-orders-plus-unwind approach.
	comboAdapter := &comboSettlementAdapter{pool: pgPool, mdSvc: mdSvc}
	comboSettlementRef.Store(settlement.NewComboSettlement(optionsSettlement, comboAdapter, comboAdapter))

	// Native OCO runs in the book. The event listener arms new protection
	// tranches for previously resting entries after their fills settle.
	attachedReg := attached.NewRegistry()
	attachedDeps := submitDeps{
		reg: reg, ledger: ledger, backend: backend, checker: checker,
		symbolRegistry: symbolRegistry, futuresSettlement: futuresSettlement, spotFeeSnapshot: spotFeeSnapshot,
		pgPool: pgPool, mdSvc: mdSvc, bus: bus, reservations: reservations, attachmentOutbox: fillJournal != nil,
	}
	attachedCh := bus.Subscribe(10_000)
	attachedListener := attached.NewListener(attachedReg, reg, reg, futuresSettlement, &spotPositionSizer{ledger: ledger})
	if fillJournal == nil {
		attachedListener.ParentFill = lateAttachedParentFill(attachedDeps, attachedReg)
	}
	go attachedListener.Run(attachedCh)

	// Futures liquidation, funding, and options expiry background loops.
	liqEngine := liquidation.New(reg, futuresSettlement, mdSvc, symbolRegistry, checker, bus, ledger)
	liqEngine.SetOptionsSettlement(optionsSettlement)
	liqEngine.Ready = func() bool {
		return recovery.ready.Load() && recovery.tradingOpen() && (!recovery.requireProof || recovery.verified.Load())
	}
	liqEngine.AccountHeld = holds.Held
	// Liquidation penalty (feeconfig.KeyLiquidation, e.g. 2%), discount-adjusted
	// per the confirmed product decision that it IS reduced by a user's fee
	// tier like any other fee. In-memory-only reads, same as feeLookup above.
	liqEngine.SetLiquidationFee(func(accountID string) fixedpoint.Fixed {
		rate := fixedpoint.Zero
		if feeReg := feeConfigRegistryRef.Load(); feeReg != nil {
			rate = feeReg.Rate(feeconfig.KeyLiquidation)
		}
		if discReg := discountRegistryRef.Load(); discReg != nil {
			rate = discountTradingFee(rate, discReg.ActiveDiscountFor(accountID))
		}
		return rate
	})
	go liqEngine.Run(ctx, time.Second)
	go runMarkPriceTriggerSweep(ctx, reg, mdSvc, time.Second, func() bool { return recovery.ready.Load() && recovery.tradingOpen() })

	fundingScheduler := settlement.NewFundingScheduler(futuresSettlement, mdSvc, symbolRegistry, bus, pgPool)
	fundingScheduler.LegacyMarketAllowed = func(symbol string) bool { return reg.CheckLegacyBook(symbol, models.Futures) == nil }
	fundingScheduler.Ready = func() bool {
		return recovery.ready.Load() && recovery.verified.Load() && recovery.tradingOpen() && len(holds.List()) == 0
	}

	expiryProcessor := settlement.NewExpiryProcessor(optionsSettlement, ledger, mdSvc, bus, backend)
	go expiryProcessor.Run(ctx, time.Minute)

	// Phase 5: Redis
	if os.Getenv("REDIS_SERVICE_URI") != "" {
		// Redis is optional cache infrastructure. Never let a transient remote
		// connection stall the trading HTTP server indefinitely at startup.
		redisCtx, redisCancel := context.WithTimeout(ctx, 8*time.Second)
		defer redisCancel()
		if rc, err := cache.NewClient(redisCtx); err == nil {
			defer rc.Close()
		} else {
			slog.Warn("redis disabled", "reason", err)
		}
	}

	// HTTP server
	mux := http.NewServeMux()
	// Public order/cancel routes remain legacy-only and cannot access any
	// protected held V2 Book. The normal matcher separately prepares its
	// concrete private candidate after exact durable legacy recovery.
	futuresStartup, err := registerStandardFuturesV2Runtime(ctx, reg, standardV2CandidateConfig{}, nil, time.Now().UTC())
	if err != nil {
		slog.Error("Futures routing unavailable", "err", err)
		os.Exit(1)
	}
	defer futuresStartup.Close()
	futuresDispatch := futuresStartup.dispatch
	// Periodic TICKER frames: one snapshot per second for ALL symbols,
	// fanned out to every connected WebSocket client (see ticker.go). This
	// is what lets the trade UI drop its per-second /ticker and 5s
	// per-market /market-summary polling without losing its 1s cadence.
	openInterest := &openInterestFeed{
		ready: func() bool {
			return recovery.ready.Load() && recovery.tradingOpen() && (!recovery.requireProof || recovery.verified.Load())
		},
		capture: func() map[string]string {
			if len(holds.List()) != 0 {
				return nil
			}
			return futuresSettlement.OpenInterestSnapshot()
		},
	}
	go runTickerBroadcaster(ctx, mdSvc, symbolRegistry, hub, time.Second, openInterest)
	mux.HandleFunc("/ws", hub.ServeWS)
	// /markets is the authoritative executable-market catalogue. It contains
	// only the five engines registered above; the frontend may continue to
	// display other assets until their separate implementation is ready.
	mux.HandleFunc("/markets", marketsHandler(symbolRegistry))
	mux.HandleFunc("/spot-fees", requireEngineServiceAuth(spotFeesHandler(spotFeeSnapshot)))
	mux.HandleFunc("/futures-fees", requireEngineServiceAuth(futuresFeesHandler(func(symbol, account string) (futuresFeeQuote, int) {
		return readFuturesFeeQuote(symbolRegistryRef.Load(), feeConfigRegistryRef.Load(), discountRegistryRef.Load(), symbol, account)
	})))
	mux.HandleFunc("/spot-buy-quote", requireEngineServiceAuth(spotBuyQuoteHandler(reg, symbolRegistry, spotFeeSnapshot)))
	mux.HandleFunc("/spot-budget-buy-quote", requireEngineServiceAuth(spotBudgetQuoteHandler(attachedDeps)))
	mux.HandleFunc("/market-summary", marketSummaryHandler(mdSvc))
	// /ticker returns real JSON (was plain-text bid/ask/mid/spread with no
	// mark price, funding, fee, or MMR — insufficient for the trade page's
	// header, which was previously falling back to fabricated ±0.01%
	// mark/index numbers and a hardcoded MMR because there was nothing real
	// to fetch). Futures-only fields (index price, funding rate, MMR) are
	// omitted for spot/options.
	mux.HandleFunc("/ticker", func(w http.ResponseWriter, r *http.Request) {
		sym := r.URL.Query().Get("symbol")
		mkt := models.MarketType(r.URL.Query().Get("market"))
		// Shares its body with the periodic TICKER WS frame (see ticker.go)
		// so the HTTP fallback and the push stream can never drift apart.
		resp, err := buildTickerResponse(mdSvc, symbolRegistry, sym, mkt, openInterest.values())
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	// Halt/resume can take an entire market offline for every trader, so they
	// need the same shared-secret gate as every other privileged endpoint —
	// previously anyone with network access to the engine's port could halt
	// any market at will.
	// Operator reconciliation for an effect whose outcome could not be proven at
	// startup. It replays the stored row under its original key, so it never
	// resubmits an order and never changes the amount.
	mux.HandleFunc("/admin/settlement/replay", requireEngineServiceAuth(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("effect_id")
		if id == "" {
			http.Error(w, "effect_id required", http.StatusBadRequest)
			return
		}
		if err := futuresSettlement.ReplayEffect(r.Context(), id); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		fmt.Fprintf(w, "replayed %s\n", id)
	}))
	// Operator recovery routes: status, audited override, and cancel-account.
	var recoveryMgr *recoveryManager
	var protection *protectionWorker
	if stateStore != nil {
		tol := fixedpoint.Zero
		if s := os.Getenv("ENGINE_RECOVERY_LOCK_TOLERANCE"); s != "" {
			v, terr := fixedpoint.FromString(s)
			if terr != nil || v.IsNegative() {
				slog.Error("ENGINE_RECOVERY_LOCK_TOLERANCE invalid; refusing to start", "value", s)
				os.Exit(1)
			}
			tol = v
		}
		var ls lockSource
		if backend.Enabled() {
			ls = backend
		}
		recoveryMgr = &recoveryManager{
			store: stateStore, backend: ls, led: ledger, fut: futuresSettlement,
			gate: recovery, holds: holds, tolerance: tol,
			legacyOwnership: reg,
			restore: func(symbol string, market models.MarketType, orders []*models.Order) error {
				eng, err := reg.GetOrCreate(symbol, market)
				if err != nil {
					return err
				}
				return eng.Restore(orders)
			},
			onBook: func(symbol string, market models.MarketType, id string) bool {
				eng, gerr := reg.Get(symbol, market)
				if gerr != nil {
					return false
				}
				_, ok := eng.OrderByID(id)
				return ok
			},
		}
		if fillJournal != nil {
			recoveryMgr.protection = fillJournal
			protection = &protectionWorker{store: fillJournal, install: (attachedPlacer{deps: attachedDeps}).installProtection,
				flush: recoveryMgr.flush, canWork: func() bool { return recovery.ready.Load() && recovery.verified.Load() && recovery.tradingOpen() },
				waitForMarket: func(intent models.ProtectionIntent) bool {
					eng, err := reg.Get(intent.Symbol, intent.Market)
					return err == nil && eng.IsHalted()
				},
				halt: func(row settlejournal.ProtectionWork, err error) {
					slog.Error("attachment outbox stopped unproven protection", "group", row.ID, "symbol", row.Symbol, "err", err)
					markets := []models.MarketType{models.Spot, models.Futures}
					if intent, err := decodeProtection(row); err == nil {
						markets = []models.MarketType{intent.Market}
					}
					for _, market := range markets {
						if _, getErr := reg.Get(row.Symbol, market); getErr == nil {
							_ = haltReg.Halt(row.Symbol, string(market), risk_admin.HaltCircuitBreak, "attachment protection requires reconciliation: "+row.ID)
						}
					}
				},
			}
			if !reg.HasHeldFuturesContracts() {
				recoveryMgr.beforeOpen = protection.drain
			} else {
				// Preserve interrupted protection and insist on explicit
				// pure legacy reconciliation instead of pre-cutover replay.
				protection = nil
			}
		}
		registerRecoveryRoutes(mux, recoveryMgr, futuresSettlement.BlockedAccounts)
	}
	withPersist := func(h http.HandlerFunc) http.HandlerFunc {
		if recoveryMgr == nil {
			return h
		}
		return recoveryMgr.persistAfter(h)
	}
	mux.HandleFunc("/admin/halt", requireEngineServiceAuth(func(w http.ResponseWriter, r *http.Request) {
		sym, mkt := r.URL.Query().Get("symbol"), r.URL.Query().Get("market")
		if err := haltReg.Halt(sym, mkt, risk_admin.HaltManual, "admin"); err != nil {
			http.Error(w, "halt failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		fmt.Fprintf(w, "halted %s/%s\n", sym, mkt)
	}))
	mux.HandleFunc("/admin/resume", requireEngineServiceAuth(func(w http.ResponseWriter, r *http.Request) {
		sym, mkt := r.URL.Query().Get("symbol"), r.URL.Query().Get("market")
		if fillJournal != nil {
			blocked, err := fillJournal.ProtectionBlocksResume(r.Context(), sym)
			if blocked || err != nil {
				http.Error(w, "cannot resume before attachment recovery is proven", http.StatusConflict)
				return
			}
		}
		if err := haltReg.Resume(sym, mkt); err != nil {
			http.Error(w, "resume failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		fmt.Fprintf(w, "resumed %s/%s\n", sym, mkt)
	}))
	// Halt STATUS. Without this, a halted symbol was invisible: a settlement
	// failure halts a market for every account trading it, and the only way
	// to discover that had happened was to read the engine's own logs or to
	// notice every order suddenly rejecting. Nothing could list what was
	// halted, so nothing could offer to un-halt it — recovery meant a manual
	// curl carrying the engine shared secret. Dex-Backend proxies this behind
	// the admin session so the admin UI can show and clear halts.
	mux.HandleFunc("/admin/halted", requireEngineServiceAuth(func(w http.ResponseWriter, r *http.Request) {
		records := haltReg.HaltedSymbols()
		out := make([]map[string]string, 0, len(records))
		for _, rec := range records {
			out = append(out, map[string]string{
				"symbol": rec.Symbol,
				"market": rec.Market,
				"reason": string(rec.Reason),
				"note":   rec.Note,
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"halted": out})
	}))
	mux.HandleFunc("/order", requireEngineServiceAuth(futuresDispatch.wrap(futuresV2Place, withPersist(orderHandler(submitDeps{
		reg: reg, ledger: ledger, backend: backend, checker: checker,
		symbolRegistry: symbolRegistry, futuresSettlement: futuresSettlement, spotFeeSnapshot: spotFeeSnapshot,
		pgPool: pgPool, mdSvc: mdSvc, bus: bus, reservations: reservations,
	})))))

	mux.HandleFunc("/spot-budget-buy", requireEngineServiceAuth(withPersist(spotBudgetOrderHandler(attachedDeps))))

	mux.HandleFunc("/attached-order", withPersist(attachedOrderHandler(attachedDeps, attachedReg)))

	// Options/combo trading is DISABLED (product decision: crypto spot/futures
	// only for now). The route itself is commented out — not registered, not
	// a stub returning "coming soon" — so a request here gets a plain 404
	// from the mux like any endpoint that doesn't exist, instead of the
	// engine confirming "there is combo trading and it's coming soon". The
	// "Coming Soon" messaging lives purely in the frontend now; the API
	// surface says nothing either way. spreadHandler and everything it calls
	// (validateAndPrepareCombo, ComboSettlement, etc.) are untouched —
	// re-enabling is uncommenting this block.
	// mux.HandleFunc("/spread", spreadHandler(submitDeps{
	// 	reg: reg, ledger: ledger, backend: backend, checker: checker,
	// 	symbolRegistry: symbolRegistry, futuresSettlement: futuresSettlement,
	// 	pgPool: pgPool, mdSvc: mdSvc, bus: bus,
	// }))

	mux.HandleFunc("/cancel", requireEngineServiceAuth(futuresDispatch.wrap(futuresV2Cancel, withPersist(cancelHandler(submitDeps{
		reg: reg, ledger: ledger, backend: backend, checker: checker,
	})))))
	mux.HandleFunc("/amend", requireEngineServiceAuth(withPersist(amendHandler(submitDeps{
		reg: reg, ledger: ledger, backend: backend, symbolRegistry: symbolRegistry,
		futuresSettlement: futuresSettlement, spotFeeSnapshot: spotFeeSnapshot,
	}))))
	// Internal market-maker batch replacement. Unlike /order and /cancel this
	// route installs a full passive ladder in one engine command.
	mux.HandleFunc("/market-maker/replace", requireEngineServiceAuth(withPersist(marketMakerReplaceHandler(submitDeps{
		reg: reg, ledger: ledger, backend: backend, checker: checker,
		symbolRegistry: symbolRegistry, futuresSettlement: futuresSettlement, spotFeeSnapshot: spotFeeSnapshot,
		pgPool: pgPool, mdSvc: mdSvc, bus: bus, mmAcctLocks: newMMAccountLocks(),
	}))))

	mux.HandleFunc("/depth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		sym := q.Get("symbol")
		mkt := models.MarketType(q.Get("market"))
		levels := 20
		if lv := q.Get("levels"); lv != "" {
			if n, err := strconv.Atoi(lv); err == nil && n > 0 {
				levels = n
			}
		}
		eng, err := reg.Get(sym, mkt)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		bidLevels, askLevels := eng.Depth(levels)
		toDTO := func(levels []orderbook.LevelSnapshot) []DepthLevel {
			out := make([]DepthLevel, 0, len(levels))
			var total fixedpoint.Fixed
			for _, l := range levels {
				total = total.Add(l.TotalQuantity)
				out = append(out, DepthLevel{
					Price: l.Price.String(),
					Size:  l.TotalQuantity.String(),
					Total: total.String(),
				})
			}
			return out
		}
		writeJSON(w, http.StatusOK, DepthResponse{
			Symbol: sym, Market: string(mkt),
			Bids: toDTO(bidLevels), Asks: toDTO(askLevels),
		})
	})

	mux.HandleFunc("/trades", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		sym := q.Get("symbol")
		mkt := q.Get("market")
		limit := 50
		if lv := q.Get("limit"); lv != "" {
			if n, err := strconv.Atoi(lv); err == nil && n > 0 {
				limit = n
			}
		}
		trades := tradeHistory.Recent(sym, mkt, limit)
		dtos := make([]TradeDTO, 0, len(trades))
		for _, t := range trades {
			side := "BUY"
			if t.MakerSide == models.Buy {
				// taker is opposite of the resting (maker) side
				side = "SELL"
			}
			dtos = append(dtos, TradeDTO{
				ID: t.ID, Symbol: t.Symbol, Market: string(t.Market),
				Price: t.Price.String(), Quantity: t.Quantity.String(),
				Side: side, Timestamp: t.ExecutedAt.UnixMilli(),
			})
		}
		writeJSON(w, http.StatusOK, TradesResponse{Symbol: sym, Market: mkt, Trades: dtos})
	})

	mux.HandleFunc("/orders", requireEngineServiceAuth(func(w http.ResponseWriter, r *http.Request) {
		account := r.URL.Query().Get("account")
		if account == "" {
			http.Error(w, "account is required", http.StatusBadRequest)
			return
		}
		out := make([]OpenOrderDTO, 0)
		for _, key := range reg.Symbols() {
			eng, err := reg.Get(key.Symbol, key.Market)
			if err != nil {
				continue
			}
			for _, o := range eng.AllOrders() {
				if o.AccountID != account {
					continue
				}
				out = append(out, openOrderDTO(o))
			}
		}
		writeJSON(w, http.StatusOK, OrdersResponse{Orders: out})
	}))
	mux.HandleFunc("/order-history", requireEngineServiceAuth(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		account := q.Get("account")
		if account == "" {
			http.Error(w, "account is required", http.StatusBadRequest)
			return
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		before, _ := time.Parse(time.RFC3339Nano, q.Get("before"))
		after, _ := time.Parse(time.RFC3339Nano, q.Get("after"))
		items, err := persistence.OrderHistory(r.Context(), pgPool, persistence.OrderHistoryFilter{
			Account: account, Symbol: q.Get("symbol"), Market: q.Get("market"),
			After: after, Before: before, Limit: limit,
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out := make([]OrderHistoryDTO, 0, len(items))
		for _, o := range items {
			out = append(out, OrderHistoryDTO{
				ID: o.ID, Symbol: o.Symbol, Market: o.Market, Side: o.Side, Type: o.Type,
				Price: o.Price.String(), Quantity: o.Quantity.String(), Filled: o.Filled.String(),
				Status: o.Status, RejectReason: o.RejectReason,
				AvgFillPrice: o.AvgFillPrice.String(), FeePaid: o.FeePaid.String(),
				CreatedAt: o.CreatedAt.UTC().Format(time.RFC3339Nano), UpdatedAt: o.UpdatedAt.UTC().Format(time.RFC3339Nano),
			})
		}
		resp := OrderHistoryResponse{Orders: out}
		if len(out) > 0 {
			resp.NextCursor = out[len(out)-1].CreatedAt
		}
		writeJSON(w, http.StatusOK, resp)
	}))

	// /fills is the fill-level complement to /order-history: individual trade
	// executions rather than per-order aggregates, for a "recent fills" or
	// "trade history" view that shows each execution as its own row.
	mux.HandleFunc("/fills", requireEngineServiceAuth(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		account := q.Get("account")
		if account == "" {
			http.Error(w, "account is required", http.StatusBadRequest)
			return
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		before, _ := time.Parse(time.RFC3339Nano, q.Get("before"))
		after, _ := time.Parse(time.RFC3339Nano, q.Get("after"))
		items, err := persistence.Fills(r.Context(), pgPool, persistence.FillsFilter{
			Account: account, Symbol: q.Get("symbol"), Market: q.Get("market"),
			After: after, Before: before, Limit: limit,
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out := make([]FillDTO, 0, len(items))
		for _, f := range items {
			out = append(out, FillDTO{
				TradeID: f.TradeID, OrderID: f.OrderID, Symbol: f.Symbol, Market: f.Market, Side: f.Side,
				Price: f.Price.String(), Quantity: f.Quantity.String(), FeePaid: f.FeePaid.String(),
				ExecutedAt: f.ExecutedAt.UTC().Format(time.RFC3339Nano),
			})
		}
		resp := FillsResponse{Fills: out}
		if len(out) > 0 {
			resp.NextCursor = out[len(out)-1].ExecutedAt
		}
		writeJSON(w, http.StatusOK, resp)
	}))

	// /funding-history is the persisted, queryable complement to the live
	// WebSocket FUNDING event: previously the frontend only had the
	// ephemeral WS stream (capped client-side, wiped on refresh), even
	// though funding payments were already being written to Postgres.
	mux.HandleFunc("/funding-history", requireEngineServiceAuth(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		account := q.Get("account")
		if account == "" {
			http.Error(w, "account is required", http.StatusBadRequest)
			return
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		before, _ := time.Parse(time.RFC3339Nano, q.Get("before"))
		after, _ := time.Parse(time.RFC3339Nano, q.Get("after"))
		items, err := persistence.FundingHistory(r.Context(), pgPool, persistence.HistoryFilter{
			Account: account, Symbol: q.Get("symbol"), After: after, Before: before, Limit: limit,
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out := make([]FundingPaymentDTO, 0, len(items))
		for _, it := range items {
			out = append(out, FundingPaymentDTO{
				Symbol: it.Symbol, Rate: it.Rate.String(), Amount: it.Amount.String(),
				CreatedAt: it.CreatedAt.UTC().Format(time.RFC3339Nano),
			})
		}
		resp := FundingHistoryResponse{Payments: out}
		if len(out) > 0 {
			resp.NextCursor = out[len(out)-1].CreatedAt
		}
		writeJSON(w, http.StatusOK, resp)
	}))

	// /pnl-history returns authoritative realized PnL per position close
	// (full or partial), including whether it was a forced liquidation.
	// This settlement math already existed in FuturesSettlement.closePortion
	// but was previously applied to the ledger only, never recorded.
	mux.HandleFunc("/pnl-history", requireEngineServiceAuth(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		account := q.Get("account")
		if account == "" {
			http.Error(w, "account is required", http.StatusBadRequest)
			return
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		before, _ := time.Parse(time.RFC3339Nano, q.Get("before"))
		after, _ := time.Parse(time.RFC3339Nano, q.Get("after"))
		items, err := persistence.RealizedPnlHistory(r.Context(), pgPool, persistence.HistoryFilter{
			Account: account, Symbol: q.Get("symbol"), After: after, Before: before, Limit: limit,
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out := make([]RealizedPnlDTO, 0, len(items))
		for _, it := range items {
			out = append(out, RealizedPnlDTO{
				Symbol: it.Symbol, ClosedQty: it.ClosedQty.String(), Pnl: it.Pnl.String(),
				MarginReturned: it.MarginReturned.String(), IsLiquidation: it.IsLiquidation,
				CreatedAt: it.CreatedAt.UTC().Format(time.RFC3339Nano),
			})
		}
		resp := PnlHistoryResponse{Entries: out}
		if len(out) > 0 {
			resp.NextCursor = out[len(out)-1].CreatedAt
		}
		writeJSON(w, http.StatusOK, resp)
	}))

	// /order/status reports the real state of a single order so a maker bot can
	// tell an actual (possibly partial) fill apart from a self-trade-prevention
	// cancel or an order lost to an engine restart. The live book is the
	// synchronous source of truth for resting orders; once an order leaves the
	// book we fall back to the durable Postgres record. When neither knows the
	// order (e.g. the async writer hasn't flushed it yet), found=false and the
	// caller accounts nothing rather than assuming a full fill.
	mux.HandleFunc("/order/status", requireEngineServiceAuth(futuresDispatch.wrap(futuresV2Status, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		orderID := q.Get("id")
		symbol := q.Get("symbol")
		market := models.MarketType(q.Get("market"))
		if orderID == "" {
			http.Error(w, "id is required", http.StatusBadRequest)
			return
		}
		if symbol != "" {
			if o, resting, err := reg.OrderByID(symbol, market, orderID); err == nil && resting {
				writeJSON(w, http.StatusOK, OrderStatusResponse{
					OrderID: orderID, Found: true, Resting: true,
					Status: string(o.Status), Filled: o.Filled.String(),
				})
				return
			}
		}
		// Not resting: consult the durable record for its terminal state.
		st, err := persistence.OrderStatusByID(r.Context(), pgPool, orderID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !st.Found {
			writeJSON(w, http.StatusOK, OrderStatusResponse{OrderID: orderID, Found: false})
			return
		}
		writeJSON(w, http.StatusOK, OrderStatusResponse{
			OrderID: orderID, Found: true, Resting: false,
			Status: st.Status, Filled: st.Filled.String(),
		})
	})))

	mux.HandleFunc("/admin/balance", requireEngineServiceAuth(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		account := q.Get("account")
		asset := q.Get("asset")
		if account == "" || asset == "" {
			http.Error(w, "account and asset are required", http.StatusBadRequest)
			return
		}
		// market defaults to SPOT for back-compat with existing callers/tooling
		// that query this debug endpoint without a market parameter — SPOT is
		// the general-purpose pool external balance-movement (deposits,
		// admin adjustments, withdrawals) targets by default, same rationale
		// as /internal/ledger/sync below.
		market := models.MarketType(strings.ToUpper(q.Get("market")))
		if market == "" {
			market = models.Spot
		}
		writeJSON(w, http.StatusOK, BalanceResponse{
			Account:   account,
			Asset:     asset,
			Balance:   ledger.Balance(account, market, asset).String(),
			Reserved:  ledger.Reserved(account, market, asset).String(),
			Available: ledger.Available(account, market, asset).String(),
		})
	}))

	// /internal/ledger/sync lets Dex-Backend keep the engine's in-memory risk
	// ledger in step with real Postgres balance changes (deposits, approved
	// withdrawals). Authenticated with the same shared secret used for the
	// reverse-direction backendclient calls.
	mux.HandleFunc("/internal/ledger/sync", func(w http.ResponseWriter, r *http.Request) {
		engineSecret := os.Getenv("DEX_BACKEND_ENGINE_SECRET")
		if engineSecret == "" || r.Header.Get("X-Engine-Secret") != engineSecret {
			http.Error(w, "not authorized", http.StatusForbidden)
			return
		}
		var req struct {
			AccountID string `json:"accountId"`
			Market    string `json:"market"`
			Asset     string `json:"asset"`
			Amount    string `json:"amount"`
			Direction string `json:"direction"`
			RequestID string `json:"requestId"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.AccountID == "" {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		amount, err := fixedpoint.FromString(req.Amount)
		if err != nil || !amount.IsPositive() {
			http.Error(w, "amount must be a positive decimal", http.StatusBadRequest)
			return
		}
		if !ledgerSyncDedup.claim(req.RequestID) {
			// Same requestId already applied (M4): a retried call, not a
			// new one — report success without re-applying so the caller's
			// retry sees the same outcome as the original attempt.
			w.WriteHeader(http.StatusOK)
			return
		}
		// External balance movement for a REAL user (deposits, admin
		// adjustments, approved withdrawals) always targets the SPOT pool
		// by omitting market: Dex-Backend's user_balances is the
		// general-purpose wallet a user's funds land in by default, and
		// moving funds into Futures/Options is an explicit, in-engine
		// action (TransferBetweenPools) a user takes afterward — never an
		// implicit side effect of an external deposit/withdrawal.
		//
		// An explicit market is for internal desk-wallet funding only (see
		// bots' mm.Service.Deposit/Withdraw/recreditDesk): a Futures/Options
		// market-maker desk's admin-attested capital must land directly in
		// that same pool, since its own orders reserve against it — a desk
		// funded via the SPOT default here had its collateral sit in SPOT
		// forever while every order it placed rejected "insufficient
		// balance" against FUTURES, which stayed at 0 permanently (the bug
		// this parameter closes).
		market := models.MarketType(strings.ToUpper(req.Market))
		if market == "" {
			market = models.Spot
		}
		switch req.Direction {
		case "credit":
			ledger.Credit(req.AccountID, market, req.Asset, amount)
		case "debit":
			if err := ledger.Debit(req.AccountID, market, req.Asset, amount); err != nil {
				// Didn't actually apply: release the id so a legitimate
				// retry (after the underlying issue is fixed) isn't
				// silently swallowed as "already done".
				ledgerSyncDedup.release(req.RequestID)
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
		default:
			ledgerSyncDedup.release(req.RequestID)
			http.Error(w, "direction must be credit or debit", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	// /internal/transfer moves funds between an account's own market pools
	// (e.g. Spot -> Futures) inside the engine's in-memory ledger — the only
	// way balance should ever cross a market boundary (Phase 2 of
	// ~/.claude/plans/wallet-separation.md). Called by Dex-Backend's
	// user-facing POST /wallet/transfer after it authenticates the end user;
	// this endpoint itself trusts the shared engine secret the same way
	// every other requireEngineServiceAuth route does. The engine is the
	// live source of truth for both pools, so the move happens here first,
	// then Postgres's user_balances mirror is updated best-effort via the
	// existing backendclient Async path — exactly the same pattern every
	// other ledger mutation in this file already follows.
	mux.HandleFunc("/internal/transfer", requireEngineServiceAuth(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			AccountID  string `json:"accountId"`
			FromMarket string `json:"fromMarket"`
			ToMarket   string `json:"toMarket"`
			Asset      string `json:"asset"`
			Amount     string `json:"amount"`
			RequestID  string `json:"requestId"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.AccountID == "" {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		fromMarket := models.MarketType(strings.ToUpper(req.FromMarket))
		toMarket := models.MarketType(strings.ToUpper(req.ToMarket))
		if fromMarket == "" || toMarket == "" {
			http.Error(w, "fromMarket and toMarket are required", http.StatusBadRequest)
			return
		}
		if fromMarket == toMarket {
			http.Error(w, "fromMarket and toMarket must differ", http.StatusBadRequest)
			return
		}
		amount, err := fixedpoint.FromString(req.Amount)
		if err != nil || !amount.IsPositive() {
			http.Error(w, "amount must be a positive decimal", http.StatusBadRequest)
			return
		}
		if !ledgerSyncDedup.claim(req.RequestID) {
			// Same requestId already applied: a retried call, not a new
			// transfer — report success without moving funds a second time.
			w.WriteHeader(http.StatusOK)
			return
		}
		if err := ledger.TransferBetweenPools(req.AccountID, fromMarket, toMarket, req.Asset, amount); err != nil {
			ledgerSyncDedup.release(req.RequestID)
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		// Mirror into Postgres: debit the source pool's row, credit the
		// destination pool's row, both via the plain credit endpoint (which
		// accepts a negative amount as a debit — see InternalCreditBalance)
		// since this is a direct balance move, not settlement of a prior
		// lock. Best-effort/async like every other post-mutation sync in
		// this file — the engine's in-memory ledger is already authoritative
		// and correct at this point regardless of whether this HTTP
		// round-trip succeeds.
		if backend.Enabled() {
			rawAmount := backendclient.ToRawUnits(amount)
			debitKey := req.RequestID + ":transfer-debit"
			backendclient.Async(backendclient.PendingSync{Op: "credit", AccountID: req.AccountID, Market: string(fromMarket), Asset: req.Asset, Amount: "-" + rawAmount, IdempotencyKey: debitKey}, func(ctx context.Context) error {
				return backend.CreditMarketIdempotent(ctx, req.AccountID, string(fromMarket), req.Asset, "-"+rawAmount, debitKey)
			})
			creditKey := req.RequestID + ":transfer-credit"
			backendclient.Async(backendclient.PendingSync{Op: "credit", AccountID: req.AccountID, Market: string(toMarket), Asset: req.Asset, Amount: rawAmount, IdempotencyKey: creditKey}, func(ctx context.Context) error {
				return backend.CreditMarketIdempotent(ctx, req.AccountID, string(toMarket), req.Asset, rawAmount, creditKey)
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":     "transferred",
			"accountId":  req.AccountID,
			"fromMarket": string(fromMarket),
			"toMarket":   string(toMarket),
			"asset":      req.Asset,
			"amount":     amount.String(),
		})
	}))

	mux.HandleFunc("/positions", requireEngineServiceAuth(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		account := q.Get("account")
		if account == "" {
			http.Error(w, "account is required", http.StatusBadRequest)
			return
		}
		out := PositionsResponse{
			Futures: make([]FuturesPositionDTO, 0),
			Options: make([]OptionsPositionDTO, 0),
		}
		for _, p := range futuresSettlement.AllPositions() {
			if p.AccountID != account || p.Size.IsZero() {
				continue
			}
			mark := fixedpoint.Zero
			if ticker, err := mdSvc.Ticker(p.Symbol, models.Futures); err == nil {
				mark = ticker.MarkPrice
			}
			out.Futures = append(out.Futures, FuturesPositionDTO{
				Symbol: p.Symbol, Side: string(p.Side), Size: p.Size.String(),
				EntryPrice: p.EntryPrice.String(), MarkPrice: mark.String(),
				Margin: p.Margin.String(), Leverage: p.Leverage, MarginMode: p.EffectiveMarginMode(),
				UnrealizedPnl: p.PnL(mark).String(), LiquidationPending: p.LiquidationPending,
			})
		}
		for _, p := range optionsSettlement.AllPositions() {
			if p.AccountID != account || p.Size.IsZero() {
				continue
			}
			out.Options = append(out.Options, OptionsPositionDTO{
				Symbol: p.Symbol, OptionType: p.OptionType, StrikePrice: p.StrikePrice.String(),
				Expiry: p.Expiry.Format(time.RFC3339), Size: p.Size.String(), Premium: p.Premium.String(),
			})
			accumulatePortfolioGreeks(&out.OptionsGreeks, p, mdSvc, ivStore, r.Context())
		}
		writeJSON(w, http.StatusOK, out)
	}))

	// Options trading is DISABLED (product decision: crypto spot/futures only
	// for now). This whole route is commented out of the mux — not registered,
	// not a stub returning "coming soon" — so a request to /option-chain gets a
	// plain 404 like any endpoint that doesn't exist. The API surface says
	// nothing about options either way; "Coming Soon" is frontend-only
	// messaging now, driven by the frontend simply never calling this endpoint,
	// not by anything this endpoint says back. Nothing below is deleted —
	// uncomment this whole block (and submit.go/spread.go's matching sections)
	// to bring options back.
	//
	// 	mux.HandleFunc("/option-chain", func(w http.ResponseWriter, r *http.Request) {

	// 		q := r.URL.Query()
	// 		underlying := q.Get("underlying")
	// 		if underlying == "" {
	// 			http.Error(w, "underlying is required", http.StatusBadRequest)
	// 			return
	// 		}
	// 		spotTicker, err := mdSvc.Ticker(underlying, models.Spot)
	// 		if err != nil || spotTicker.MidPrice.IsZero() {
	// 			http.Error(w, "no mark price for underlying", http.StatusNotFound)
	// 			return
	// 		}
	// 		spot, _ := spotTicker.MidPrice.Float64()
	//
	// 		const assumedVol = 0.6 // annualized IV assumption until a real vol surface exists
	// 		const riskFreeRate = 0.03
	//
	// 		instruments, err := loadOptionInstruments(ctx, pgPool, underlying)
	// 		if err != nil {
	// 			http.Error(w, err.Error(), http.StatusInternalServerError)
	// 			return
	// 		}
	// 		out := make([]OptionChainEntry, 0, len(instruments))
	// 		for _, inst := range instruments {
	// 			strike, _ := inst.Strike.Float64()
	// 			tYears := time.Until(inst.Expiry).Hours() / 24 / 365
	// 			if tYears <= 0 {
	// 				continue
	// 			}
	// 			isCall := inst.OptionType == "CALL"
	//
	// 			// vol starts from the IV surface's interpolation across this
	// 			// expiry's other observed strikes (nearby contracts that have
	// 			// recently had a live book) rather than a single flat guess for
	// 			// the whole chain — a strike near actively-quoted neighbors gets
	// 			// a much better estimate than one 60% assumption applied
	// 			// everywhere. Falls back to assumedVol only when there is
	// 			// nothing nearby to interpolate from yet (e.g. right after a
	// 			// fresh contract is seeded, before any strike on this expiry has
	// 			// ever traded).
	// 			vol := assumedVol
	// 			if iv, ok := ivStore.Interpolate(r.Context(), underlying, inst.Strike, inst.Expiry, inst.OptionType); ok {
	// 				vol = iv
	// 			}
	// 			theo := pricing.Price(spot, strike, tYears, vol, riskFreeRate, isCall)
	//
	// 			// Blend with the instrument's own order book when it has live two-
	// 			// sided quotes: a thin/never-traded strike falls back to pure
	// 			// theoretical (mdSvc has no ticker for it at all until an order
	// 			// touches it — see validateAndPrepareOption's mdSvc.Register), but
	// 			// once quoted, the book mid is real price discovery and should not
	// 			// be ignored in favor of the (interpolated or flat) vol guess.
	// 			price := theo
	// 			if bookTicker, err := mdSvc.Ticker(inst.Symbol, models.Options); err == nil && bookTicker.MidPrice.IsPositive() {
	// 				bookMid, _ := bookTicker.MidPrice.Float64()
	// 				price = (theo + bookMid) / 2
	// 				// Re-imply vol from the blended price so the displayed
	// 				// IV/greeks match what's actually being quoted, not the
	// 				// interpolated/flat starting guess — bisection is cheap and
	// 				// this endpoint is polled, not hot-path. This freshly-implied
	// 				// IV is also what gets persisted below for OTHER strikes on
	// 				// this expiry to interpolate from next time.
	// 				if iv := pricing.ImpliedVol(price, spot, strike, tYears, riskFreeRate, isCall); iv > 0 {
	// 					vol = iv
	// 					ivStore.Record(r.Context(), underlying, inst.Strike, inst.Expiry, inst.OptionType, iv)
	// 				}
	// 			}
	// 			if price < 0 {
	// 				price = 0
	// 			}
	// 			greeks := pricing.CalcGreeks(spot, strike, tYears, vol, riskFreeRate, isCall)
	// 			spread := math.Max(price*0.02, 0.01)
	// 			out = append(out, OptionChainEntry{
	// 				Symbol: inst.Symbol, OptionType: inst.OptionType, Strike: inst.Strike.String(),
	// 				Expiry: inst.Expiry.Format(time.RFC3339),
	// 				Bid:    fmt.Sprintf("%.4f", math.Max(price-spread/2, 0)),
	// 				Ask:    fmt.Sprintf("%.4f", price+spread/2),
	// 				Mid:    fmt.Sprintf("%.4f", price),
	// 				IV:     vol * 100,
	// 				Delta:  greeks.Delta, Gamma: greeks.Gamma, Theta: greeks.Theta, Vega: greeks.Vega, Rho: greeks.Rho,
	// 			})
	// 		}
	// 		// Real per-instrument fee from symbol_configs (market=OPTIONS, keyed
	// 		// by the underlying — see seed.go's BTC-BI2XUSD OPTIONS row), not a
	// 		// frontend-hardcoded literal. Falls back to the schema default
	// 		// (0.001 = 0.1%, matching the previous hardcoded value) if the
	// 		// registry has no row yet, so this never regresses to a worse
	// 		// default than what was already assumed.
	// 		makerFeePct, takerFeePct := "0.1", "0.1"
	// 		if cfg, err := symbolRegistryRef.Load().Get(underlying, models.Options); err == nil {
	// 			makerFeePct = cfg.MakerFee.Mul(fixedpoint.FromInt64(100)).String()
	// 			takerFeePct = cfg.TakerFee.Mul(fixedpoint.FromInt64(100)).String()
	// 		}
	// 		writeJSON(w, http.StatusOK, OptionChainResponse{
	// 			Underlying: underlying, Spot: spotTicker.MidPrice.String(), Chain: out,
	// 			MakerFeePct: makerFeePct, TakerFeePct: takerFeePct,
	// 		})
	// 	})

	// ReadHeaderTimeout/ReadTimeout/IdleTimeout were previously unset, leaving
	// this server open to slow-header (Slowloris-style) connections tying up
	// a goroutine indefinitely. WriteTimeout is intentionally NOT set: /ws
	// is a long-lived streaming connection that must not be cut off by a
	// fixed write deadline.
	recovery.next = mux
	recovery.ready.Store(!backend.Enabled())
	// ENGINE_HTTP_ADDR lets tests and isolated runs bind their own port;
	// production keeps the default :8080.
	httpAddr := os.Getenv("ENGINE_HTTP_ADDR")
	if httpAddr == "" {
		httpAddr = ":8080"
	}
	srv := &http.Server{
		Addr:              httpAddr,
		Handler:           withRateLimit(withCORS(withMaxBody(recovery))),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	listener, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		slog.Error("failed to bind HTTP listener", "addr", srv.Addr, "error", err)
		os.Exit(1)
	}
	go func() {
		slog.Info("HTTP server listening", "addr", srv.Addr)
		if err := srv.Serve(listener); err != nil && err != http.ErrServerClosed {
			slog.Error("http server", "error", err)
		}
	}()

	// Startup ledger backfill: Dex-Backend calls back into this engine's own
	// /internal/ledger/sync for each nonzero balance, so it must run only
	// after the listener above is bound (guaranteed by net.Listen returning
	// above, not by the goroutine having reached Serve yet). Fail-open: an
	// unreachable Dex-Backend at boot shouldn't block the engine from serving
	// traffic.
	if backend.Enabled() {
		for {
			synced, failed, total, err := backend.Backfill(ctx)
			if err == nil && failed == 0 {
				recovery.ready.Store(true)
				slog.Info("startup ledger backfill complete", "synced", synced, "failed", failed, "total", total)
				break
			}
			slog.Error("startup ledger backfill incomplete; trading unavailable", "error", err, "synced", synced, "failed", failed, "total", total)
			// A refused connection means the request never reached the backend.
			// Other failures may have applied credits and cannot safely be retried.
			if !errors.Is(err, syscall.ECONNREFUSED) {
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
		}
	}

	// Rebuild resting orders, positions and reservations from the durable store
	// and prove them against the settlement journal and the backend's locks.
	// Trading stays held until that succeeds (or an operator overrides it).
	if recoveryMgr != nil && recovery.ready.Load() {
		recoveryMgr.Run(ctx, stateMeta)
	}
	if reg.HasHeldFuturesContracts() {
		var staged *standardV2CandidateService
		if v2Provision.provider != nil && recovery.requireProof && recovery.ready.Load() &&
			recovery.verified.Load() && !recovery.overridden.Load() && !recovery.flushHold.Load() {
			staged, err = v2Provision.prepare(ctx, reg, time.Now().UTC())
			if err != nil {
				slog.Error("Futures V2 private staging refused; protected legacy holds remain")
			}
		}
		if staged != nil {
			defer func() {
				shut, stop := context.WithTimeout(context.Background(), 5*time.Second)
				defer stop()
				_ = staged.close(shut)
			}()
		}
		// Even a green privately recovered lane is not trading approval.
		// Do not bind the private mutation server before all required
		// contracts, including the independently fed platform token, can
		// pass the complete release and receipt-publisher gates.
		var bi2xHeld *standardV2BI2XHeldRecovered
		if staged != nil && v2Provision.bi2xHeld != nil {
			if v2Provision.bi2xRuntime == nil {
				bi2xHeld, err = v2Provision.bi2xHeld.prepare(ctx, reg)
			} else {
				// Read-only held proof may verify previous canonical cancel
				// and close receipts. It never grants a live exit or opening.
				bi2xHeld, err = v2Provision.bi2xHeld.prepareForClose(ctx, reg)
			}
			if err != nil {
				slog.Error("BI2X shared-wallet recovery withheld; protected legacy hold remains")
			}
		}
		if bi2xHeld != nil {
			defer bi2xHeld.book.Stop()
		}
		platformState, sourceTime := v2Provision.platformStateWithSourceTime(ctx)
		coverage := standardV2StagingInventoryWithBI2X(reg, staged, platformState, bi2xHeld)
		bi2xRuntimeProof := v2Provision.bi2xRuntime.state(ctx, reg, staged, bi2xHeld, coverage, sourceTime, time.Now().UTC())
		if platformState == "EXACT_NATIVE_FEED_OBSERVED" && !freshStandardV2PlatformSourceTime(sourceTime, time.Now().UTC()) {
			coverage = standardV2StagingInventoryWithBI2X(reg, staged, "STALE_OR_FUTURE", bi2xHeld)
			if bi2xRuntimeProof == bi2xRuntimeReadProof {
				bi2xRuntimeProof = bi2xRuntimeWithheld
			}
		}
		slog.Info("Futures V2 staged coverage; all admission remains closed", "contracts", coverage,
			"all_contracts_staged", standardV2AllFuturesStaged(coverage), "bi2x_held_runtime_read_proof", bi2xRuntimeProof)
	}
	if recoveryMgr != nil {
		go recoveryMgr.runFlusher(ctx, 250*time.Millisecond)
	}
	if protection != nil {
		go protection.run(ctx)
	}

	// No funding snapshots before wallet backfill and position recovery.
	if pgPool != nil && backend.Enabled() {
		go fundingScheduler.Run(ctx, time.Minute)
	} else {
		slog.Warn("funding disabled: requires durable journal and backend wallet")
	}

	// The integration-test demo seeder injects fake orders (buy@99-100,
	// sell@102-103) straight into the real BTC-USDT SPOT book on every boot.
	// That's fine for a local smoke test but was previously unconditional —
	// running it against a real deployment silently corrupts the one spot
	// market with orders nowhere near the real price, and skews the options
	// chain's underlying spot ticker along with it. Opt-in only now.
	if os.Getenv("ENGINE_DEMO_SEED") == "true" && !reg.HasHeldFuturesContracts() {
		runDemo(reg, ledger)
	}

	<-ctx.Done()
	slog.Info("shutting down")
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutCancel()
	srv.Shutdown(shutCtx)
	if kafkaPub != nil {
		kafkaPub.Close()
	}
	slog.Info("shutdown complete")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// runMarkPriceTriggerSweep periodically drives Engine.CheckMarkPriceTriggers
// for every registered FUTURES symbol, on the same 1s cadence
// liquidation.Engine already sweeps positions on.
//
// Added 2026-09-16: closes a real gap in Take Profit / Stop Loss protection.
// A resting stop order (this is how a futures TP/SL leg from internal/
// attached actually rests on the book — see BuildLegOrder) previously only
// got re-evaluated automatically as a side effect of a NEW trade printing on
// that same symbol's book (orderbook.Book.processStopTriggers, invoked from
// every Submit). Liquidation, by contrast, has always watched the
// continuous mark price (marketdata.Service's blended mid/last-trade price)
// on this same kind of timer instead of waiting for a trade. In a quiet or
// thin book, the mark price can drift past a user's SL/TP level with no
// real trade occurring there to fire the old path — a supposedly-protected
// position would stay unprotected until the next real trade happened to
// occur at that price, however long that took. This sweep makes TP/SL use
// the same continuously-watched mark price liquidation already relies on,
// without changing how a real trade still triggers stops immediately (both
// paths ultimately share orderbook.Book's processStopTriggersAt, so they
// can never disagree about what "triggered" means).
//
// Iterates reg.Symbols() (not a static market list) so it automatically
// covers every futures book that exists at sweep time, including any
// created after startup.
func runMarkPriceTriggerSweep(ctx context.Context, reg *matching.Registry, mdSvc *marketdata.Service, every time.Duration, ready func() bool) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if !ready() {
				continue
			}
			for _, key := range reg.Symbols() {
				if key.Market != models.Futures {
					continue // TP/SL is futures-only (see trade.go's attached-order handler)
				}
				eng, err := reg.Get(key.Symbol, key.Market)
				if err != nil {
					continue // unregistered between Symbols() and Get(): benign race, skip this tick
				}
				t, terr := mdSvc.Ticker(key.Symbol, key.Market)
				if terr != nil || !t.MarkPrice.IsPositive() {
					continue // no mark price yet for this symbol: nothing to check against
				}
				eng.CheckMarkPriceTriggers(t.MarkPrice)
			}
		case <-ctx.Done():
			return
		}
	}
}

// newEngineSeqLookup builds the matching.SeqLookup passed to
// matching.NewRegistry: for a given symbol, it returns the highest
// sequence_number already persisted in the events table, so a freshly
// constructed engine's sequence counter resumes from there instead of
// restarting at 0. See matching.Engine.seq's doc comment and
// SEQUENCE-RESET-HISTORY-LOSS-BUG.md at the workspace root for why this
// matters — without it, a post-restart event can be assigned a sequence
// number that collides with a pre-restart one for the same symbol, and the
// Kafka→Postgres writer's idempotency claim then silently drops that
// event's order/trade rows (matching and settlement are unaffected; only
// the persisted history is lost).
//
// pool may be nil (Postgres disabled, e.g. local dev without POSTGRES_HOST)
// — every symbol then reports 0, which is correct: there is no persisted
// history to resume from, so starting at 0 cannot collide with anything.
func newEngineSeqLookup(ctx context.Context, pool *pgxpool.Pool) matching.SeqLookup {
	return func(symbol string) uint64 {
		if pool == nil {
			return 0
		}
		var maxSeq uint64
		// Bounded, separate timeout: this runs synchronously inside engine
		// registration (including a lazy GetOrCreate for an options/combo
		// contract at request time), so it must not hang the caller
		// indefinitely on a slow/stuck query.
		qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		err := pool.QueryRow(qctx,
			`SELECT COALESCE(MAX(sequence_number), 0) FROM events WHERE symbol = $1`, symbol,
		).Scan(&maxSeq)
		if err != nil {
			// Fail safe to 0 rather than fail engine startup over this: a
			// wrong/stale MAX(sequence_number) read here can only ever make
			// this specific gap MORE likely (same failure mode as today,
			// not a new one), never cause a different kind of failure —
			// this lookup exists purely to reduce an existing collision
			// window, not as a correctness precondition for trading itself.
			slog.Error("engine seq lookup failed, starting from 0", "symbol", symbol, "err", err)
			return 0
		}
		return maxSeq
	}
}

// requireEngineServiceAuth protects account-scoped endpoints from direct
// browser access. Dex-Backend and the bots service call these endpoints with
// the shared service credential; end users reach them only through the
// authenticated Dex-Backend gateway, which derives the account from the
// wallet session rather than trusting a query parameter.
func requireEngineServiceAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		secret := os.Getenv("DEX_BACKEND_ENGINE_SECRET")
		if secret == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Engine-Secret")), []byte(secret)) != 1 {
			http.Error(w, "not authorized", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func requireOrderOwner(order *models.Order, accountID string) error {
	if order == nil || order.AccountID != accountID {
		return fmt.Errorf("not authorized to cancel this order")
	}
	return nil
}

// checkReduceOnly rejects a reduce-only order that would open a new
// position, flip an existing one, or close more than is currently open.
// pos may be nil (no open position). Extracted as a pure function so the
// decision logic is unit-testable without standing up the HTTP handler.
func checkReduceOnly(o *models.Order, pos *settlement.Position) error {
	if pos == nil || pos.Size.IsZero() {
		return fmt.Errorf("reduceOnly order rejected, no open position")
	}
	sameDirection := (pos.Side == models.Buy && o.IsBuy()) || (pos.Side == models.Sell && !o.IsBuy())
	if sameDirection {
		return fmt.Errorf("reduceOnly order would increase the position")
	}
	if o.Quantity.GreaterThan(pos.Size) {
		return fmt.Errorf("reduceOnly order quantity exceeds open position size")
	}
	return nil
}

// validateOrderConfig enforces the per-symbol TickSize, LotSize, MinNotional
// and MaxPrice rules from the config registry against an incoming order. When
// no config is registered for the symbol/market (e.g. dev without Postgres),
// validation is skipped so the engine still accepts orders.
func validateOrderConfig(reg *config.Registry, o *models.Order) error {
	cfg, err := reg.Get(o.Symbol, o.Market)
	if err != nil {
		return nil // unconfigured symbol: no tick/lot rules to enforce
	}
	if cfg.TickSize.IsPositive() && o.Type != models.Market {
		if remainder := o.Price.Mod(cfg.TickSize); !remainder.IsZero() {
			return fmt.Errorf("price %s not a multiple of tick size %s", o.Price, cfg.TickSize)
		}
	}
	// Spot sellers may liquidate their complete remaining balance, including
	// dust below the standard market lot size. All other orders keep the
	// configured lot rule, including market-maker quotes.
	allowsDustSpotSell := o.Market == models.Spot && o.Side == models.Sell
	if cfg.LotSize.IsPositive() && !allowsDustSpotSell {
		if remainder := o.Quantity.Mod(cfg.LotSize); !remainder.IsZero() {
			return fmt.Errorf("quantity %s not a multiple of lot size %s", o.Quantity, cfg.LotSize)
		}
	}
	if cfg.MaxQuantity.IsPositive() && o.Quantity.GreaterThan(cfg.MaxQuantity) {
		return fmt.Errorf("quantity %s exceeds maximum quantity %s", o.Quantity, cfg.MaxQuantity)
	}
	if cfg.MaxPrice.IsPositive() && o.Type != models.Market && o.Price.GreaterThan(cfg.MaxPrice) {
		return fmt.Errorf("price %s exceeds max price %s", o.Price, cfg.MaxPrice)
	}
	if cfg.MinNotional.IsPositive() && o.Type != models.Market && !allowsDustSpotSell {
		// A stop order with no limit price (Price == 0) intentionally carries
		// no execution price yet — it activates as a market order once
		// StopPrice triggers (see orderbook.Book stop handling and
		// attached.BuildLegOrder's SL leg, which is built exactly this way).
		// Pricing notional off o.Price for such an order always computes 0
		// and rejects every stop-loss leg regardless of position size — use
		// StopPrice instead, which is the real reference price for this
		// order's eventual execution.
		notionalPrice := o.Price
		if o.Type == models.Stop && !o.Price.IsPositive() {
			notionalPrice = o.StopPrice
		}
		notional := notionalPrice.Mul(o.Quantity)
		if notional.LessThan(cfg.MinNotional) {
			return fmt.Errorf("notional %s below min notional %s", notional, cfg.MinNotional)
		}
	}
	if err := validateConfiguredLeverage(cfg, o); err != nil {
		return err
	}
	return nil
}

func validateConfiguredLeverage(cfg *config.SymbolConfig, o *models.Order) error {
	if o.Market != models.Futures || o.ReduceOnly || o.InternalLiquidation || cfg.MaxLeverage <= 0 {
		return nil
	}
	leverage := o.Leverage
	if leverage < 1 {
		leverage = 10 // matches settlement's legacy default for omitted leverage.
	}
	if leverage > cfg.MaxLeverage {
		return fmt.Errorf("leverage %dx exceeds maximum %dx", leverage, cfg.MaxLeverage)
	}
	return nil
}

// validateAndPrepareOption validates option-specific order fields and ensures
// a dedicated matching engine exists for the instrument. Option contracts
// (each unique strike/expiry/type combination) must have their own order book
// so different instruments never match against each other.
//
// When Postgres is available, the instrument is looked up by symbol and the
// order's StrikePrice, Expiry, OptionType, and QuoteCurrency are populated
// from the database (not trusted from the client). When Postgres is
// disabled (dev mode), client-provided fields are used after validation, and
// QuoteCurrency is parsed from the instrument symbol (BASE-QUOTE-...).
func validateAndPrepareOption(ctx context.Context, pool *pgxpool.Pool, symbols *config.Registry,
	reg *matching.Registry, mdSvc *marketdata.Service, o *models.Order) error {

	if o.Symbol == "" {
		return fmt.Errorf("symbol is required")
	}

	// Try to look up the instrument from Postgres (authoritative source).
	if pool != nil {
		inst, err := loadOptionInstrument(ctx, pool, o.Symbol)
		if err != nil {
			return fmt.Errorf("instrument lookup: %w", err)
		}
		if inst != nil {
			o.StrikePrice = inst.Strike
			o.Expiry = inst.Expiry
			o.OptionType = inst.OptionType
			if cfg, err := symbols.Get(inst.Underlying, models.Options); err == nil {
				o.QuoteCurrency = cfg.QuoteCurrency
			}
		}
	}

	// Validate required fields regardless of source.
	if o.OptionType != "CALL" && o.OptionType != "PUT" {
		return fmt.Errorf("optionType must be CALL or PUT, got %q", o.OptionType)
	}
	if !o.StrikePrice.IsPositive() {
		return fmt.Errorf("strikePrice must be positive")
	}
	if o.Expiry.IsZero() {
		return fmt.Errorf("expiry is required")
	}
	if o.Expiry.Before(time.Now()) {
		return fmt.Errorf("expiry must be in the future")
	}

	// Determine quote currency if not already set from config.
	if o.QuoteCurrency == "" {
		// Parse from instrument symbol: BASE-QUOTE-STRIKE-EXPIRY-TYPE.
		parts := splitOptionSymbol(o.Symbol)
		if len(parts) >= 2 {
			o.QuoteCurrency = parts[1]
		}
		if o.QuoteCurrency == "" {
			return fmt.Errorf("cannot determine quote currency for option %s; set it via instrument config", o.Symbol)
		}
	}

	// Create a dedicated matching engine for this instrument if one does
	// not already exist. Each option contract gets its own order book.
	eng, err := reg.GetOrCreate(o.Symbol, o.Market)
	if err != nil {
		return err
	}

	// Register the engine with market data so /ticker and /depth endpoints
	// work for option instruments too.
	mdSvc.Register(o.Symbol, o.Market, eng)

	return nil
}

// validateAndPrepareCombo resolves a combo order's N legs (o.ComboLegs,
// already set by the caller — see cmd/engine's combo submission path),
// validates they form a coherent combo (same underlying/expiry, at least 2
// legs, every leg a real instrument), registers the combo instrument
// (creating it on first use, same lazy pattern as individual option
// contracts), rewrites o.Symbol to the combo's own deterministic symbol so
// it gets its own dedicated order book, and sets QuoteCurrency.
//
// This is what makes combo orders match natively: after this runs, o.Symbol
// is a real registered instrument with a real order book — matching against
// OTHER resting combo orders on the exact same book, atomically, the same
// way any other instrument matches, regardless of how many legs it has.
// There is no client-side coordination of separate orders left anywhere in
// this path.
func validateAndPrepareCombo(ctx context.Context, pool *pgxpool.Pool, reg *matching.Registry, mdSvc *marketdata.Service, o *models.Order) error {
	if len(o.ComboLegs) == 0 {
		return fmt.Errorf("comboLegs is required")
	}
	insts, underlying, err := validateComboLegs(ctx, pool, o.ComboLegs)
	if err != nil {
		return err
	}

	combo, err := getOrCreateComboInstrument(ctx, pool, o.ComboLegs, underlying)
	if err != nil {
		return err
	}
	o.Symbol = combo.Symbol
	o.QuoteCurrency = "BI2XUSD"
	if len(insts) > 0 {
		if parts := splitOptionSymbol(insts[0].Symbol); len(parts) >= 2 {
			o.QuoteCurrency = parts[1]
		}
	}

	eng, err := reg.GetOrCreate(o.Symbol, o.Market)
	if err != nil {
		return err
	}
	mdSvc.Register(o.Symbol, o.Market, eng)
	return nil
}

// accumulatePortfolioGreeks prices one open options position with Black-
// Scholes (spot from the underlying's live mark, vol from the IV surface
// with the same interpolate-or-flat-assumedVol fallback /option-chain uses)
// and adds its per-contract Greeks, weighted by signed position size, into
// the running portfolio total. Silently skips a position it cannot price
// (no live mark for its underlying yet, or it has already expired) rather
// than erroring the whole /positions response over one bad position — the
// account still sees its raw position list either way.
func accumulatePortfolioGreeks(totals *PortfolioGreeksDTO, p *settlement.OptionsPosition, mdSvc *marketdata.Service, ivStore *volsurface.Store, ctx context.Context) {
	const assumedVol = 0.6
	const riskFreeRate = 0.03

	underlying := underlyingFromOptionSymbol(p.Symbol, p.QuoteCurrency)
	spotTicker, err := mdSvc.Ticker(underlying, models.Spot)
	if err != nil || !spotTicker.MarkPrice.IsPositive() {
		return
	}
	spot, _ := spotTicker.MarkPrice.ToDecimal().Float64()
	strike, _ := p.StrikePrice.ToDecimal().Float64()
	tYears := time.Until(p.Expiry).Hours() / 24 / 365
	if tYears <= 0 {
		return
	}
	vol := assumedVol
	if iv, ok := ivStore.Interpolate(ctx, underlying, p.StrikePrice, p.Expiry, p.OptionType); ok {
		vol = iv
	}
	isCall := p.OptionType == "CALL"
	greeks := pricing.CalcGreeks(spot, strike, tYears, vol, riskFreeRate, isCall)
	size, _ := p.Size.ToDecimal().Float64() // signed: positive long, negative short

	totals.Delta += greeks.Delta * size
	totals.Gamma += greeks.Gamma * size
	totals.Theta += greeks.Theta * size
	totals.Vega += greeks.Vega * size
}

// underlyingFromOptionSymbol extracts the underlying spot symbol (e.g.
// "BTC-BI2XUSD") from an option instrument symbol, using the same 5-part
// BASE-QUOTE-STRIKE-EXPIRY-TYPE format splitOptionSymbol parses elsewhere in
// this file. Mirrors settlement.underlyingFromSymbol and
// risk.underlyingFromOrderSymbol — each package has its own tiny copy of
// this parse rather than a shared export, since cmd/engine (main) already
// depends on both and duplicating four lines here is simpler than
// restructuring either package's public surface just for this.
func underlyingFromOptionSymbol(symbol, quoteCurrency string) string {
	parts := splitOptionSymbol(symbol)
	if len(parts) >= 5 {
		return parts[0] + "-" + parts[1]
	}
	if len(parts) >= 1 && quoteCurrency != "" {
		return parts[0] + "-" + quoteCurrency
	}
	return symbol
}

// splitOptionSymbol splits an option instrument symbol on "-" into its
// components (BASE, QUOTE, STRIKE, EXPIRY, TYPE).
func splitOptionSymbol(symbol string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(symbol); i++ {
		if symbol[i] == '-' {
			parts = append(parts, symbol[start:i])
			start = i + 1
		}
	}
	parts = append(parts, symbol[start:])
	return parts
}

func runDemo(reg *matching.Registry, ledger *risk.Ledger) {
	const sym, mkt = "BTC-USDT", models.Spot
	_ = ledger.Deposit("buyer", mkt, "USDT", fixedpoint.FromInt64(100_000))
	_ = ledger.Deposit("seller", mkt, "BTC", fixedpoint.FromInt64(100))

	sub := func(acct string, side models.OrderSide, price, qty string) *models.Order {
		o := &models.Order{
			ID: uuid.NewString(), AccountID: acct, Symbol: sym, Market: mkt,
			Side: side, Type: models.Limit, Price: fixedpoint.MustFromString(price),
			Quantity: fixedpoint.MustFromString(qty), TimeInForce: models.GTC,
			Status: models.StatusPending, CreatedAt: time.Now(),
		}
		trades, err := reg.Submit(o)
		if err != nil {
			fmt.Printf("  REJECTED [%s %s@%s]: %v\n", side, qty, price, err)
			return o
		}
		for _, t := range trades {
			fmt.Printf("  TRADE  price=%-10s qty=%-6s maker=%s taker=%s\n",
				t.Price, t.Quantity, t.MakerOrderID[:8], t.TakerOrderID[:8])
		}
		fmt.Printf("  ORDER  [%s %s@%s] status=%-18s filled=%s\n", side, qty, price, o.Status, o.Filled)
		return o
	}

	fmt.Println("\n=== Integrated Demo (BTC-USDT Spot, Phases 1–7) ===")
	sub("buyer", models.Buy, "99", "2")
	sub("buyer", models.Buy, "100", "5")
	sub("seller", models.Sell, "102", "3")
	sub("seller", models.Sell, "103", "4")

	eng, _ := reg.Get(sym, mkt)
	fmt.Printf("\nBest Bid: %s  Best Ask: %s\n\n", eng.BestBid(), eng.BestAsk())

	sub("buyer", models.Buy, "102", "3")
	sub("buyer", models.Buy, "100", "5")

	mktO := &models.Order{
		ID: uuid.NewString(), AccountID: "seller", Symbol: sym, Market: mkt,
		Side: models.Sell, Type: models.Market, Quantity: fixedpoint.FromInt64(6),
		Status: models.StatusPending, CreatedAt: time.Now(),
	}
	trades, _ := reg.Submit(mktO)
	for _, t := range trades {
		fmt.Printf("  TRADE  price=%-10s qty=%s\n", t.Price, t.Quantity)
	}
	fmt.Printf("  Market sell status=%s filled=%s\n", mktO.Status, mktO.Filled)

	fmt.Printf("\nBuyer  USDT: %s  BTC: %s\n", ledger.Balance("buyer", mkt, "USDT"), ledger.Balance("buyer", mkt, "BTC"))
	fmt.Printf("Seller BTC:  %s  USDT: %s\n\n", ledger.Balance("seller", mkt, "BTC"), ledger.Balance("seller", mkt, "USDT"))
	fmt.Println("HTTP server :8080 — Ctrl+C to exit")
}
