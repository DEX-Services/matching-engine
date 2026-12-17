// Package backendclient calls Dex-Backend's /internal/balance/* endpoints so
// that the engine's in-memory risk.Ledger holds/settlements are mirrored into
// the real Postgres user_balances table. The in-memory ledger stays
// authoritative for trading; this client is a best-effort mirror for the
// account-freeze display, consistent with risk.Ledger's doc comment
// ("Postgres is the asynchronous durable log — not the source of truth").
package backendclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
)

// RawUnitScale is the number of decimals Dex-Backend's Postgres user_balances
// columns use for raw fixed-point integer storage (matches USDC's 6 on-chain
// decimals, e.g. 40000000 = $40). Callers must convert decimal dollar
// notionals to this raw integer scale before calling Lock/Unlock/Settle —
// Dex-Backend rejects non-integer amount strings.
const RawUnitScale = 6

// ToRawUnits converts a decimal dollar amount (e.g. engine risk notionals) to
// the raw integer string Dex-Backend expects.
func ToRawUnits(amount fixedpoint.Fixed) string {
	return amount.ToDecimal().Shift(RawUnitScale).Truncate(0).String()
}

// Client calls Dex-Backend's internal balance-lock endpoints. A nil/zero-value
// Client (created when DEX_BACKEND_URL or DEX_BACKEND_ENGINE_SECRET is unset)
// no-ops every call so the engine runs unaffected when the bridge is disabled.
type Client struct {
	baseURL string
	secret  string
	http    *http.Client
}

// New builds a Client from DEX_BACKEND_URL / DEX_BACKEND_ENGINE_SECRET env
// vars. If either is unset, the returned Client is disabled: every method
// becomes a no-op that returns nil, and a warning is logged once.
func New() *Client {
	base := os.Getenv("DEX_BACKEND_URL")
	secret := os.Getenv("DEX_BACKEND_ENGINE_SECRET")
	if base == "" || secret == "" {
		slog.Warn("DEX_BACKEND_URL or DEX_BACKEND_ENGINE_SECRET not set, Postgres balance-lock bridge disabled")
		return &Client{}
	}
	return &Client{
		baseURL: base,
		secret:  secret,
		// A lock/unlock touches a remote Postgres instance. Five seconds was too
		// short during a full market-maker ladder cancellation and left durable
		// locks behind, starving the next quote cycle.
		//
		// Custom Transport: this Client is shared by every settlement, lock,
		// and unlock call the engine makes to Dex-Backend, all to the same
		// host. Go's default transport caps idle connections per host at 2,
		// so under concurrent trading most of these calls paid a fresh
		// TCP+TLS handshake instead of reusing a pooled connection — pure
		// overhead on top of the real Aiven round trip each call already pays.
		http: &http.Client{
			Timeout: 20 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        100,
				MaxIdleConnsPerHost: 100,
				IdleConnTimeout:     90 * time.Second,
			},
		},
	}
}

// Enabled reports whether this client will actually call Dex-Backend.
func (c *Client) Enabled() bool {
	return c != nil && c.baseURL != ""
}

type balanceReq struct {
	UserID string `json:"userId"`
	Market string `json:"market,omitempty"`
	Asset  string `json:"asset"`
	Amount string `json:"amount"`
}

type replaceLocksReq struct {
	UserID string            `json:"userId"`
	Market string            `json:"market,omitempty"`
	Locks  map[string]string `json:"locks"`
}

type spotSettleReq struct {
	BuyerID           string `json:"buyerId"`
	SellerID          string `json:"sellerId"`
	Base              string `json:"base"`
	Quote             string `json:"quote"`
	BaseQuantity      string `json:"baseQuantity"`
	BuyerQuoteDebit   string `json:"buyerQuoteDebit"`
	SellerQuoteCredit string `json:"sellerQuoteCredit"`
	// BuyerFee/SellerFee are each side's own fee (already discount-adjusted),
	// in the same raw-unit scale as the other amounts above. Dex-Backend uses
	// these to route fee revenue: a referral/affiliate share (if the paying
	// account has one) to the beneficiary's own balance, the remainder to the
	// platform treasury. Zero when no fee is configured for this market. See
	// REFERRAL-AFFILIATE-PLAN.md.
	BuyerFee  string `json:"buyerFee"`
	SellerFee string `json:"sellerFee"`
}

// Lock calls POST /internal/balance/lock against the Spot pool. Returns an
// error if the backend rejects the lock (e.g. insufficient real funds) or is
// unreachable. See LockMarket for a non-Spot pool.
func (c *Client) Lock(ctx context.Context, userID, asset, amount string) error {
	return c.call(ctx, "/internal/balance/lock", userID, "", asset, amount, "")
}

// LockMarket is Lock against an explicit market pool (e.g. "FUTURES",
// "OPTIONS") — see Dex-Backend's LedgerRepo.LockBalanceMarket.
func (c *Client) LockMarket(ctx context.Context, userID, market, asset, amount string) error {
	return c.call(ctx, "/internal/balance/lock", userID, market, asset, amount, "")
}

// LockIdempotent is Lock with an Idempotency-Key header attached. Dex-Backend
// dedupes on (endpoint, key) inside the same transaction as the balance
// mutation, so a retried call with the same key and the same
// userID/asset/amount is a safe no-op even if the original attempt already
// landed — see Dex-Backend's LedgerRepo.LockBalanceIdempotent. Pass a stable
// business ID (e.g. the order ID) rather than a fresh UUID so retries across
// process restarts still dedupe correctly.
func (c *Client) LockIdempotent(ctx context.Context, userID, asset, amount, idempotencyKey string) error {
	return c.call(ctx, "/internal/balance/lock", userID, "", asset, amount, idempotencyKey)
}

// LockMarketIdempotent is LockIdempotent against an explicit market pool.
func (c *Client) LockMarketIdempotent(ctx context.Context, userID, market, asset, amount, idempotencyKey string) error {
	return c.call(ctx, "/internal/balance/lock", userID, market, asset, amount, idempotencyKey)
}

// LockSpotFOKReservation acquires and attributes a durable hold. A distinct
// route makes an older wallet fail closed rather than silently taking a pooled lock.
func (c *Client) LockSpotFOKReservation(ctx context.Context, userID, asset, amount, orderID string) error {
	return c.call(ctx, "/internal/balance/spot-fok-lock", userID, "SPOT", asset, amount, orderID)
}

// ReleaseSpotFOKReservation cleans up an unused remainder outside the
// specific journaled FOK rejection path. Never falls back to a pooled release.
func (c *Client) ReleaseSpotFOKReservation(ctx context.Context, userID, asset, amount, orderID, key string) error {
	if orderID == "" {
		return fmt.Errorf("Spot FOK release requires an order ID")
	}
	return c.SettleFillIdempotent(ctx, []FillLeg{{
		UserID: userID, Market: "SPOT", Asset: asset, Op: "unlock", Amount: amount, SpotFOKOrderID: orderID,
	}}, nil, key)
}

// Unlock calls POST /internal/balance/unlock against the Spot pool.
// Best-effort: callers should log failures but generally should not fail the
// in-memory release over it. See UnlockMarket for a non-Spot pool.
func (c *Client) Unlock(ctx context.Context, userID, asset, amount string) error {
	return c.call(ctx, "/internal/balance/unlock", userID, "", asset, amount, "")
}

// UnlockMarket is Unlock against an explicit market pool.
func (c *Client) UnlockMarket(ctx context.Context, userID, market, asset, amount string) error {
	return c.call(ctx, "/internal/balance/unlock", userID, market, asset, amount, "")
}

// UnlockIdempotent is Unlock with an Idempotency-Key header attached; see
// LockIdempotent's doc comment for the dedup guarantee and key-choice advice.
// Particularly relevant here since Unlock is usually called via Async, which
// retries on failure — the same key must be reused across every retry
// attempt of one logical unlock (generate it once outside the retry loop).
func (c *Client) UnlockIdempotent(ctx context.Context, userID, asset, amount, idempotencyKey string) error {
	return c.call(ctx, "/internal/balance/unlock", userID, "", asset, amount, idempotencyKey)
}

// UnlockMarketIdempotent is UnlockIdempotent against an explicit market pool.
func (c *Client) UnlockMarketIdempotent(ctx context.Context, userID, market, asset, amount, idempotencyKey string) error {
	return c.call(ctx, "/internal/balance/unlock", userID, market, asset, amount, idempotencyKey)
}

// ReplaceLocks atomically sets durable reservations for a dedicated
// market-maker account's SPOT pool. See ReplaceLocksMarket for a
// Futures/Options desk.
func (c *Client) ReplaceLocks(ctx context.Context, userID string, locks map[string]string) error {
	return c.ReplaceLocksMarket(ctx, userID, "", locks)
}

// ReplaceLocksMarket is ReplaceLocks against an explicit market pool —
// Dex-Backend's ReplaceLocksForMarket must check/set the locked-margin
// figure against the SAME pool a desk's ladder actually reserves against
// (SPOT for a spot desk, FUTURES/OPTIONS otherwise), or every requote fails
// "insufficient balance to lock" against a row the desk's real activity
// never touches (confirmed bug — see Dex-Backend's ReplaceLocksForMarket
// doc comment for the full story).
func (c *Client) ReplaceLocksMarket(ctx context.Context, userID, market string, locks map[string]string) error {
	if !c.Enabled() {
		return nil
	}
	body, err := json.Marshal(replaceLocksReq{UserID: userID, Market: market, Locks: locks})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/internal/balance/replace-locks", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Engine-Secret", c.secret)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("backendclient /internal/balance/replace-locks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= http.StatusMultipleChoices {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("backendclient /internal/balance/replace-locks: status %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}

// Settle calls POST /internal/balance/settle against the Spot pool,
// converting a Postgres lock into a real debit when a fill settles. See
// SettleMarket for a non-Spot pool.
func (c *Client) Settle(ctx context.Context, userID, asset, amount string) error {
	return c.call(ctx, "/internal/balance/settle", userID, "", asset, amount, "")
}

// SettleMarket is Settle against an explicit market pool (e.g. a futures
// order fill settling margin, or an options premium settling collateral).
func (c *Client) SettleMarket(ctx context.Context, userID, market, asset, amount string) error {
	return c.call(ctx, "/internal/balance/settle", userID, market, asset, amount, "")
}

// SettleIdempotent is Settle with an Idempotency-Key header attached; see
// LockIdempotent's doc comment for the dedup guarantee.
func (c *Client) SettleIdempotent(ctx context.Context, userID, asset, amount, idempotencyKey string) error {
	return c.call(ctx, "/internal/balance/settle", userID, "", asset, amount, idempotencyKey)
}

// SettleMarketIdempotent is SettleIdempotent against an explicit market pool.
func (c *Client) SettleMarketIdempotent(ctx context.Context, userID, market, asset, amount, idempotencyKey string) error {
	return c.call(ctx, "/internal/balance/settle", userID, market, asset, amount, idempotencyKey)
}

// Credit calls POST /internal/balance/credit against the Spot pool. See
// CreditMarket for a non-Spot pool — e.g. realizing released margin plus PnL
// into a user's Futures balance when a position closes. amount may be
// negative (net loss); Dex-Backend applies it as a debit.
func (c *Client) Credit(ctx context.Context, userID, asset, amount string) error {
	return c.call(ctx, "/internal/balance/credit", userID, "", asset, amount, "")
}

// CreditMarket is Credit against an explicit market pool.
func (c *Client) CreditMarket(ctx context.Context, userID, market, asset, amount string) error {
	return c.call(ctx, "/internal/balance/credit", userID, market, asset, amount, "")
}

// CreditIdempotent is Credit with an Idempotency-Key header attached; see
// LockIdempotent's doc comment for the dedup guarantee. Credit is normally
// called via Async, so generate the key once per logical credit (e.g.
// tradeID+":"+accountID+":credit") outside the retry loop, not fresh per
// attempt.
func (c *Client) CreditIdempotent(ctx context.Context, userID, asset, amount, idempotencyKey string) error {
	return c.call(ctx, "/internal/balance/credit", userID, "", asset, amount, idempotencyKey)
}

// CreditMarketIdempotent is CreditIdempotent against an explicit market pool.
func (c *Client) CreditMarketIdempotent(ctx context.Context, userID, market, asset, amount, idempotencyKey string) error {
	return c.call(ctx, "/internal/balance/credit", userID, market, asset, amount, idempotencyKey)
}

// FillLeg and FillFee mirror Dex-Backend's repo.FillLeg and repo.FillFee.
type FillLeg struct {
	UserID         string `json:"userId"`
	Market         string `json:"market"`
	Asset          string `json:"asset"`
	Op             string `json:"op"`
	Amount         string `json:"amount"`
	SpotFOKOrderID string `json:"spotFokOrderId,omitempty"`
}

type FillFee struct {
	PayerUserID   string `json:"payerUserId"`
	Asset         string `json:"asset"`
	Amount        string `json:"amount"`
	Category      string `json:"category"`
	TradeRef      string `json:"tradeRef"`
	FromAvailable bool   `json:"fromAvailable,omitempty"`
}

type fillSettleReq struct {
	Legs []FillLeg `json:"legs"`
	Fees []FillFee `json:"fees"`
}

// SettleFillIdempotent calls POST /internal/settlement/fill, applying every
// leg and fee of one fill atomically in Dex-Backend. idempotencyKey is
// required: it must be stable per fill so retries and restarts replay the
// same effect instead of applying it twice.
func (c *Client) SettleFillIdempotent(ctx context.Context, legs []FillLeg, fees []FillFee, idempotencyKey string) error {
	if !c.Enabled() {
		return nil
	}
	if idempotencyKey == "" {
		return fmt.Errorf("backendclient /internal/settlement/fill: idempotency key required")
	}
	body, err := json.Marshal(fillSettleReq{Legs: legs, Fees: fees})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/internal/settlement/fill", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Engine-Secret", c.secret)
	req.Header.Set("Idempotency-Key", idempotencyKey)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("backendclient /internal/settlement/fill: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("backendclient /internal/settlement/fill: status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}

type feeSettleReq struct {
	UserID   string `json:"userId"`
	Asset    string `json:"asset"`
	Amount   string `json:"amount"`
	Category string `json:"category"`
}

// SettleFee calls POST /internal/balance/fee, telling Dex-Backend that a
// futures maker/taker/liquidation fee of amount (raw units, already debited
// from the engine's in-memory ledger for userID) needs to be routed: to
// userID's referral/affiliate beneficiary's own balance (if one exists) plus
// the platform treasury for the remainder, or 100% to the treasury if userID
// has no referral source. Distinct from Settle/Credit, which only move money
// into or out of one account and never record where a fee's revenue went.
// category is "futures" or "liquidation" — see the Fee Revenue admin
// breakdown in REFERRAL-AFFILIATE-PLAN.md.
func (c *Client) SettleFee(ctx context.Context, userID, asset, amount, category string) error {
	return c.settleFee(ctx, userID, asset, amount, category, "")
}

// SettleFeeIdempotent is SettleFee with an Idempotency-Key header attached;
// see LockIdempotent's doc comment for the dedup guarantee. SettleFee is
// normally called via Async, so generate the key once per logical fee
// settlement (e.g. tradeID+":"+accountID+":fee") outside the retry loop.
func (c *Client) SettleFeeIdempotent(ctx context.Context, userID, asset, amount, category, idempotencyKey string) error {
	return c.settleFee(ctx, userID, asset, amount, category, idempotencyKey)
}

func (c *Client) settleFee(ctx context.Context, userID, asset, amount, category, idempotencyKey string) error {
	if !c.Enabled() {
		return nil
	}
	body, err := json.Marshal(feeSettleReq{UserID: userID, Asset: asset, Amount: amount, Category: category})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/internal/balance/fee", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Engine-Secret", c.secret)
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("backendclient /internal/balance/fee: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("backendclient /internal/balance/fee: status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}

// SettleSpot atomically persists both legs of a completed spot trade.
// buyerFee/sellerFee are each side's own fee (raw units, zero if none),
// used by Dex-Backend to route fee revenue to a referral/affiliate
// beneficiary or the platform treasury — see REFERRAL-AFFILIATE-PLAN.md.
// idempotencyKey must be stable for one trade (e.g. "spot-trade:<tradeID>")
// so that retries of the same trade are applied at most once.
func (c *Client) SettleSpot(ctx context.Context, idempotencyKey, buyerID, sellerID, base, quote, baseQuantity, buyerQuoteDebit, sellerQuoteCredit, buyerFee, sellerFee string) error {
	if !c.Enabled() {
		return nil
	}
	body, err := json.Marshal(spotSettleReq{buyerID, sellerID, base, quote, baseQuantity, buyerQuoteDebit, sellerQuoteCredit, buyerFee, sellerFee})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/internal/balance/spot-settle", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Engine-Secret", c.secret)
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("backendclient /internal/balance/spot-settle: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("backendclient /internal/balance/spot-settle: status %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}

// Backfill calls POST /internal/engine-backfill, asking Dex-Backend to push
// every nonzero Postgres balance into the engine's in-memory ledger. Used on
// engine startup to self-heal after a restart wipes the in-memory ledger.
// No-ops (returns zero values, nil error) when the client is disabled.
func (c *Client) Backfill(ctx context.Context) (synced, failed, total int, err error) {
	if !c.Enabled() {
		return 0, 0, 0, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/internal/engine-backfill", nil)
	if err != nil {
		return 0, 0, 0, err
	}
	req.Header.Set("X-Engine-Secret", c.secret)

	resp, err := c.http.Do(req)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("backendclient /internal/engine-backfill: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, 0, 0, fmt.Errorf("backendclient /internal/engine-backfill: status %d", resp.StatusCode)
	}
	var result struct {
		Synced int `json:"synced"`
		Failed int `json:"failed"`
		Total  int `json:"total"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return 0, 0, 0, fmt.Errorf("backendclient /internal/engine-backfill: decode response: %w", err)
	}
	return result.Synced, result.Failed, result.Total, nil
}

func (c *Client) call(ctx context.Context, path, userID, market, asset, amount, idempotencyKey string) error {
	if !c.Enabled() {
		return nil
	}
	body, err := json.Marshal(balanceReq{UserID: userID, Market: market, Asset: asset, Amount: amount})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Engine-Secret", c.secret)
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("backendclient %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("backendclient %s: status %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// PendingSync describes one balance-sync call that exhausted Async's
// retries, in enough detail to replay it later: op is the backendclient
// method name ("lock", "unlock", "settle", "credit", "settleFee"),
// accountID/asset/amount are the call's own parameters, category carries
// the fee category or the owned order ID for spotFOKUnlock, and idempotencyKey is the SAME key the original call
// already used — replaying with it is always safe (see Dex-Backend's
// internal_idempotency_keys dedup) even if the original attempt actually
// landed before the failure that produced this record.
type PendingSync struct {
	Op             string
	AccountID      string
	Market         string
	Asset          string
	Amount         string
	Category       string
	IdempotencyKey string
}

// OnAsyncExhausted, when set (by cmd/engine/main.go at startup, wiring in a
// Postgres-backed writer — see internal/persistence.PendingSyncWriter), is
// called once for every Async call that fails on all asyncRetryAttempts
// attempts, so it can be durably recorded and replayed later instead of only
// logged and forgotten (M3). Left nil (e.g. in tests, or a deployment
// without Postgres persistence wired) simply skips the durable-record step;
// behavior otherwise stays exactly as it was before M3's fix.
var OnAsyncExhausted func(ctx context.Context, sync PendingSync)

// asyncRetryAttempts and asyncRetryDelay bound how hard Async fights a
// transient failure (a network blip, the backend restarting) before handing
// off to OnAsyncExhausted (or, if that's unset, just logging). Kept short:
// this runs off the matching goroutine, but an unbounded or slow retry loop
// still risks piling up if the backend stays down for a while.
const (
	asyncRetryAttempts = 3
	asyncRetryDelay    = 2 * time.Second
)

// Async runs fn in a goroutine with a fresh timeout context per attempt,
// retrying a handful of times before handing off to OnAsyncExhausted. Use for
// Lock/Unlock/Settle/Credit/SettleFee calls that must never block the
// matching goroutine and whose failure shouldn't undo work already committed
// to the in-memory ledger. sync describes the call being retried, so a
// permanent failure can be durably recorded and replayed (see PendingSync);
// pass it with the exact same idempotencyKey fn itself uses.
//
// Retrying matters specifically for Unlock: the in-memory ledger release
// this always follows already ran synchronously and succeeded, so from the
// engine's own point of view the reservation is gone. If the durable
// Postgres unlock then fails with no retry AND no durable record, the
// account's real `locked` balance is stranded above what's actually
// reserved, permanently — every future available-balance check subtracts a
// hold that no longer exists anywhere but Postgres, degrading or zeroing
// that account's tradeable balance with no way to self-heal. A few retries
// absorb a one-off blip; OnAsyncExhausted's durable record is what recovers
// from a sustained outage that outlasts the retries.
func Async(sync PendingSync, fn func(ctx context.Context) error) {
	go func() {
		var err error
		for attempt := 0; attempt < asyncRetryAttempts; attempt++ {
			if attempt > 0 {
				time.Sleep(asyncRetryDelay)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err = fn(ctx)
			cancel()
			if err == nil {
				return
			}
			slog.Warn("backendclient async call failed, retrying", "op", sync.Op, "account", sync.AccountID, "attempt", attempt+1, "error", err)
		}
		slog.Error("backendclient async call failed after retries", "op", sync.Op, "account", sync.AccountID, "attempts", asyncRetryAttempts, "error", err)
		if OnAsyncExhausted != nil {
			OnAsyncExhausted(context.Background(), sync)
		}
	}()
}
