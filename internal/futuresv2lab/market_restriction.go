//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

var (
	ErrMarketRiskRestricted      = errors.New("this Futures contract is restricted to risk reduction")
	ErrMarketFundingHalt         = errors.New("this Futures contract is halted until an exact funded reduction can commit")
	ErrMarketScope               = errors.New("unknown or ineligible owned order or contract")
	ErrMarketWindowProof         = errors.New("current restricted-window authority is unavailable")
	ErrMarketCancellationPending = errors.New("the wallet or matcher cancellation is not reconciled")
)

// RestrictedWindow is supplied by a trusted wallet/control-plane reader, not
// by a caller's order flags, a recovery receipt, or process-local cash math.
type RestrictedWindow struct {
	Symbol, ID            string
	Revision              int64
	Unresolved            bool
	ObservedAt, ExpiresAt time.Time
}

type RestrictedWindowReader interface {
	CurrentRestrictedWindow(context.Context, string) (RestrictedWindow, error)
}

// RestrictedWindowCancellation must atomically compare the current unresolved
// window and order generations and commit the exact existing signed-wallet
// cancellation, or return a definite rejection. No local fixture provides
// this authority in ordinary startup. Browser/user order APIs cannot provide it.
type RestrictedWindowCancellation interface {
	CommitWindowCancellation(context.Context, RestrictedWindow, Command) (Result, error)
}

// RestrictedMarket is a one-way, explicitly opted-in quarantine for one
// dedicated V2 book. It must hold exclusive processing ownership externally
// before construction and throughout use. No method exposes the matching
// writer, amendment, mark triggers, bot replacement, or an unhalt transition.
// Ordinary startup and V1/other markets do not select this adapter.
type RestrictedMarket struct {
	mu           sync.Mutex
	symbol       string
	engine       *matching.Engine
	settlement   *Settlement
	recovered    *RecoveredBook
	wallet       *Client
	reader       RestrictedWindowReader
	sweep        RestrictedWindowCancellation
	known        *RestrictedWindow
	pendingScope *RecoveryRestriction
	releaseOwner func()
	closed       bool
	confirmed    map[restrictedCancelKey]Result
}

type restrictedCancelKey struct {
	order, account string
	version        int64
}

// RestoreRestrictedMarket accepts only a complete sealed native wallet
// recovery. An unresolved proof that prevents that recovery must leave the
// contract quarantined externally; never manufacture a new empty book.
func RestoreRestrictedMarket(ctx context.Context, symbol string, w EvidenceWriter, c *Client,
	reader RestrictedWindowReader, sweep RestrictedWindowCancellation) (*RestrictedMarket, error) {
	if ctx == nil || c == nil || !bookRecoverySymbol.MatchString(symbol) {
		return nil, ErrMarketScope
	}
	s, err := c.FetchBookRecovery(ctx, symbol)
	if err != nil {
		return nil, err
	}
	if s.Seal == nil {
		return nil, ErrMarketWindowProof
	}
	b, err := RestoreVerifiedBook(ctx, s, w, c)
	if err != nil {
		return nil, err
	}
	m, err := restrictOwnedBook(b, c, reader, sweep)
	if err != nil {
		b.Engine.Stop()
	}
	return m, err
}

// restrictOwnedBook is only for transfer of full exclusive ownership by the
// tagged service. The previous caller must no longer use its raw Book.
func restrictOwnedBook(b *RecoveredBook, c *Client, reader RestrictedWindowReader, sweep RestrictedWindowCancellation) (*RestrictedMarket, error) {
	if b == nil || b.Engine == nil || b.Settlement == nil || c == nil || c != b.Settlement.wallet ||
		!bookRecoverySymbol.MatchString(b.Settlement.symbol) {
		return nil, ErrMarketScope
	}
	b.Engine.Halt()
	return &RestrictedMarket{symbol: b.Settlement.symbol, engine: b.Engine, settlement: b.Settlement, recovered: b, wallet: c, reader: reader,
		sweep: sweep, confirmed: make(map[restrictedCancelKey]Result)}, nil
}

// Submit is the restricted adapter's actual order-admission entry point. No
// opening order can fall through to V1, and reduce-only flags are not funding
// proof. The current wallet has no atomic scoped restricted-fill authority, so
// even a syntactically valid reduction stays halted. Do not place a live order
// or install passive reducers until that separate guarded settlement exists.
func (m *RestrictedMarket) Submit(o *models.Order) error {
	if m == nil || o == nil || o.Market != models.Futures || o.Symbol != m.symbol {
		return ErrMarketScope
	}
	if !o.ReduceOnly {
		return ErrMarketRiskRestricted
	}
	return ErrMarketFundingHalt
}

// CancelOwned always permits the *attempt* to safely cancel an exact existing
// V2 opening hold even when recovery/window authority is unavailable. The
// upstream owner authentication must supply account. A reduce-only order or
// foreign/unowned order is never sent to the V2 wallet cancellation endpoint.
func (m *RestrictedMarket) CancelOwned(ctx context.Context, symbol, account, order string, version int64) (Result, error) {
	if m == nil || ctx == nil || symbol != m.symbol || !recoveryID(account) || !recoveryID(order) || version <= 0 {
		return Result{}, ErrMarketScope
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return Result{}, ErrMarketFundingHalt
	}
	key := restrictedCancelKey{order, account, version}
	if m.pendingScope != nil {
		w, e := m.wallet.CurrentRestrictedWindow(ctx, m.symbol)
		if e != nil || !m.validWindow(w, time.Now()) {
			return Result{}, ErrMarketWindowProof
		}
		m.known = &w
		return m.cancel(ctx, key, &w)
	}
	return m.cancel(ctx, key, nil)
}

// Enforce cancels only known risk-increasing resting V2 orders of this exact
// contract. Unclassified resting orders are not touched and the contract stays
// halted. If authority becomes unknown, return the already confirmed progress
// but make no further assumptions. Never convert a failed acknowledgement to
// a local release; retry the exact effect to reconcile.
func (m *RestrictedMarket) Enforce(ctx context.Context) (confirmed int, err error) {
	if m == nil || ctx == nil {
		return 0, ErrMarketScope
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, ErrMarketFundingHalt
	}
	if m.reader == nil || m.sweep == nil {
		return 0, ErrMarketWindowProof
	}
	window, e := m.reader.CurrentRestrictedWindow(ctx, m.symbol)
	if e != nil || !m.validWindow(window, time.Now()) {
		return 0, ErrMarketWindowProof
	}
	m.known = &window
	orders := m.engine.AllOrders()
	for _, o := range orders {
		if o == nil || o.Market != models.Futures || o.Symbol != m.symbol {
			return 0, ErrMarketScope
		}
	}
	sort.Slice(orders, func(i, j int) bool { return orders[i].ID < orders[j].ID })
	for _, order := range orders {
		if order == nil || order.Market != models.Futures || order.Symbol != m.symbol {
			return confirmed, ErrMarketScope
		}
		if order.ReduceOnly {
			continue
		}
		if ctx.Err() != nil || !window.ExpiresAt.After(time.Now()) {
			return confirmed, ErrMarketWindowProof
		}
		b, ok := m.binding(order.ID)
		if !ok || b.Reduce || b.Account != order.AccountID {
			return confirmed, ErrMarketScope
		}
		if _, e = m.cancel(ctx, restrictedCancelKey{order.ID, order.AccountID, b.Version}, &window); e != nil {
			return confirmed, e
		}
		confirmed++
	}
	return confirmed, nil
}

func (m *RestrictedMarket) validWindow(w RestrictedWindow, now time.Time) bool {
	if w.Symbol != m.symbol || !recoveryID(w.ID) || w.Revision <= 0 || !w.Unresolved || w.ObservedAt.IsZero() || w.ObservedAt.After(now) ||
		!w.ExpiresAt.After(now) || w.ExpiresAt.Sub(w.ObservedAt) > 30*time.Second {
		return false
	}
	if m.pendingScope != nil && (m.pendingScope.WindowID != w.ID || m.pendingScope.WindowVersion != w.Revision) {
		return false
	}
	// A new observed window or higher generation may require restart and
	// re-adjudication. This one-way scope never silently switches incidents.
	return m.known == nil || (w.ID == m.known.ID && w.Revision >= m.known.Revision && !w.ObservedAt.Before(m.known.ObservedAt))
}

func (m *RestrictedMarket) binding(order string) (Binding, bool) {
	m.settlement.mu.Lock()
	defer m.settlement.mu.Unlock()
	b, ok := m.settlement.bound[order]
	return b, ok
}

func (m *RestrictedMarket) cancel(ctx context.Context, k restrictedCancelKey, win *RestrictedWindow) (Result, error) {
	if r, ok := m.confirmed[k]; ok {
		r.Replayed = true
		return r, nil
	}
	o, ok := m.engine.OrderByID(k.order)
	b, bound := m.binding(k.order)
	if !ok || o == nil || o.Symbol != m.symbol || o.Market != models.Futures || o.ReduceOnly || !bound || b.Reduce ||
		o.AccountID != k.account || b.Account != k.account || b.Version != k.version || b.Side != o.Side ||
		b.Remaining != o.Quantity.Sub(o.Filled) || b.Remaining <= 0 {
		return Result{}, ErrMarketScope
	}
	// Shared by the owner and automatic paths. The exact owner/market/order/
	// revision cancellation always reconciles under the same effect identity.
	ident := m.symbol + "\x00" + k.account + "\x00" + k.order + "\x00" + strconv.FormatInt(k.version, 10)
	cmd := Command{Version: 2, Kind: "cancel", Symbol: m.symbol, OrderID: k.order, UserID: k.account, ExpectedVersion: k.version}
	if win != nil {
		// A guarded sweep and an owner-initiated cancellation are distinct
		// immutable commands, even when the target order is the same.
		cmd.WindowID, cmd.WindowVersion = win.ID, win.Revision
		ident += "\x00" + win.ID + "\x00" + strconv.FormatInt(win.Revision, 10)
	}
	h := sha256.Sum256([]byte(ident))
	cmd.EffectID = "risk-cancel:" + hex.EncodeToString(h[:])
	var r Result
	var e error
	if win == nil {
		r, e = m.wallet.Execute(ctx, cmd)
	} else {
		r, e = m.sweep.CommitWindowCancellation(ctx, *win, cmd)
	}
	if e != nil || r.EffectID != cmd.EffectID || r.Symbol != cmd.Symbol || r.Kind != cmd.Kind ||
		r.Version != k.version+1 || r.Status != "applied" || r.IncidentID != "" || r.EvidenceID != "" || r.WindowID != cmd.WindowID {
		return Result{}, ErrMarketCancellationPending
	}
	// Wallet is already confirmed; if local cancel fails, no new matching
	// is possible and a new authoritative reconciliation is required.
	if removed, e := m.engine.Cancel(k.order); e != nil || removed == nil || removed.ID != o.ID || removed.AccountID != k.account {
		return Result{}, ErrMarketCancellationPending
	}
	m.confirmed[k] = r
	return r, nil
}

func (m *RestrictedMarket) Stop() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closed {
		m.closed = true
		m.engine.Stop()
		if m.releaseOwner != nil {
			m.releaseOwner()
		}
	}
}
