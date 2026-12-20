package isolatedlabhttp

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	lab "github.com/dex/matching-engine/internal/isolatedlab"
	flow "github.com/dex/matching-engine/internal/isolatedlabflow"
	j "github.com/dex/matching-engine/internal/isolatedlabstore"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

// NativeSlot is a preauthorized synthetic identity and bounded Limit ticket.
// The service knows the trust and funding rule independently of the request.
type NativeSlot struct {
	Account, ClientID, OrderID string
	ReduceLot                  string
	Quote                      lab.Ticket
	Fees                       lab.Schedule
	PassiveFixture             bool
}

type NativeVenue struct {
	ctx                    context.Context
	wallet                 *j.Store
	stream, symbol, secret string
	slots                  map[string]NativeSlot
	mu                     sync.Mutex
	book                   *matching.Engine
	fenced                 bool
	closed                 bool
}
type quietEvents struct{}

func (quietEvents) Publish(*models.Event) {}

// NewNativeVenue is an explicitly disposable fixture, independent of normal
// startup. Only pre-authorized signed identities and declared wallet buckets
// participate. The book itself is the actual package; the settlement hook
// journals both sides in native synthetic custody before applying the match.
func NewNativeVenue(ctx context.Context, db *j.Store, stream, symbol, secret string, slots []NativeSlot) (*NativeVenue, error) {
	if ctx == nil || db == nil || !identity.MatchString(stream) || !identity.MatchString(symbol) || len(secret) < 32 || len(slots) < 2 {
		return nil, errors.New("isolated order fixture incomplete")
	}
	s := &NativeVenue{ctx: ctx, wallet: db, stream: stream, symbol: symbol, secret: secret, slots: make(map[string]NativeSlot)}
	seen := map[string]bool{}
	for _, v := range slots {
		key := v.Account + ":" + v.ClientID
		if !identity.MatchString(v.Account) || !identity.MatchString(v.ClientID) || !identity.MatchString(v.OrderID) ||
			seen[v.OrderID] || s.slots[key].Account != "" || !v.Quote.Isolated || !v.Quote.Enabled || (v.ReduceLot != "" && (!identity.MatchString(v.ReduceLot) || v.PassiveFixture)) {
			return nil, errors.New("invalid or reused fixture order slot")
		}
		seen[v.OrderID] = true
		s.slots[key] = v
	}
	s.book = matching.NewEngine(symbol, models.Futures, quietEvents{}, s, nil, 0)
	return s, nil
}
func (s *NativeVenue) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		s.book.Stop()
	}
}

// Settle is invoked by the in-memory book, which will reject the whole
// match if the PG operation rejects the two-sided transition.
func (s *NativeVenue) Settle(trade *models.Trade) error {
	ctx, stop := context.WithTimeout(s.ctx, 5*time.Second)
	defer stop()
	_, e := flow.SettleNativeOpening(ctx, s.wallet, s.stream, trade)
	return e
}

type nativeOrderDTO struct {
	OrderID string `json:"orderId"`
	Status  string `json:"status"`
	Filled  string `json:"filled"`
	Trades  int64  `json:"trades"`
}

func completedNative(h flow.Held, receipt flow.NativeOpeningReceipt) nativeOrderDTO {
	status := string(models.StatusOpen)
	if receipt.FilledQty == h.Hold.Ticket.Qty {
		status = string(models.StatusFilled)
	} else if h.Hold.Canceled {
		status = string(models.StatusCancelled)
		if receipt.FilledQty > 0 {
			status = string(models.StatusPartiallyFilled)
		}
	}
	return nativeOrderDTO{h.Hold.ID, status, decimal(receipt.FilledQty), receipt.Trades}
}

func (s *NativeVenue) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	if r.URL.Path != "/order" {
		http.NotFound(w, r)
		return
	}
	peer, _, pe := net.SplitHostPort(r.RemoteAddr)
	h := r.Header.Values("X-Engine-Secret")
	if pe != nil || net.ParseIP(peer) == nil || !net.ParseIP(peer).IsLoopback() || len(h) != 1 ||
		subtle.ConstantTimeCompare([]byte(h[0]), []byte(s.secret)) != 1 || len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Origin")) != 0 {
		http.Error(w, "forbidden", 403)
		return
	}
	if r.Method != http.MethodPost || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "POST only", 405)
		return
	}
	reduce := r.URL.Query().Has("reduceOnly")
	fields := []string{"account", "symbol", "market", "side", "type", "price", "qty", "leverage", "marginMode", "clientOrderId"}
	if reduce {
		fields = append(fields, "reduceOnly")
	}
	q, ok := decodeQuery(r.URL.RawQuery, fields...)
	if !ok || (reduce && q.Get("reduceOnly") != "true") || q.Get("symbol") != s.symbol || q.Get("market") != "FUTURES" || q.Get("type") != "LIMIT" || q.Get("marginMode") != "ISOLATED" {
		http.Error(w, "only approved bounded isolated Limit fixtures", 400)
		return
	}
	slot, ok := s.slots[q.Get("account")+":"+q.Get("clientOrderId")]
	if !ok || reduce != (slot.ReduceLot != "") {
		http.Error(w, "fixture order unavailable", 404)
		return
	}
	lev, e := strconv.ParseInt(q.Get("leverage"), 10, 64)
	qty, qe := parseAmount(q.Get("qty"))
	price, pe := parseAmount(q.Get("price"))
	side := models.Buy
	if slot.Quote.Side == lab.Short {
		side = models.Sell
	}
	if e != nil || qe != nil || pe != nil || !integer.MatchString(q.Get("leverage")) || lev != slot.Quote.Leverage ||
		qty != slot.Quote.Qty || price != slot.Quote.Limit || q.Get("side") != string(side) {
		http.Error(w, "fixture terms changed", 400)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.fenced {
		http.Error(w, "contract pending lab reconciliation", 503)
		return
	}
	ctx, stop := context.WithTimeout(s.ctx, 12*time.Second)
	defer stop()
	if reduce {
		data, e := s.runReduction(ctx, slot, side)
		if e != nil {
			http.Error(w, "reduction rejected or pending lab reconciliation", 409)
			return
		}
		write(w, data)
		return
	}
	// Persist the reservation first. A retry cannot place a second order.
	place := flow.Command{Kind: flow.Place, ID: "open_" + slot.OrderID, Account: slot.Account, OrderID: slot.OrderID, Ticket: &slot.Quote, Schedule: &slot.Fees}
	placed, e := flow.Run(ctx, s.wallet, s.stream, place)
	if e != nil {
		http.Error(w, "fixture reservation rejected", 409)
		return
	}
	if placed.Replayed {
		held, receipt, e := flow.GetNativeOrder(ctx, s.wallet, s.stream, slot.Account, slot.OrderID)
		if e != nil {
			http.Error(w, "pending lab reconciliation", 503)
			return
		}
		if held.Hold.RemainingQty > 0 && !held.Hold.Canceled {
			found := false
			// A restart cannot silently re-submit a pending/partially-resting
			// order. Restart reconciliation of an unproved book is intentionally
			// not enabled by this I/O fixture.
			for _, order := range s.book.AllOrders() {
				if order.ID == slot.OrderID {
					found = true
					break
				}
			}
			if !found {
				http.Error(w, "pending lab reconciliation", 503)
				return
			}
		}
		write(w, completedNative(held, receipt))
		return
	}
	typ, tif := models.IOC, models.IOCInForce
	if slot.PassiveFixture {
		typ, tif = models.Limit, models.GTC
	}
	o := &models.Order{ID: slot.OrderID, AccountID: slot.Account, Symbol: s.symbol, Market: models.Futures, Side: side, Type: typ,
		Price: fixedpoint.Fixed(price), Quantity: fixedpoint.Fixed(qty), TimeInForce: tif, Status: models.StatusPending, CreatedAt: time.Now(),
		Leverage: int(lev), MarginMode: models.MarginIsolated}
	_, _, e = s.book.SubmitSnapshot(o)
	if e != nil {
		s.fenced = true
		http.Error(w, "contract pending lab reconciliation", 503)
		return
	}
	held, receipt, e := flow.GetNativeOrder(ctx, s.wallet, s.stream, slot.Account, slot.OrderID)
	if e != nil {
		s.fenced = true
		http.Error(w, "contract pending lab reconciliation", 503)
		return
	}
	if !slot.PassiveFixture && held.Hold.RemainingQty > 0 {
		c := flow.Command{Kind: flow.Cancel, ID: "ioc_" + slot.OrderID, Account: slot.Account, OrderID: slot.OrderID}
		if _, e = flow.Run(ctx, s.wallet, s.stream, c); e != nil {
			s.fenced = true
			http.Error(w, "contract pending lab reconciliation", 503)
			return
		}
		held, receipt, e = flow.GetNativeOrder(ctx, s.wallet, s.stream, slot.Account, slot.OrderID)
		if e != nil {
			s.fenced = true
			http.Error(w, "contract pending lab reconciliation", 503)
			return
		}
	}
	write(w, completedNative(held, receipt))
}

// The actual matching book checks this advisory owner/generation bound
// before a reduction crosses. The atomic lab settlement rechecks it.
func (s *NativeVenue) ReduceOnlyCapacity(o *models.Order) (fixedpoint.Fixed, string) {
	if o == nil || !o.ReduceOnly {
		return 0, ""
	}
	ctx, stop := context.WithTimeout(s.ctx, 3*time.Second)
	defer stop()
	d, _, q, e := flow.GetNativeReduction(ctx, s.wallet, s.stream, o.AccountID, o.ID)
	if e != nil || q <= 0 {
		return 0, ""
	}
	return fixedpoint.Fixed(q), d.Lot
}

func (s *NativeVenue) runReduction(ctx context.Context, slot NativeSlot, side models.OrderSide) (nativeOrderDTO, error) {
	effect := flow.NativeReduction{Account: slot.Account, OrderID: slot.OrderID, Lot: slot.ReduceLot, Side: slot.Quote.Side, Qty: slot.Quote.Qty, Limit: slot.Quote.Limit}
	a, e := flow.SetNativeReduction(ctx, s.wallet, s.stream, effect, false)
	if e != nil {
		return nativeOrderDTO{}, e
	}
	if !a.Replayed {
		o := &models.Order{ID: slot.OrderID, AccountID: slot.Account, Symbol: s.symbol, Market: models.Futures, Side: side, Type: models.IOC,
			Price: fixedpoint.Fixed(slot.Quote.Limit), Quantity: fixedpoint.Fixed(slot.Quote.Qty), TimeInForce: models.IOCInForce,
			Status: models.StatusPending, CreatedAt: time.Now(), Leverage: int(slot.Quote.Leverage), MarginMode: models.MarginIsolated, ReduceOnly: true}
		if _, _, e = s.book.SubmitSnapshot(o); e != nil {
			s.fenced = true
			return nativeOrderDTO{}, e
		}
		if _, e = flow.SetNativeReduction(ctx, s.wallet, s.stream, effect, true); e != nil {
			s.fenced = true
			return nativeOrderDTO{}, e
		}
	}
	state, receipt, _, e := flow.GetNativeReduction(ctx, s.wallet, s.stream, slot.Account, slot.OrderID)
	if e != nil || !state.Done {
		return nativeOrderDTO{}, errors.New("incomplete lab reduction")
	}
	status := models.StatusCancelled
	if receipt.FilledQty == state.Qty {
		status = models.StatusFilled
	} else if receipt.FilledQty > 0 {
		status = models.StatusPartiallyFilled
	}
	return nativeOrderDTO{slot.OrderID, string(status), decimal(receipt.FilledQty), receipt.Trades}, nil
}
