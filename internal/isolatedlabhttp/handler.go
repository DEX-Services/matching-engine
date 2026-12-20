// Package isolatedlabhttp exposes private read-only Futures quotes from native
// isolated custody. No standard service starts this package or refers to it.
package isolatedlabhttp

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/dex/matching-engine/internal/fixedpoint"
	lab "github.com/dex/matching-engine/internal/isolatedlab"
	"github.com/dex/matching-engine/internal/isolatedlabflow"
	j "github.com/dex/matching-engine/internal/isolatedlabstore"
)

const FeesPath = "/internal/isolated-lab/futures/fees"
const PreviewPath = "/internal/isolated-lab/futures/preview"

var identity = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
var number = regexp.MustCompile(`^(0|[1-9][0-9]{0,10})(\.[0-9]{1,8})?$`)
var integer = regexp.MustCompile(`^[1-9][0-9]{0,2}$`)

type MarketSpec struct {
	Schedule                           lab.Schedule
	MaxLeverage, QtyStep, MaxQty, Tick int64
	MaxShortCeilingTicks               int64
}
type AccountSpec struct {
	Stream  string
	Markets map[string]MarketSpec
}
type policyDTO struct {
	Version            string `json:"version"`
	Enabled            bool   `json:"enabled"`
	MarginMode         string `json:"marginMode"`
	BankruptcyFeeRate  string `json:"bankruptcyFeeRate"`
	BankruptcyFeeBasis string `json:"bankruptcyFeeBasis"`
	ReserveRate        string `json:"reserveRate"`
	ReserveBasis       string `json:"reserveBasis"`
	RiskTriggerPolicy  string `json:"riskTriggerPolicy"`
	ReservationMode    string `json:"reservationMode"`
}
type feesDTO struct {
	AccountID             string    `json:"accountId"`
	Symbol                string    `json:"symbol"`
	MakerRate             string    `json:"makerRate"`
	TakerRate             string    `json:"takerRate"`
	LiquidationRate       string    `json:"liquidationRate"`
	MaintenanceMarginRate string    `json:"maintenanceMarginRate"`
	IsolatedTriggerPolicy string    `json:"isolatedTriggerPolicy"`
	FeeLockPolicy         policyDTO `json:"feeLockPolicy"`
}
type previewDTO struct {
	AccountID          string   `json:"accountId"`
	Symbol             string   `json:"symbol"`
	Scope              string   `json:"scope"`
	Side               lab.Side `json:"side"`
	Leverage           int64    `json:"leverage"`
	AssumedFillPrice   string   `json:"assumedFillPrice"`
	SizingCeiling      string   `json:"sizingCeiling"`
	Quantity           string   `json:"quantity"`
	Notional           string   `json:"notional"`
	RiskMargin         string   `json:"riskMargin"`
	OpeningFeeHold     string   `json:"openingFeeHold"`
	ForcedCloseReserve string   `json:"forcedCloseReserve"`
	AvailableAfterHold string   `json:"availableAfterHold"`
	BankruptcyPrice    string   `json:"bankruptcyPrice"`
	PolicyVersion      string   `json:"policyVersion"`
}

func decimal(n int64) string { return fixedpoint.Fixed(n).String() }
func parseAmount(s string) (int64, error) {
	if !number.MatchString(s) {
		return 0, errors.New("exact decimal required")
	}
	n, e := fixedpoint.FromString(s)
	if e != nil || n <= 0 {
		return 0, errors.New("positive bounded decimal required")
	}
	return int64(n), nil
}
func decodeQuery(raw string, names ...string) (url.Values, bool) {
	if len(raw) > 768 {
		return nil, false
	}
	q, e := url.ParseQuery(raw)
	if e != nil || len(q) != len(names) {
		return nil, false
	}
	for _, n := range names {
		if len(q[n]) != 1 || q.Get(n) == "" {
			return nil, false
		}
	}
	return q, true
}
func write(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// NewHandler is called only by a disposable runner on an owner-only Unix
// socket. Accounts/schedules are immutable fixture identities, not wallet
// IDs received from a request, and store was opened with disposable DB checks.
func NewHandler(store *j.Store, token string, accounts map[string]AccountSpec) (http.Handler, error) {
	if store == nil || len(token) < 32 || len(token) > 256 || strings.TrimSpace(token) != token || len(accounts) == 0 || lab.Scale != fixedpoint.Scale {
		return nil, errors.New("isolated quote requires a fenced wallet store and dedicated credential")
	}
	locked := make(map[string]AccountSpec, len(accounts))
	for a, spec := range accounts {
		if !identity.MatchString(a) || !identity.MatchString(spec.Stream) || len(spec.Markets) == 0 {
			return nil, errors.New("invalid synthetic account")
		}
		ms := make(map[string]MarketSpec, len(spec.Markets))
		for symbol, m := range spec.Markets {
			if !identity.MatchString(symbol) || m.MaxLeverage < 1 || m.MaxLeverage > 100 || m.QtyStep < 1 ||
				m.MaxQty < m.QtyStep || m.MaxQty%m.QtyStep != 0 || m.Tick < 1 || m.MaxShortCeilingTicks < 0 {
				return nil, errors.New("invalid synthetic market")
			}
			if _, e := lab.MakeSchedule(m.Schedule.Version, m.Schedule.MakerRate, m.Schedule.TakerRate, m.Schedule.BankruptcyFeeRate,
				m.Schedule.ReserveRate, m.Schedule.LiquidationFeeRate, m.Schedule.MaintenanceMarginRate, 0, m.Schedule.LiquidationFeeBasis); e != nil {
				return nil, e
			}
			ms[symbol] = m
		}
		locked[a] = AccountSpec{Stream: spec.Stream, Markets: ms}
	}
	auth := []byte("Lab-Service " + token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.URL.Path != FeesPath && r.URL.Path != PreviewPath {
			http.NotFound(w, r)
			return
		}
		values, actor := r.Header.Values("Authorization"), r.Header.Values("X-BitDx-Lab-Actor")
		if len(values) != 1 || len(actor) != 1 || subtle.ConstantTimeCompare([]byte(values[0]), auth) != 1 || len(r.Header.Values("Origin")) != 0 ||
			len(r.Header.Values("Cookie")) != 0 || !identity.MatchString(actor[0]) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			w.Header().Set("Allow", "GET")
			http.Error(w, "GET only", 405)
			return
		}
		a, ok := locked[actor[0]]
		if !ok {
			http.Error(w, "unavailable", 404)
			return
		}
		fields := []string{"symbol"}
		if r.URL.Path == PreviewPath {
			fields = append(fields, "side", "leverage", "limitPrice", "ceilingPrice")
		}
		args, ok := decodeQuery(r.URL.RawQuery, fields...)
		if !ok {
			http.Error(w, "invalid quote query", 400)
			return
		}
		symbol := args.Get("symbol")
		m, ok := a.Markets[symbol]
		if !ok {
			http.Error(w, "unavailable", 404)
			return
		}
		// The account and symbol have to be backed by the actual isolated store.
		snapshot, err := store.Load(r.Context(), a.Stream)
		if err != nil {
			http.Error(w, "wallet quote unavailable", 503)
			return
		}
		var state struct{ Contract string }
		if json.Unmarshal(snapshot.State, &state) != nil || state.Contract != symbol {
			http.Error(w, "wallet quote unavailable", 503)
			return
		}
		free, ok := snapshot.Balances[isolatedlabflow.Wallet(actor[0])]
		if !ok {
			http.Error(w, "wallet quote unavailable", 503)
			return
		}
		s := m.Schedule
		if r.URL.Path == FeesPath {
			write(w, feesDTO{actor[0], symbol, decimal(s.MakerRate), decimal(s.TakerRate), decimal(s.LiquidationFeeRate), decimal(s.MaintenanceMarginRate), "maintenance-only",
				policyDTO{s.Version, true, "ISOLATED", decimal(s.BankruptcyFeeRate), string(lab.EntryNotional), decimal(s.ReserveRate), string(lab.EntryNotional), "maintenance-only", "preview-only"}})
			return
		}
		levRaw := args.Get("leverage")
		lev, e := strconv.ParseInt(levRaw, 10, 64)
		price, pErr := parseAmount(args.Get("limitPrice"))
		high, hErr := parseAmount(args.Get("ceilingPrice"))
		side := lab.Side(args.Get("side"))
		if !integer.MatchString(levRaw) || e != nil || lev < 1 || lev > m.MaxLeverage || pErr != nil || hErr != nil || price%m.Tick != 0 || high%m.Tick != 0 ||
			(side == lab.Long && high != price) || (side == lab.Short && (high < price || (high-price)/m.Tick > m.MaxShortCeilingTicks)) ||
			(side != lab.Long && side != lab.Short) {
			http.Error(w, "invalid bounded isolated limit", 400)
			return
		}
		t := lab.Ticket{Side: side, Leverage: lev, Qty: m.MaxQty, QtyStep: m.QtyStep, Limit: price, Ceiling: high, Isolated: true, Enabled: true}
		sized, c, err := lab.MaxAffordable(t, s, free)
		if err != nil {
			http.Error(w, "no affordable bounded ticket", 409)
			return
		}
		total, err := c.Total()
		if err != nil {
			http.Error(w, "quote unavailable", 503)
			return
		}
		// Report price at the limit, but cash held at the verified upper bound for
		// shorts. This is a no-write preview: no reservation has actually happened.
		hold, err := lab.NewHold("readonly-preview", sized, s, free)
		if err != nil {
			http.Error(w, "quote unavailable", 503)
			return
		}
		assumed, err := lab.Fill(hold, 1, sized.Qty, price, false)
		if err != nil {
			http.Error(w, "quote unavailable", 503)
			return
		}
		bk, err := lab.BankruptcyPrice(assumed.Lot, sized.Side)
		if err != nil {
			http.Error(w, "quote unavailable", 503)
			return
		}
		write(w, previewDTO{actor[0], symbol, "isolated-lab-preview", side, lev, decimal(price), decimal(high), decimal(sized.Qty),
			decimal(assumed.Lot.EntryNotional), decimal(c.RiskMargin), decimal(c.OpeningFee), decimal(c.ForcedReserve), decimal(free - total), decimal(bk), s.Version})
	}), nil
}
