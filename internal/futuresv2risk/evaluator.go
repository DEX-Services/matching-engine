package futuresv2risk

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"regexp"
	"sort"
)

var ErrUnverified = errors.New("risk input incomplete, stale, or outside the pinned scope")
var idRE = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.:-]{0,119}$")

const rateScale int64 = 100000000
const notionalDen int64 = 10000000000
const maxMarkAgeMS int64 = 4000
const maxPayload = 4 << 20

// The independently authenticated producer must pin these exact canonical
// bytes after verifying current signed mark, checkpoint, policy, custody,
// complete lot/hold roster, and incident/actual receipt observations.
// This pure package is NOT that verifier or a role, funding, or order grant.
type Pin struct {
	SnapshotSHA256, Release, Lane string
	Epoch, ExpiresMS              int64
}
type Scope struct {
	Release, Lane, Asset         string
	Epoch, ObservedMS, ExpiresMS int64
}
type Mark struct {
	Symbol, Writer, CheckpointRef, SourceSHA256, BookSHA256            string
	PolicyRef, PolicySHA256, FrameSHA256, MarkProofSHA256, LeaseSHA256 string
	Generation, SourceSeq, BookSeq, PriceRaw, MaintenanceRate          int64
	SourceMS, ObservedMS, ExpiresMS                                    int64
}
type Lot struct {
	ID, Owner, Symbol, Side, Mode, PolicyRef, PolicySHA256, LotSHA256, BankruptcyFeePolicySHA256 string
	Version, QtyRaw, RiskRaw, FeeRaw, EffectiveBankruptcyRate                                    int64
	EntryRaw                                                                                     string // native numeric(38,0), canonical positive decimal
	// Exact current unrealized net profit from the independently verified
	// approved policy and current marked position; never inferred fee rates.
	// Cross needs actual independently attributed position equity, not a share
	// of the complete account's available cash.
	NetProfitRaw, CrossAllocatedEquityRaw, CrossAllocationSHA256 string
}
type Custody struct {
	Owner, Ref, CustodySHA256, FundingEvidenceRef string
	Revision                                      int64
	TotalRaw, HeldRaw, NonLotHeldRaw              string
	// NonLotHeldRaw is the independently reconciled sum of all disjoint
	// order and other encumbrances already included in HeldRaw, never double-count.
	Lots []Lot
}
type StartLot struct {
	LotID, Owner, Side, StartProofSHA256 string
	Version, QtyRaw                      int64
}
type SettledADL struct {
	EffectID, ReceiptSHA256, LotID, Owner string
	QtyRaw                                int64
	// Independently verified actual committed trading coverage only; NOT
	// selected quantity, mark profit, cancellation release or an unpaid fee.
	TradingCoveredRaw string
}
type SettledReserve struct {
	EffectID, ReceiptSHA256, ReserveRef, TradingCoveredRaw string
}
type SettledLoss struct {
	EffectID, ReceiptSHA256 string
	QtyRaw                  int64 // actual liquidation executed quantity (zero only for a terminal no-fill receipt)
	// Actual independently verified loss remaining after debtor margin/free
	// funds/actual liquidation settlement, not gross mark loss or fee.
	TradingDeficitRaw, UnpaidFeeRaw string
}
type Incident struct {
	ID, Debtor, Symbol, DebtorSide, PolicySHA256, StartSHA256, LedgerSHA256, LiquidationCompletionSHA256 string
	CapNumerator, CapDenominator, InitialQtyRaw, RemainingQtyRaw                                         int64
	Starts                                                                                               []StartLot
	Consumed                                                                                             []SettledADL
	Losses                                                                                               []SettledLoss
	ReserveDraws                                                                                         []SettledReserve
	// RemainingQtyRaw is actual durable unresolved forced quantity from the
	// verified original liquidation/ADL incident, not recomputed from scores.
	// Reserve capacity comes only from independently verified separate custody.
	ReserveRef, ReserveOwner, ReserveFundingEvidenceRef, ReserveCustodySHA256, ReserveApprovalSHA256, ReserveAvailableRaw, ReserveApprovedMaxRaw string
	ReserveRevision                                                                                                                              int64
}
type Snapshot struct {
	Scope    Scope
	Marks    []Mark
	Accounts []Custody
	Incident *Incident
}
type IsolatedResult struct {
	Owner, Symbol, LotID, EquityRaw, MaintenanceRaw, BankruptcyFeeRaw string
	Trigger, BankruptcyFeeCovered                                     bool
}
type CrossResult struct {
	Owner, EquityRaw, MaintenanceRaw string
	Trigger                          bool
	FirstSymbol, FirstLotID          string
}
type ADLChoice struct {
	Owner, LotID, Symbol string
	Version, QuantityRaw int64
}
type Assessment struct {
	SnapshotSHA256 string
	Isolated       []IsolatedResult
	Cross          []CrossResult
	ADL            []ADLChoice
	// Proposal only. Never a debit, receipt, approval or committed payout.
	ReserveDeficitRaw, ReserveProposedRaw string
}

func validID(s string) bool { return idRE.MatchString(s) }
func digest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s && !bytes.Equal(b, make([]byte, 32))
}
func amount(s string) (*big.Int, bool) {
	if len(s) == 0 || len(s) > 38 || (len(s) > 1 && s[0] == '0') {
		return nil, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return nil, false
		}
	}
	n, ok := new(big.Int).SetString(s, 10)
	return n, ok
}
func signedAmount(s string) (*big.Int, bool) {
	if len(s) > 0 && s[0] == '-' {
		n, ok := amount(s[1:])
		if !ok || n.Sign() == 0 {
			return nil, false
		}
		return n.Neg(n), true
	}
	return amount(s)
}
func i(n int64) *big.Int              { return big.NewInt(n) }
func add(a, b *big.Int) *big.Int      { return new(big.Int).Add(a, b) }
func sub(a, b *big.Int) *big.Int      { return new(big.Int).Sub(a, b) }
func mul(a, b *big.Int) *big.Int      { return new(big.Int).Mul(a, b) }
func floor(a, b, d *big.Int) *big.Int { return new(big.Int).Quo(mul(a, b), d) }
func ceil(a, b, d *big.Int) *big.Int {
	n := mul(a, b)
	if n.Sign() == 0 {
		return n
	}
	return new(big.Int).Quo(add(n, sub(d, i(1))), d)
}
func cmpRatio(an, ad, bn, bd *big.Int) int { return mul(an, bd).Cmp(mul(bn, ad)) }
func stock(s string) bool {
	switch s {
	case "ADA-BI2XUSD", "AVAX-BI2XUSD", "BTC-BI2XUSD", "DOGE-BI2XUSD", "ETH-BI2XUSD", "LINK-BI2XUSD", "SOL-BI2XUSD", "TAO-BI2XUSD", "XRP-BI2XUSD":
		return true
	}
	return false
}
func inLane(l, s string) bool {
	return l == "STOCK_NINE" && stock(s) || l == "BI2X_ONLY" && s == "BI2X-BI2XUSD"
}
func side(s string) bool { return s == "LONG" || s == "SHORT" }
func min(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}
func markValue(q *big.Int, m Mark) *big.Int { return floor(q, i(m.PriceRaw), i(notionalDen)) }
func pnl(s string, n, e *big.Int) *big.Int {
	if s == "LONG" {
		return sub(n, e)
	}
	return sub(e, n)
}

type lotInfo struct {
	l                         Lot
	entry, gross, net, ln, ld *big.Int
}
type group struct {
	q, e, r *big.Int
	m       Mark
	side    string
}

func validMark(m Mark, l string, now, expiry int64) bool {
	return inLane(l, m.Symbol) && validID(m.Writer) && validID(m.CheckpointRef) && validID(m.PolicyRef) &&
		digest(m.SourceSHA256) && digest(m.BookSHA256) && digest(m.PolicySHA256) && digest(m.FrameSHA256) && digest(m.MarkProofSHA256) && digest(m.LeaseSHA256) &&
		m.Generation > 0 && m.SourceSeq > 0 && m.BookSeq > 0 && m.PriceRaw > 0 && m.MaintenanceRate > 0 && m.MaintenanceRate < rateScale &&
		m.SourceMS > 0 && m.SourceMS <= m.ObservedMS && m.ObservedMS <= now &&
		now-m.SourceMS < maxMarkAgeMS && m.ExpiresMS > now && m.ExpiresMS-now <= maxMarkAgeMS && expiry <= m.ExpiresMS && m.ExpiresMS-m.SourceMS <= maxMarkAgeMS
}

// Evaluate is deterministic over ONE pinned coherent snapshot at an explicit
// clock. It creates no orders, signatures, permits, funds or native execution.
// A later native caller must reread actual current proof, nonce and ledger
// versions in the same guarded transaction before any effect; never apply this
// result as a settle command. No stale snapshot replay.
func Evaluate(raw []byte, p Pin, nowMS int64) (Assessment, error) {
	var zero Assessment
	if len(raw) == 0 || len(raw) > maxPayload {
		return zero, ErrUnverified
	}
	sum := sha256.Sum256(raw)
	if !digest(p.SnapshotSHA256) || hex.EncodeToString(sum[:]) != p.SnapshotSHA256 ||
		!validID(p.Release) || p.Epoch <= 0 || nowMS <= 0 || p.ExpiresMS <= nowMS {
		return zero, ErrUnverified
	}
	var s Snapshot
	if json.Unmarshal(raw, &s) != nil {
		return zero, ErrUnverified
	}
	exact, e := json.Marshal(s)
	if e != nil || !bytes.Equal(raw, exact) {
		return zero, ErrUnverified
	}
	sc := s.Scope
	if sc.Release != p.Release || sc.Epoch != p.Epoch || sc.Lane != p.Lane || sc.Asset != "BI2XUSD" ||
		(sc.Lane != "STOCK_NINE" && sc.Lane != "BI2X_ONLY") || sc.ObservedMS <= 0 || sc.ObservedMS > nowMS || nowMS-sc.ObservedMS >= maxMarkAgeMS ||
		sc.ExpiresMS <= nowMS || sc.ExpiresMS > p.ExpiresMS || sc.ExpiresMS-sc.ObservedMS > maxMarkAgeMS ||
		len(s.Marks) == 0 || len(s.Marks) > 9 || len(s.Accounts) == 0 || len(s.Accounts) > 4096 {
		return zero, ErrUnverified
	}
	marks := map[string]Mark{}
	for _, m := range s.Marks {
		if !validMark(m, sc.Lane, nowMS, sc.ExpiresMS) || m.ObservedMS > sc.ObservedMS || marks[m.Symbol].Symbol != "" {
			return zero, ErrUnverified
		}
		marks[m.Symbol] = m
	}
	out := Assessment{SnapshotSHA256: p.SnapshotSHA256, Isolated: []IsolatedResult{}, Cross: []CrossResult{}, ADL: []ADLChoice{}, ReserveDeficitRaw: "0", ReserveProposedRaw: "0"}
	lots := map[string]lotInfo{}
	owners := map[string]bool{}
	refs := map[string]bool{}
	funding := map[string]bool{}
	// The pinned immutable start roster is the only ADL eligibility source.
	// Its exact identities and receipt lineage are validated in incident.
	startRoster := map[string]bool{}
	if s.Incident != nil {
		if len(s.Incident.Starts) > 4096 {
			return zero, ErrUnverified
		}
		for _, start := range s.Incident.Starts {
			startRoster[start.LotID] = true
		}
	}
	for _, a := range s.Accounts {
		t, ok := amount(a.TotalRaw)
		h, hOK := amount(a.HeldRaw)
		non, nOK := amount(a.NonLotHeldRaw)
		if !ok || !hOK || !nOK || h.Cmp(t) > 0 || non.Cmp(h) > 0 || !validID(a.Owner) || !validID(a.Ref) || !validID(a.FundingEvidenceRef) ||
			!digest(a.CustodySHA256) || a.Revision <= 0 || owners[a.Owner] || refs[a.Ref] || funding[a.FundingEvidenceRef] || len(a.Lots) > 4096 {
			return zero, ErrUnverified
		}
		owners[a.Owner] = true
		refs[a.Ref] = true
		funding[a.FundingEvidenceRef] = true
		held := new(big.Int).Set(non)
		equity := sub(t, h)
		maintenance := i(0)
		groups := map[string]*group{}
		var worst *lotInfo
		for _, l := range a.Lots {
			m, found := marks[l.Symbol]
			e, valid := amount(l.EntryRaw)
			if !found || !valid || e.Sign() <= 0 || !validID(l.ID) || !digest(l.LotSHA256) || l.Owner != a.Owner || !side(l.Side) ||
				l.Version <= 0 || l.QtyRaw <= 0 || l.RiskRaw <= 0 || l.FeeRaw < 0 || !digest(l.BankruptcyFeePolicySHA256) ||
				l.EffectiveBankruptcyRate < 0 || l.EffectiveBankruptcyRate > rateScale || l.PolicyRef != m.PolicyRef || l.PolicySHA256 != m.PolicySHA256 ||
				(l.Mode != "ISOLATED" && l.Mode != "CROSS") || lots[l.ID].l.ID != "" {
				return zero, ErrUnverified
			}
			held = add(held, add(i(l.RiskRaw), i(l.FeeRaw)))
			n := markValue(i(l.QtyRaw), m)
			if n.Sign() <= 0 {
				return zero, ErrUnverified
			}
			gross := pnl(l.Side, n, e)
			li := lotInfo{l: l, entry: e, gross: gross}
			if s.Incident != nil && l.Symbol == s.Incident.Symbol {
				net, nOK := signedAmount(l.NetProfitRaw)
				if !nOK || net.Cmp(gross) > 0 {
					return zero, ErrUnverified
				}
				li.net = net
				if l.Owner != s.Incident.Debtor && l.Side != s.Incident.DebtorSide && net.Sign() > 0 {
					// Owner-approved effective leverage = current marked notional / (actual
					// position risk margin + current unrealized net P&L), exact ratio.
					// Cross position equity must be separately verified and attributed.
					denominator := add(i(l.RiskRaw), net)
					if l.Mode == "CROSS" {
						// An observed lot outside the start roster is ineligible,
						// not a missing ranked candidate. Its ADL-only attribution
						// is not required; if supplied, it must still be exact.
						if startRoster[l.ID] || l.CrossAllocatedEquityRaw != "" || l.CrossAllocationSHA256 != "" {
							actual, ok := amount(l.CrossAllocatedEquityRaw)
							if !ok || !digest(l.CrossAllocationSHA256) || actual.Cmp(denominator) != 0 {
								return zero, ErrUnverified
							}
							denominator = actual
						}
					} else if l.CrossAllocatedEquityRaw != "" || l.CrossAllocationSHA256 != "" {
						return zero, ErrUnverified
					}
					if startRoster[l.ID] {
						if denominator.Sign() <= 0 {
							return zero, ErrUnverified
						}
						li.ln, li.ld = n, denominator
					}
				} else if l.CrossAllocatedEquityRaw != "" || l.CrossAllocationSHA256 != "" {
					return zero, ErrUnverified
				}
			} else if l.NetProfitRaw != "" || l.CrossAllocatedEquityRaw != "" || l.CrossAllocationSHA256 != "" {
				return zero, ErrUnverified
			}
			lots[l.ID] = li
			if l.Mode == "ISOLATED" {
				eq := add(i(l.RiskRaw), gross)
				req := ceil(n, i(m.MaintenanceRate), i(rateScale))
				fee := floor(e, i(l.EffectiveBankruptcyRate), i(rateScale)) // entry basis, not trigger
				out.Isolated = append(out.Isolated, IsolatedResult{l.Owner, l.Symbol, l.ID, eq.String(), req.String(), fee.String(), eq.Cmp(req) <= 0, fee.Cmp(i(l.FeeRaw)) <= 0})
			} else {
				// Same symbol+side logical position, current ONE pinned maintenance
				// tier. Compute aggregate notional and round MMR once, not per slice.
				k := l.Symbol + "\x00" + l.Side
				g := groups[k]
				if g == nil {
					g = &group{i(0), i(0), i(0), m, l.Side}
					groups[k] = g
				}
				g.q = add(g.q, i(l.QtyRaw))
				g.e = add(g.e, e)
				g.r = add(g.r, i(l.RiskRaw))
				// Actual worst signed unrealized P&L first; explicit stable tie.
				if worst == nil || gross.Cmp(worst.gross) < 0 || gross.Cmp(worst.gross) == 0 &&
					(l.Symbol < worst.l.Symbol || l.Symbol == worst.l.Symbol && l.ID < worst.l.ID) {
					v := li
					worst = &v
				}
			}
		}
		if held.Cmp(h) != 0 {
			return zero, ErrUnverified
		}
		for _, g := range groups {
			n := markValue(g.q, g.m)
			if n.Sign() <= 0 {
				return zero, ErrUnverified
			}
			equity = add(equity, add(g.r, pnl(g.side, n, g.e)))
			maintenance = add(maintenance, ceil(n, i(g.m.MaintenanceRate), i(rateScale)))
		}
		if worst != nil {
			r := CrossResult{Owner: a.Owner, EquityRaw: equity.String(), MaintenanceRaw: maintenance.String(), Trigger: equity.Cmp(maintenance) < 0}
			if r.Trigger {
				r.FirstSymbol, r.FirstLotID = worst.l.Symbol, worst.l.ID
			}
			out.Cross = append(out.Cross, r)
		}
	}
	sort.Slice(out.Isolated, func(a, b int) bool { return out.Isolated[a].LotID < out.Isolated[b].LotID })
	sort.Slice(out.Cross, func(a, b int) bool { return out.Cross[a].Owner < out.Cross[b].Owner })
	if s.Incident != nil {
		c, d, r, e := incident(sc, *s.Incident, marks, lots, owners, refs, funding)
		if e != nil {
			return zero, e
		}
		out.ADL, out.ReserveDeficitRaw, out.ReserveProposedRaw = c, d, r
	}
	return out, nil
}

func incident(sc Scope, x Incident, marks map[string]Mark, lots map[string]lotInfo, owners, refs, funding map[string]bool) ([]ADLChoice, string, string, error) {
	deny := func() ([]ADLChoice, string, string, error) { return nil, "", "", ErrUnverified }
	m, ok := marks[x.Symbol]
	if !ok || !inLane(sc.Lane, x.Symbol) || !validID(x.ID) || !owners[x.Debtor] || !side(x.DebtorSide) ||
		x.PolicySHA256 != m.PolicySHA256 || !digest(x.StartSHA256) || !digest(x.LedgerSHA256) || !digest(x.LiquidationCompletionSHA256) ||
		x.CapNumerator <= 0 || x.CapDenominator <= 0 || x.CapNumerator > x.CapDenominator ||
		x.InitialQtyRaw <= 0 || x.RemainingQtyRaw < 0 || x.RemainingQtyRaw > x.InitialQtyRaw ||
		len(x.Starts) > 4096 || len(x.Consumed) > 8192 || len(x.Losses) == 0 || len(x.Losses) > 8192 || len(x.ReserveDraws) > 8192 {
		return deny()
	}
	starts := map[string]StartLot{}
	used := map[string]*big.Int{}
	effects := map[string]bool{}
	receipts := map[string]bool{}
	for _, s := range x.Starts {
		if !validID(s.LotID) || !owners[s.Owner] || s.Owner == x.Debtor || !side(s.Side) || s.Side == x.DebtorSide ||
			!digest(s.StartProofSHA256) || s.Version <= 0 || s.QtyRaw <= 0 || starts[s.LotID].LotID != "" {
			return deny()
		}
		starts[s.LotID] = s
		used[s.LotID] = i(0)
	}
	covered := i(0)
	consumedQty := i(0)
	liquidatedQty := i(0)
	deficit := i(0)
	for _, r := range x.Consumed {
		s, ok := starts[r.LotID]
		v, vOK := amount(r.TradingCoveredRaw)
		if !ok || !vOK || r.Owner != s.Owner || r.QtyRaw <= 0 || !validID(r.EffectID) || !digest(r.ReceiptSHA256) || effects[r.EffectID] || receipts[r.ReceiptSHA256] {
			return deny()
		}
		effects[r.EffectID] = true
		receipts[r.ReceiptSHA256] = true
		used[r.LotID] = add(used[r.LotID], i(r.QtyRaw))
		consumedQty = add(consumedQty, i(r.QtyRaw))
		covered = add(covered, v)
		if used[r.LotID].Cmp(floor(i(s.QtyRaw), i(x.CapNumerator), i(x.CapDenominator))) > 0 {
			return deny()
		}
	}
	// Actual liquidation + ADL quantities will exactly reconcile the
	// independently bound incident remainder below; no planned fills.
	for _, s := range x.Starts {
		current, ok := lots[s.LotID]
		if !ok {
			// Absence is not an ordinary close or release proof. The current
			// receipt ABI only accounts actual ADL consumption; permit absence
			// solely when unique receipts account for the entire original lot
			// (and remained under its fixed cap above). The caller must
			// independently verify complete current snapshot and terminal lineage.
			if used[s.LotID].Cmp(i(s.QtyRaw)) != 0 {
				return deny()
			}
			continue
		}
		if current.l.Owner != s.Owner || current.l.Symbol != x.Symbol || current.l.Side != s.Side ||
			current.l.Version < s.Version || i(current.l.QtyRaw).Cmp(sub(i(s.QtyRaw), used[s.LotID])) > 0 {
			return deny()
		}
	}
	for _, r := range x.Losses {
		d, dOK := amount(r.TradingDeficitRaw)
		_, fOK := amount(r.UnpaidFeeRaw)
		if !dOK || !fOK || r.QtyRaw < 0 || r.QtyRaw == 0 && d.Sign() != 0 || !validID(r.EffectID) || !digest(r.ReceiptSHA256) || effects[r.EffectID] || receipts[r.ReceiptSHA256] {
			return deny()
		}
		effects[r.EffectID] = true
		receipts[r.ReceiptSHA256] = true
		deficit = add(deficit, d)
		liquidatedQty = add(liquidatedQty, i(r.QtyRaw))
	}
	if add(liquidatedQty, consumedQty).Cmp(i(x.InitialQtyRaw-x.RemainingQtyRaw)) != 0 {
		return deny()
	}
	// Prior actual reserve draw receipts must be accounted before computing a
	// new proposal; identical effect or receipt cannot pay twice.
	reserveAlready := i(0)
	for _, r := range x.ReserveDraws {
		v, ok := amount(r.TradingCoveredRaw)
		if !ok || v.Sign() <= 0 || !validID(r.EffectID) || !digest(r.ReceiptSHA256) || !validID(x.ReserveRef) ||
			r.ReserveRef != x.ReserveRef || effects[r.EffectID] || receipts[r.ReceiptSHA256] {
			return deny()
		}
		effects[r.EffectID] = true
		receipts[r.ReceiptSHA256] = true
		reserveAlready = add(reserveAlready, v)
	}
	covered = add(covered, reserveAlready)
	if covered.Cmp(deficit) > 0 {
		return deny()
	} // actual overcoverage needs reconciliation, never negative deficit
	deficit = sub(deficit, covered)
	reserveScopeValid := func() bool {
		return validID(x.ReserveRef) && validID(x.ReserveOwner) && validID(x.ReserveFundingEvidenceRef) &&
			x.ReserveRevision > 0 && !owners[x.ReserveOwner] && !refs[x.ReserveRef] && !funding[x.ReserveFundingEvidenceRef] &&
			digest(x.ReserveCustodySHA256) && digest(x.ReserveApprovalSHA256)
	}
	if len(x.ReserveDraws) > 0 {
		cap, ok := amount(x.ReserveApprovedMaxRaw)
		if !ok || cap.Cmp(reserveAlready) < 0 || !reserveScopeValid() {
			return deny()
		}
	}
	type ranked struct {
		info      lotInfo
		available int64
	}
	var rank []ranked
	for _, l := range lots {
		if l.l.Symbol != x.Symbol || l.l.Owner == x.Debtor || l.l.Side == x.DebtorSide || l.net == nil || l.net.Sign() <= 0 {
			continue
		}
		s, ok := starts[l.l.ID]
		if !ok {
			// Actual current lot outside the immutable start roster can be
			// healthy/profitable, but cannot gain a new incident allowance.
			continue
		}
		if s.Owner != l.l.Owner || s.Side != l.l.Side || l.l.Version < s.Version ||
			i(l.l.QtyRaw).Cmp(sub(i(s.QtyRaw), used[l.l.ID])) > 0 || l.ln == nil || l.ld == nil ||
			l.ln.Sign() <= 0 || l.ld.Sign() <= 0 {
			return deny()
		}
		left := sub(floor(i(s.QtyRaw), i(x.CapNumerator), i(x.CapDenominator)), used[l.l.ID])
		if left.Sign() < 0 || !left.IsInt64() {
			return deny()
		}
		available := min(l.l.QtyRaw, left.Int64())
		if available > 0 {
			rank = append(rank, ranked{l, available})
		}
	}
	sort.Slice(rank, func(a, b int) bool {
		x, y := rank[a].info, rank[b].info
		if z := cmpRatio(x.net, i(x.l.RiskRaw), y.net, i(y.l.RiskRaw)); z != 0 {
			return z > 0
		}
		if z := cmpRatio(x.ln, x.ld, y.ln, y.ld); z != 0 {
			return z > 0
		}
		return x.l.ID < y.l.ID
	})
	// Return ordered prospective quantities, NOT consumption. Native must select
	// and settle one exact approved effect then reread current facts, re-rank;
	// never submit this list as a batch or treat prospective coverage as money.
	result := []ADLChoice{}
	remaining := x.RemainingQtyRaw
	for _, r := range rank {
		if remaining == 0 {
			break
		}
		q := min(remaining, r.available)
		remaining -= q
		l := r.info.l
		result = append(result, ADLChoice{l.Owner, l.ID, l.Symbol, l.Version, q})
	}
	if deficit.Sign() == 0 || len(result) > 0 {
		return result, deficit.String(), "0", nil
	}
	// No remaining eligible quantity from independently complete current
	// snapshot; reserve only actual trading deficit supported by original
	// receipts. No unpaid fee, never mint or consume unrelated collateral.
	if len(x.Losses) == 0 || !reserveScopeValid() {
		return deny()
	}
	cap, ok := amount(x.ReserveApprovedMaxRaw)
	free, fOK := amount(x.ReserveAvailableRaw)
	if !ok || !fOK || sub(cap, reserveAlready).Cmp(deficit) < 0 || free.Cmp(deficit) < 0 {
		return deny()
	}
	return result, deficit.String(), deficit.String(), nil
}
