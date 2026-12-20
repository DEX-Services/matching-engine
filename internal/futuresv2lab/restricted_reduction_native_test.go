//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"errors"
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

func TestNativeV2RestrictedOneFundedPairDoesNotResumeBook(t *testing.T) {
	ctx, db, c, done := setupNativeMarkedGap(t, "restricted-pair", 0)
	defer done()
	snap, e := c.FetchBookRecovery(ctx, releaseSymbol)
	if e != nil {
		t.Fatal(e)
	}
	book, e := RestoreVerifiedBook(ctx, snap, pgProofs{db}, c)
	if e != nil {
		t.Fatal(e)
	}
	defer book.Engine.Stop()
	submitNativeRelease(ctx, t, c, book, releaseCmd{"release-maker-first", "restricted-entry-short", models.Sell, "4", "100", "GTC", 40_000_000, 8_000_000, 180_000})
	submitNativeRelease(ctx, t, c, book, releaseCmd{"release-buyer-first", "restricted-entry-long", models.Buy, "4", "100", "IOC", 40_000_000, 8_000_000, 180_000})
	book.Engine.Stop()
	snap, e = c.FetchBookRecovery(ctx, releaseSymbol)
	if e != nil {
		t.Fatal(e)
	}
	book, e = RestoreVerifiedBook(ctx, snap, pgProofs{db}, c)
	if e != nil {
		t.Fatal(e)
	}
	defer book.Engine.Stop()
	var long, short RecoveryLot
	for _, l := range snap.Lots {
		if l.Side == "LONG" {
			long = l
		} else {
			short = l
		}
	}
	if long.LotID == "" || short.LotID == "" {
		t.Fatal("missing genuine scoped lots")
	}
	qty, px := fixedpoint.FromInt64(4), fixedpoint.FromInt64(97)
	maker, bind, e := book.RecoveredReduceOnly("native-existing-close", short.UserID, short.LotID, qty, px)
	if e != nil {
		t.Fatal(e)
	}
	maker.Type, maker.TimeInForce = models.Limit, models.GTC
	if e = book.Settlement.Bind(bind); e != nil {
		t.Fatal(e)
	}
	if ts, o, e := book.Engine.SubmitSnapshot(maker); e != nil || len(ts) != 0 || o == nil || o.Status != models.StatusOpen {
		t.Fatalf("actual pre-restriction reducer did not rest: %v", e)
	}
	m, e := restrictOwnedBook(book, c, c, c)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Stop()
	req := RestrictedClose{Symbol: releaseSymbol, Account: long.UserID, Lot: long.LotID, RestingOrder: maker.ID, LimitPrice: px}
	if ts, e := m.CommitFundedReduction(ctx, req); !errors.Is(e, ErrMarketWindowProof) || len(ts) != 0 {
		t.Fatalf("no-window request reached matching: %v", e)
	}
	// This independent test uses synthetic pending scope records only.
	// The actual ordinary matched reduction and signed wallet legs are genuine.
	if _, e = db.Exec(ctx, `INSERT INTO futures_v2_incidents(incident_id,symbol,debtor_user_id,beneficiary_user_id,loss_raw,cap_rate_raw,cap_enabled,policy_id,state,version)
 VALUES('restricted-fixture-loss',$1,'release-maker-second','release-buyer-second',1000000,20000000,true,$2,'PENDING',1)`, releaseSymbol, releasePolicy); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, `INSERT INTO futures_v2_evidence(evidence_id,kind,payload)
 VALUES('native-restricted-status-proof','window-status-fixture',jsonb_build_object('symbol',$1::text))`, releaseSymbol); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, `INSERT INTO futures_v2_window_losses(window_id,incident_id,evidence_id,event_seq)
 VALUES('native-mark-window','restricted-fixture-loss','native-restricted-status-proof',1000)`); e != nil {
		t.Fatal(e)
	}
	w, e := c.CurrentRestrictedWindow(ctx, releaseSymbol)
	if e != nil {
		t.Fatal(e)
	}
	check := req
	check.Account = "release-buyer-second"
	if _, e := m.CommitFundedReduction(ctx, check); !errors.Is(e, ErrMarketFundingHalt) {
		t.Fatalf("wrong lot owner accepted: %v", e)
	}
	check = req
	check.LimitPrice = fixedpoint.FromInt64(98)
	if _, e := m.CommitFundedReduction(ctx, check); !errors.Is(e, ErrMarketFundingHalt) {
		t.Fatalf("non-crossing limit repriced a native resting order: %v", e)
	}
	trades, e := m.CommitFundedReduction(ctx, req)
	if e != nil || len(trades) != 1 || trades[0].Price != px || trades[0].Quantity != qty || !m.engine.IsHalted() || len(m.engine.AllOrders()) != 0 {
		t.Fatalf("genuine scoped reduction while primary Book stays halted: %v", e)
	}
	replay, e := c.Execute(ctx, Command{Version: 2, Kind: "execute", EffectID: effectFor(trades[0].ID), Symbol: releaseSymbol,
		EvidenceID: trades[0].ID, WindowID: w.ID, WindowVersion: w.Revision})
	if e != nil || !replay.Replayed || replay.WindowID != w.ID {
		t.Fatalf("signed window receipt not durable: %+v %v", replay, e)
	}
	lt, ll, e := walletRow(ctx, db, long.UserID)
	if e != nil || lt != 87_645_400 || ll != 0 {
		t.Fatalf("normal close own balance/lock long: %d %d %v", lt, ll, e)
	}
	st, sl, e := walletRow(ctx, db, short.UserID)
	if e != nil || st != 111_645_400 || sl != 0 {
		t.Fatalf("normal close own balance/lock short: %d %d %v", st, sl, e)
	}
	var live int
	if e = db.QueryRow(ctx, `SELECT count(*) FROM futures_v2_lots WHERE lot_id IN($1,$2) AND qty_raw>0`, long.LotID, short.LotID).Scan(&live); e != nil || live != 0 {
		t.Fatalf("old owned lots not closed: %d %v", live, e)
	}
	if _, e := c.CurrentRestrictedWindow(ctx, releaseSymbol); e != nil {
		t.Fatalf("safe unrelated pair removed the known pending incident: %v", e)
	}
	if e := m.Submit(&models.Order{Symbol: releaseSymbol, Market: models.Futures}); !errors.Is(e, ErrMarketRiskRestricted) {
		t.Fatal("the normal opening lane resumed")
	}
}
