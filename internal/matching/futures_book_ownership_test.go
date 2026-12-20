package matching

import (
	"errors"
	"testing"

	"github.com/dex/matching-engine/internal/models"
)

func TestHeldFuturesContractsRejectUnapprovedScope(t *testing.T) {
	t.Parallel()
	for _, symbols := range [][]string{
		{"BI2X-BI2XUSD"}, {"BTC-USDT"}, {"BTC-PERP"}, {"btc-BI2XUSD"},
		{"BTC-BI2XUSD "}, {""}, {"BNB-BI2XUSD"}, {"BTC-BI2XUSD", "BTC-BI2XUSD"},
		{"BTC-BI2XUSD", "BI2X-BI2XUSD"},
	} {
		scope, err := NewHeldFuturesContracts(symbols)
		if err == nil || len(scope.keys) != 0 {
			t.Errorf("invalid or partial scope %v: %v", symbols, err)
		}
	}
}

func TestHeldFuturesBookHasNoLegacyFactoryRestoreOrExecution(t *testing.T) {
	t.Parallel()
	symbols := []string{"BTC-BI2XUSD"}
	scope, err := NewHeldFuturesContracts(symbols)
	if err != nil {
		t.Fatal(err)
	}
	symbols[0] = "ETH-BI2XUSD" // construction owns a copy
	var factories, sequences int
	r := NewRegistryWithHeldFutures(nil, func(string, models.MarketType) SettlementHandler {
		factories++
		return NoopSettlement{}
	}, nil, func(string) uint64 {
		sequences++
		return 0
	}, scope)
	defer r.StopAll()
	requireHeld := func(err error) {
		t.Helper()
		if !errors.Is(err, ErrFuturesBookHeld) {
			t.Fatalf("want held Futures book, got %v", err)
		}
	}
	key := SymbolKey{"BTC-BI2XUSD", models.Futures}
	_, err = r.Register(key.Symbol, key.Market)
	requireHeld(err)
	_, err = r.GetOrCreate(key.Symbol, key.Market) // V1 restore path
	requireHeld(err)
	_, err = r.Get(key.Symbol, key.Market)
	requireHeld(err)
	_, err = r.Submit(&models.Order{Symbol: key.Symbol, Market: key.Market})
	requireHeld(err)
	_, _, err = r.SubmitSnapshot(&models.Order{Symbol: key.Symbol, Market: key.Market})
	requireHeld(err)
	_, err = r.Cancel(key.Symbol, key.Market, "resting")
	requireHeld(err)
	_, _, err = r.ReplaceAccountOrders(key.Symbol, key.Market, "desk", nil)
	requireHeld(err)
	if factories != 0 || sequences != 0 || len(r.Engines()) != 0 {
		t.Fatalf("held scope constructed hidden V1 engine: factory=%d sequence=%d engines=%v", factories, sequences, r.Engines())
	}

	for _, unaffected := range []SymbolKey{
		{key.Symbol, models.Spot}, {"ETH-BI2XUSD", models.Futures}, {"BI2X-BI2XUSD", models.Futures},
	} {
		created, err := r.GetOrCreate(unaffected.Symbol, unaffected.Market)
		if err != nil || created == nil {
			t.Fatalf("unaffected book %v failed: %v", unaffected, err)
		}
		found, err := r.Get(unaffected.Symbol, unaffected.Market)
		if err != nil || found != created {
			t.Fatalf("unaffected book %v changed identity: %v", unaffected, err)
		}
	}
	if factories != 3 || sequences != 3 || len(r.Engines()) != 3 {
		t.Fatalf("want exactly three unaffected engines: factory=%d sequence=%d engines=%v", factories, sequences, r.Engines())
	}
}
