package settlement

import (
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/stretchr/testify/require"
)

func TestOfficialMarketMakerTradingFeePerSide(t *testing.T) {
	fx := fixedpoint.MustFromString
	for _, market := range []models.MarketType{models.Spot, models.Futures} {
		official := "mm:BI2X:spot"
		if market == models.Futures {
			official = "mm:BI2X:futures"
		}
		for _, makerSide := range []models.OrderSide{models.Buy, models.Sell} {
			for _, tc := range []struct {
				name, account string
				marked, free  bool
			}{
				{"official", official, true, true},
				{"ordinary", "DEXUSER_17", false, false},
				{"customer bot", "DEXUSER_23", true, false},
				{"prefix only", "mm:OTHER:spot", true, false},
				{"unmarked canonical", official, false, false},
			} {
				for _, deskSide := range []models.OrderSide{models.Buy, models.Sell} {
					t.Run(string(market)+"/"+string(makerSide)+"/"+tc.name+"/"+string(deskSide), func(t *testing.T) {
						symbol := "BI2X-BI2XUSD"
						buy := &models.Order{ID: "buyer", AccountID: "DEXUSER_buyer", Symbol: symbol, Market: market, Side: models.Buy}
						sell := &models.Order{ID: "seller", AccountID: "DEXUSER_seller", Symbol: symbol, Market: market, Side: models.Sell}
						desk := buy
						if deskSide == models.Sell {
							desk = sell
						}
						desk.AccountID, desk.IsMarketMaker = tc.account, tc.marked
						trade := &models.Trade{
							ID: "fill", Symbol: symbol, Market: market, Price: fx("100"), Quantity: fx("2"),
							MakerSide: makerSide, BuyOrder: buy, SellOrder: sell,
						}
						ordinaryMaker, ordinaryTaker := fx(".0022"), fx(".0044")
						deskMaker, deskTaker := fx(".0011"), fx(".0033")
						if tc.free {
							deskMaker, deskTaker = 0, 0
						}
						lookup := func(account string) (fixedpoint.Fixed, fixedpoint.Fixed) {
							require.False(t, tc.free && account == desk.AccountID, "desk must not use ordinary rates")
							if account == desk.AccountID {
								return fx(".0011"), fx(".0033")
							}
							return ordinaryMaker, ordinaryTaker
						}
						wantBuy, wantSell := ordinaryMaker, ordinaryTaker
						if makerSide == models.Sell {
							wantBuy, wantSell = ordinaryTaker, ordinaryMaker
						}
						if deskSide == models.Buy {
							wantBuy = deskTaker
							if makerSide == models.Buy {
								wantBuy = deskMaker
							}
						} else {
							wantSell = deskTaker
							if makerSide == models.Sell {
								wantSell = deskMaker
							}
						}
						var gotBuy, gotSell fixedpoint.Fixed
						if market == models.Spot {
							s := &SpotSettlement{}
							legs, err := s.prepareLegsFor(trade, lookup)
							require.NoError(t, err)
							gotBuy, gotSell = legs.buyerFee, legs.sellerFee
						} else {
							f := &FuturesSettlement{fees: func(_ string, _ models.MarketType, id string) (fixedpoint.Fixed, fixedpoint.Fixed) { return lookup(id) }}
							legs, err := f.prepareLegs(trade)
							require.NoError(t, err)
							gotBuy, gotSell = legs.buyerFee, legs.sellerFee
							require.Equal(t, deskTaker, f.MaxOrderFeeRate(desk))
						}
						require.Equal(t, fx("200").Mul(wantBuy), gotBuy, "buyer fee")
						require.Equal(t, fx("200").Mul(wantSell), gotSell, "seller fee")
					})
				}
			}
		}
	}
}

func TestOfficialMarketMakerTradingFeeDoesNotWaiveLiquidationPenalty(t *testing.T) {
	fx := fixedpoint.MustFromString
	symbol := "BTC-BI2XUSD"
	mm := &models.Order{
		ID: "forced", AccountID: "mm:BTC:futures", Symbol: symbol, Market: models.Futures,
		Side: models.Sell, Type: models.IOC, ReduceOnly: true, ReduceOnlyGeneration: "position",
		IsMarketMaker: true, InternalLiquidation: true, LiquidationFeeRate: fx(".02"),
	}
	trade := &models.Trade{
		ID: "forced-fill", Symbol: symbol, Market: models.Futures, Price: fx("100"), Quantity: fx("1"),
		TakerOrderID: mm.ID, MakerSide: models.Buy,
		BuyOrder:  &models.Order{ID: "user", AccountID: "DEXUSER_1", Symbol: symbol, Market: models.Futures, Side: models.Buy},
		SellOrder: mm,
	}
	f := &FuturesSettlement{fees: func(_ string, _ models.MarketType, _ string) (fixedpoint.Fixed, fixedpoint.Fixed) {
		return fx(".001"), fx(".004")
	}}
	legs, err := f.prepareLegs(trade)
	require.NoError(t, err)
	require.True(t, legs.forced)
	require.Equal(t, fx("2"), legs.sellerFee)
	require.Equal(t, fx(".1"), legs.buyerFee)
}
