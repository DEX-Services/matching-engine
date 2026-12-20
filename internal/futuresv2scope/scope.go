// Package futuresv2scope describes candidate symbol shape, not authorization.
package futuresv2scope

// EligibleContract is exact. In particular the owned BI2X feed is excluded.
func EligibleContract(symbol string) bool {
	switch symbol {
	case "BTC-BI2XUSD", "ETH-BI2XUSD", "AVAX-BI2XUSD", "LINK-BI2XUSD",
		"SOL-BI2XUSD", "DOGE-BI2XUSD", "TAO-BI2XUSD", "ADA-BI2XUSD", "XRP-BI2XUSD":
		return true
	default:
		return false
	}
}
