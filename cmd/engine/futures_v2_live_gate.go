package main

import "errors"

const futuresV2LiveModeEnv = "BITDX_FUTURES_V2_LIVE_MODE"

var errFuturesV2LiveMode = errors.New("Futures V2 live admission is not selectable by environment; leave BITDX_FUTURES_V2_LIVE_MODE unset or disabled")

// The protected normal startup path can prepare a held private candidate.
// Neither this ambient setting nor any isolated fixture can activate trading.
func requireSupportedFuturesV2LiveMode(mode string) error {
	switch mode {
	case "", "disabled":
		return nil
	default:
		return errFuturesV2LiveMode
	}
}
