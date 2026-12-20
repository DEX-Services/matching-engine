package main

import "errors"

const futuresV2LiveModeEnv = "BITDX_FUTURES_V2_LIVE_MODE"

var errFuturesV2LiveMode = errors.New("Futures V2 live admission is not implemented in this engine build; leave BITDX_FUTURES_V2_LIVE_MODE unset or disabled")

// Until the standard single-engine dispatcher, production-authorized wallet
// and reversible drain are connected, this binary can serve V1 unchanged but
// cannot activate V2. The isolated package/fixtures cannot lift this guard.
func requireSupportedFuturesV2LiveMode(mode string) error {
	switch mode {
	case "", "disabled":
		return nil
	default:
		return errFuturesV2LiveMode
	}
}
