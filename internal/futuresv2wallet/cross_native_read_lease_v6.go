package futuresv2wallet

import "crypto/subtle"

// Distinct read-only V6 source identity; the underlying native SQL verifies
// exact current writer lease independently. Scope is the independently
// configured account roster, not a caller-selected lookup. No token accessor.
type CrossNativeReadLeaseV6 struct {
	scope                 CrossScopeV1
	symbol, writer, token string
	generation            int64
}

func (CrossNativeReadLeaseV6) String() string               { return "private Cross V6 current reader lease" }
func (l CrossNativeReadLeaseV6) GoString() string           { return l.String() }
func (CrossNativeReadLeaseV6) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }
func NewCrossNativeReadLeaseV6(scope CrossScopeV1, symbol, writer string, generation int64, token string) (CrossNativeReadLeaseV6, error) {
	if !crossScopeValidV1(scope) || scope.Lane != "STOCK_NINE" || !ownerModeStockV3(symbol) || !writerID.MatchString(writer) || generation < 1 || !leaseToken.MatchString(token) {
		return CrossNativeReadLeaseV6{}, ErrAuthority
	}
	return CrossNativeReadLeaseV6{scope, symbol, writer, token, generation}, nil
}
func (l CrossNativeReadLeaseV6) Matches(scope CrossScopeV1, target string, h CrossSymbolHeadV1) bool {
	return crossScopeValidV1(scope) && scope.Lane == "STOCK_NINE" && l.scope == scope && l.symbol == target && h.Symbol == target && l.writer == h.WriterID && l.generation == h.WriterGeneration && l.generation > 0 && leaseToken.MatchString(l.token) && ownerModeValidDigestV3(h.LeaseSHA256) && subtle.ConstantTimeCompare([]byte(h.LeaseSHA256), []byte(ownerModeDigestV3([]byte(l.token)))) == 1
}
