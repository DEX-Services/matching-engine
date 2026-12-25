package futuresv2wallet

import "crypto/subtle"

// OwnerFeeRecoveryLeaseV5 is a supplied distinct fee-aware wallet-issued scoped
// lease, not a local grant. The stock V2 constructor remains stock-only.
// No public token accessor or JSON serialization. Actual native recovery
// still checks current role, lease digest, expiry and exclusive scope.
type OwnerFeeRecoveryLeaseV5 struct {
	symbol, owner, token string
	epoch                int64
}

func (OwnerFeeRecoveryLeaseV5) String() string {
	return "private STOCK_FEE_V1 dedicated recovery lease"
}
func (l OwnerFeeRecoveryLeaseV5) GoString() string           { return l.String() }
func (OwnerFeeRecoveryLeaseV5) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }
func NewOwnerFeeRecoveryLeaseV5(symbol, owner string, epoch int64, token string) (OwnerFeeRecoveryLeaseV5, error) {
	if !ownerModeStockV3(symbol) || !writerID.MatchString(owner) || epoch < 1 || !leaseToken.MatchString(token) {
		return OwnerFeeRecoveryLeaseV5{}, ErrAuthority
	}
	return OwnerFeeRecoveryLeaseV5{symbol: symbol, owner: owner, token: token, epoch: epoch}, nil
}
func (l OwnerFeeRecoveryLeaseV5) Matches(symbol, owner string, epoch int64) bool {
	return ownerModeStockV3(symbol) && symbol == l.symbol && l.owner == owner && l.epoch == epoch && epoch > 0 && leaseToken.MatchString(l.token)
}
func (l OwnerFeeRecoveryLeaseV5) MatchesCommitment(expected string) bool {
	return leaseToken.MatchString(l.token) && ownerModeValidDigestV3(expected) && subtle.ConstantTimeCompare([]byte(expected), []byte(ownerModeDigestV3([]byte(l.token)))) == 1
}
