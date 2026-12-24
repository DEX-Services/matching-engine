package futuresv2wallet

import "crypto/subtle"

// BI2XAtomicRecoveryLeaseV1 is a supplied dedicated wallet-issued scoped
// lease, not a local grant. The stock V2 constructor remains stock-only.
// No public token accessor or JSON serialization. Actual native recovery
// still checks current role, lease digest, expiry and exclusive scope.
type BI2XAtomicRecoveryLeaseV1 struct {
	owner, token string
	epoch        int64
}

func (BI2XAtomicRecoveryLeaseV1) String() string               { return "private BI2X dedicated recovery lease" }
func (l BI2XAtomicRecoveryLeaseV1) GoString() string           { return l.String() }
func (BI2XAtomicRecoveryLeaseV1) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }
func NewBI2XAtomicRecoveryLeaseV1(symbol, owner string, epoch int64, token string) (BI2XAtomicRecoveryLeaseV1, error) {
	if symbol != bi2xAtomicSymbol || !writerID.MatchString(owner) || epoch < 1 || !leaseToken.MatchString(token) {
		return BI2XAtomicRecoveryLeaseV1{}, ErrAuthority
	}
	return BI2XAtomicRecoveryLeaseV1{owner: owner, token: token, epoch: epoch}, nil
}
func (l BI2XAtomicRecoveryLeaseV1) Matches(symbol, owner string, epoch int64) bool {
	return symbol == bi2xAtomicSymbol && l.owner == owner && l.epoch == epoch && epoch > 0 && leaseToken.MatchString(l.token)
}
func (l BI2XAtomicRecoveryLeaseV1) MatchesCommitment(expected string) bool {
	return leaseToken.MatchString(l.token) && ownerModeValidDigestV3(expected) && subtle.ConstantTimeCompare([]byte(expected), []byte(ownerModeDigestV3([]byte(l.token)))) == 1
}
