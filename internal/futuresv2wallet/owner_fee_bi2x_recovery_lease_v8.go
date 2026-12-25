package futuresv2wallet

import "crypto/subtle"

// A supplied dedicated BI2X fee role lease; never a V4 or stock grant.
type BI2XFeeRecoveryLeaseV8 struct {
	owner, token string
	epoch        int64
}

func (BI2XFeeRecoveryLeaseV8) String() string               { return "private BI2X_FEE_V1 dedicated recovery lease" }
func (l BI2XFeeRecoveryLeaseV8) GoString() string           { return l.String() }
func (BI2XFeeRecoveryLeaseV8) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }
func NewBI2XFeeRecoveryLeaseV8(symbol, owner string, epoch int64, token string) (BI2XFeeRecoveryLeaseV8, error) {
	if symbol != bi2xAtomicSymbol || !writerID.MatchString(owner) || epoch < 1 || !leaseToken.MatchString(token) {
		return BI2XFeeRecoveryLeaseV8{}, ErrAuthority
	}
	return BI2XFeeRecoveryLeaseV8{owner, token, epoch}, nil
}
func (l BI2XFeeRecoveryLeaseV8) Matches(symbol, owner string, epoch int64) bool {
	return symbol == bi2xAtomicSymbol && owner == l.owner && epoch == l.epoch && epoch > 0 && leaseToken.MatchString(l.token)
}
func (l BI2XFeeRecoveryLeaseV8) MatchesCommitment(expected string) bool {
	return leaseToken.MatchString(l.token) && ownerModeValidDigestV3(expected) && subtle.ConstantTimeCompare([]byte(expected), []byte(ownerModeDigestV3([]byte(l.token)))) == 1
}
