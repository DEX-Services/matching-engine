package futuresv2wallet

import "crypto/subtle"

// The historical release-only capability is distinct from trading leases;
// it never supplies a current trading order admission, role or epoch.
type HistoricalReleaseLeaseV1 struct {
	lane, release, symbol, authority, writer, token string
	epoch, generation                               int64
}

func (HistoricalReleaseLeaseV1) String() string               { return "private historical release-only lease" }
func (l HistoricalReleaseLeaseV1) GoString() string           { return l.String() }
func (HistoricalReleaseLeaseV1) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }
func NewHistoricalReleaseLeaseV1(lane, release, symbol, authority, writer string, epoch, generation int64, token string) (HistoricalReleaseLeaseV1, error) {
	good := false
	switch lane {
	case NativeStockPlanLaneV1, OwnerFeeLaneV1:
		good = ownerModeStockV3(symbol)
	case BI2XAtomicCustodyLaneV1:
		good = symbol == bi2xAtomicSymbol
	}
	if !good || !ownerModeIDsV3(release, authority) || !writerID.MatchString(writer) || epoch < 1 || generation < 1 || !leaseToken.MatchString(token) {
		return HistoricalReleaseLeaseV1{}, ErrAuthority
	}
	return HistoricalReleaseLeaseV1{lane, release, symbol, authority, writer, token, epoch, generation}, nil
}
func (l HistoricalReleaseLeaseV1) Matches(lane, release, symbol, authority, writer string, epoch, generation int64) bool {
	return l.lane == lane && l.release == release && l.symbol == symbol && l.authority == authority && l.writer == writer && l.epoch == epoch && l.generation == generation && epoch > 0 && generation > 0 && leaseToken.MatchString(l.token)
}
func (l HistoricalReleaseLeaseV1) MatchesCommitment(expected string) bool {
	return leaseToken.MatchString(l.token) && ownerModeValidDigestV3(expected) && subtle.ConstantTimeCompare([]byte(expected), []byte(ownerModeDigestV3([]byte(l.token)))) == 1
}
