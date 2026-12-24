package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"time"
)

const (
	BI2XAtomicEnvelopeVersionV1  = 1
	BI2XAtomicMarkDomainV1       = "BITDX_FUTURES_BI2X_ATOMIC_NATIVE_MARK_V1\n"
	BI2XAtomicOwnerDomainV1      = "BITDX_FUTURES_BI2X_ATOMIC_OWNER_PLAN_V1\n"
	BI2XAtomicPolicyDomainV1     = "BITDX_FUTURES_BI2X_ATOMIC_POLICY_PLAN_V1\n"
	BI2XAtomicMakerDomainV1      = "BITDX_FUTURES_BI2X_ATOMIC_MAKER_PLAN_V1\n"
	BI2XAtomicCheckpointDomainV1 = "BITDX_FUTURES_BI2X_ATOMIC_CHECKPOINT_V1\n"
	BI2XAtomicMarkAgeMillis      = int64(4000)
)

// Actual protected standing-reader proof fields. Internal typed output,
// not a public DTO/log or authority decision.
type BI2XStandingObservationV1 struct {
	HostRef                string
	ReleaseRef             string
	ReaderPolicySHA256     string
	ReaderLeaseGeneration  uint64
	ReaderLeaseStartMillis int64
	ReaderLeaseEndMillis   int64
	PriceRaw               int64
	SourceTimestampMillis  int64
	ReadAtMillis           int64
	RawFrameSHA256         string
}
type BI2XAtomicNativeMarkV1 struct {
	Version                 int    `json:"version"`
	CustodyLane             string `json:"custodyLane"`
	Symbol                  string `json:"symbol"`
	Asset                   string `json:"asset"`
	Quote                   string `json:"quote"`
	RedisKey                string `json:"redisKey"`
	Source                  string `json:"source"`
	HostRef                 string `json:"hostRef"`
	ReleaseRef              string `json:"releaseRef"`
	ReleaseEpoch            int64  `json:"releaseEpoch"`
	WriterID                string `json:"writerId"`
	WriterGeneration        int64  `json:"writerGeneration"`
	CheckpointRef           string `json:"checkpointRef"`
	SourceSequence          int64  `json:"sourceSequence"`
	BookSequence            int64  `json:"bookSequence"`
	SourceHeadSHA256        string `json:"sourceHeadSha256"`
	BookHeadSHA256          string `json:"bookHeadSha256"`
	PriceRaw                int64  `json:"priceRaw"`
	OriginalTimestampMillis int64  `json:"originalTimestampMillis"`
	ReadAtMillis            int64  `json:"readAtMillis"`
	ExpiresMillis           int64  `json:"expiresMillis"`
	RawFrameSHA256          string `json:"rawFrameSha256"`
	ReaderPolicySHA256      string `json:"readerPolicySha256"`
	ReaderLeaseGeneration   uint64 `json:"readerLeaseGeneration"`
	ReaderLeaseStartMillis  int64  `json:"readerLeaseStartMillis"`
	ReaderLeaseEndMillis    int64  `json:"readerLeaseEndMillis"`
	MarkSignerRef           string `json:"markSignerRef"`
}
type BI2XAtomicPlanV1 struct {
	Version       int                    `json:"version"`
	CustodyLane   string                 `json:"custodyLane"`
	Plan          OwnerModePlanV3        `json:"plan"`
	Mark          BI2XAtomicNativeMarkV1 `json:"mark"`
	MarkSHA256    string                 `json:"markSha256"`
	MarkSignature []byte                 `json:"markSignature"`
}
type BI2XAtomicOutcomeV1 struct {
	Version     int                `json:"version"`
	CustodyLane string             `json:"custodyLane"`
	Outcome     OwnerModeOutcomeV3 `json:"outcome"`
}

func bi2xMillisV1(t int64) bool {
	return t >= 1000000000000 && t <= 9999999999999
}
func (m BI2XAtomicNativeMarkV1) validateEnvelope() error {
	if m.Version != BI2XAtomicEnvelopeVersionV1 ||
		m.CustodyLane != BI2XAtomicCustodyLaneV1 || m.Symbol != bi2xAtomicSymbol ||
		m.Asset != "BI2X" || m.Quote != "BI2XUSD" ||
		m.RedisKey != "v2mark:BI2X" || m.Source != "bitdxfeed:BI2X" ||
		!ownerModeIDsV3(m.HostRef, m.ReleaseRef, m.WriterID, m.CheckpointRef, m.MarkSignerRef) ||
		!ownerModeDigestsV3(m.SourceHeadSHA256, m.BookHeadSHA256, m.RawFrameSHA256, m.ReaderPolicySHA256) ||
		m.ReleaseEpoch < 1 || m.WriterGeneration < 1 || m.SourceSequence < 1 ||
		m.BookSequence < 1 || m.ReaderLeaseGeneration == 0 || m.PriceRaw <= 0 ||
		!bi2xMillisV1(m.OriginalTimestampMillis) || !bi2xMillisV1(m.ReadAtMillis) ||
		!bi2xMillisV1(m.ExpiresMillis) || !bi2xMillisV1(m.ReaderLeaseStartMillis) ||
		!bi2xMillisV1(m.ReaderLeaseEndMillis) ||
		m.ReadAtMillis < m.OriginalTimestampMillis ||
		m.ReadAtMillis < m.ReaderLeaseStartMillis || m.ReadAtMillis >= m.ReaderLeaseEndMillis ||
		m.ReaderLeaseEndMillis-m.ReaderLeaseStartMillis > 15*60*1000 ||
		m.ExpiresMillis <= m.ReadAtMillis ||
		m.ExpiresMillis > m.ReaderLeaseEndMillis ||
		m.ExpiresMillis-m.OriginalTimestampMillis > BI2XAtomicMarkAgeMillis {
		return ErrOwnerModeInvalidV3
	}
	return nil
}
func BI2XAtomicMarkSignBytesV1(m BI2XAtomicNativeMarkV1) ([]byte, error) {
	if err := m.validateEnvelope(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(m)
	if err != nil || len(raw) > 8192 {
		return nil, ErrOwnerModeInvalidV3
	}
	return append([]byte(BI2XAtomicMarkDomainV1), raw...), nil
}
func (p BI2XAtomicPlanV1) ValidateEnvelope() error {
	if p.Version != BI2XAtomicEnvelopeVersionV1 || p.CustodyLane != BI2XAtomicCustodyLaneV1 ||
		p.Plan.validateEnvelopeInScopeV3(ownerModeBI2XScopeV1) != nil ||
		len(p.MarkSignature) != ed25519.SignatureSize {
		return ErrOwnerModeInvalidV3
	}
	m, x := p.Mark, p.Plan
	b, err := BI2XAtomicMarkSignBytesV1(m)
	if err != nil || p.MarkSHA256 != ownerModeDigestV3(b) ||
		m.ReleaseRef != x.Intent.ReleaseRef || m.ReleaseEpoch != x.Intent.ReleaseEpoch ||
		m.WriterID != x.WriterID || m.WriterGeneration != x.WriterGeneration ||
		m.CheckpointRef != x.CheckpointRef || m.SourceSequence != x.CheckpointSequence ||
		m.BookSequence != x.BookSequence || m.SourceHeadSHA256 != x.SourceHeadSHA256 ||
		m.BookHeadSHA256 != x.BookHeadSHA256 ||
		x.ObservedUnix < m.ReadAtMillis/1000 ||
		x.ExpiresUnix <= 0 || x.ExpiresUnix > m.ExpiresMillis/1000 {
		return ErrOwnerModeInvalidV3
	}
	return nil
}

// Explicit singleton intent digest. Public stock V3 encoder remains strict.
func BI2XAtomicIntentDigestV1(i OwnerModeIntentV3) (string, error) {
	return ownerModeIntentDigestInScopeV3(i, ownerModeBI2XScopeV1)
}
func EncodeBI2XAtomicPlanV1(p BI2XAtomicPlanV1) ([]byte, error) {
	if err := p.ValidateEnvelope(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(p)
	if err != nil || len(raw) > ownerModeMaxPlanBytesV3 {
		return nil, ErrOwnerModeInvalidV3
	}
	return raw, nil
}
func DecodeBI2XAtomicPlanV1(raw []byte) (BI2XAtomicPlanV1, error) {
	var p BI2XAtomicPlanV1
	if !ownerModeDecodeV3(raw, &p, ownerModeMaxPlanBytesV3) || p.ValidateEnvelope() != nil {
		return BI2XAtomicPlanV1{}, ErrOwnerModeInvalidV3
	}
	return p, nil
}
func BI2XAtomicPlanDigestV1(p BI2XAtomicPlanV1) (string, error) {
	b, err := EncodeBI2XAtomicPlanV1(p)
	if err != nil {
		return "", err
	}
	return ownerModeDigestV3(b), nil
}

// Only a protected caller with independently provisioned expectedMarkRef,
// expectedHost, expectedReaderPolicy and markKey can use this. Observation
// must originate from the actual pinned standing reader core, not a caller
// field, a log, generic exchange price or test fixture. A true result is
// mark correlation only, not authority, policy or wallet permission.
func VerifyBI2XAtomicMarkV1(p BI2XAtomicPlanV1, observation BI2XStandingObservationV1,
	expectedMarkRef, expectedHost, expectedReaderPolicy string, markKey ed25519.PublicKey, now time.Time) error {
	if p.ValidateEnvelope() != nil || now.IsZero() || len(markKey) != ed25519.PublicKeySize || bytes.Equal(markKey, make([]byte, ed25519.PublicKeySize)) ||
		!ownerModeIDsV3(expectedMarkRef, expectedHost) || !ownerModeValidDigestV3(expectedReaderPolicy) {
		return ErrOwnerModeInvalidV3
	}
	m := p.Mark
	if m.MarkSignerRef != expectedMarkRef || m.HostRef != expectedHost || m.ReaderPolicySHA256 != expectedReaderPolicy ||
		m.HostRef != observation.HostRef || m.ReleaseRef != observation.ReleaseRef ||
		m.ReaderPolicySHA256 != observation.ReaderPolicySHA256 || m.ReaderLeaseGeneration != observation.ReaderLeaseGeneration ||
		m.ReaderLeaseStartMillis != observation.ReaderLeaseStartMillis || m.ReaderLeaseEndMillis != observation.ReaderLeaseEndMillis ||
		m.PriceRaw != observation.PriceRaw || m.OriginalTimestampMillis != observation.SourceTimestampMillis ||
		m.ReadAtMillis != observation.ReadAtMillis || m.RawFrameSHA256 != observation.RawFrameSHA256 ||
		m.ReadAtMillis > now.UnixMilli() || m.ExpiresMillis <= now.UnixMilli() ||
		p.Plan.ExpiresUnix <= now.Unix() || p.Plan.ObservedUnix > now.Unix() {
		return ErrOwnerModeInvalidV3
	}
	b, err := BI2XAtomicMarkSignBytesV1(m)
	if err != nil || !ed25519.Verify(markKey, b, p.MarkSignature) {
		return ErrOwnerModeInvalidV3
	}
	return nil
}

func EncodeBI2XAtomicOutcomeV1(o BI2XAtomicOutcomeV1, p BI2XAtomicPlanV1) ([]byte, error) {
	d, err := BI2XAtomicPlanDigestV1(p)
	if err != nil || o.Version != BI2XAtomicEnvelopeVersionV1 || o.CustodyLane != BI2XAtomicCustodyLaneV1 ||
		o.Outcome.validateEnvelopeInScopeV3(p.Plan, d, ownerModeBI2XScopeV1) != nil {
		return nil, ErrOwnerModeInvalidV3
	}
	raw, err := json.Marshal(o)
	if err != nil || len(raw) > ownerModeMaxOutcomeBytesV3 {
		return nil, ErrOwnerModeInvalidV3
	}
	return raw, nil
}
func DecodeBI2XAtomicOutcomeV1(raw []byte, p BI2XAtomicPlanV1) (BI2XAtomicOutcomeV1, error) {
	var o BI2XAtomicOutcomeV1
	if !ownerModeDecodeV3(raw, &o, ownerModeMaxOutcomeBytesV3) {
		return BI2XAtomicOutcomeV1{}, ErrOwnerModeInvalidV3
	}
	if _, err := EncodeBI2XAtomicOutcomeV1(o, p); err != nil {
		return BI2XAtomicOutcomeV1{}, err
	}
	return o, nil
}
