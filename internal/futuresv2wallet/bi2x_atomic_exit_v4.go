package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"strings"
	"time"
)

// Distinct BI2X singleton exit. Stock V3 encoder/decoder stay byte-for-byte
// untouched. AtomicV3ExitLeg/clearing/partial math are pure shapes/math;
// the new version4 plan NEVER decodes through stock custody/protocol.
const BI2XAtomicExitDomainV1 = "BITDX_FUTURES_BI2X_ATOMIC_EXIT_V1/"
const bi2xExitMaxPlanV1 = 32768

type AtomicBI2XExitCoreV4 AtomicV3ExitPlan
type BI2XAtomicExitPlanV1 struct {
	Version       int                     `json:"version"`
	CustodyLane   string                  `json:"custodyLane"`
	Plan          AtomicBI2XExitCoreV4    `json:"plan"`
	Mark          *BI2XAtomicNativeMarkV1 `json:"mark"`
	MarkSHA256    string                  `json:"markSha256"`
	MarkSignature []byte                  `json:"markSignature"`
}

func encodeAtomicBI2XExitCoreV4(p AtomicBI2XExitCoreV4) ([]byte, error) {
	if p.Version != 4 || !atomicV3ExitID(p.ActionRef) || !atomicV3ExitID(p.EffectID) || !strings.HasPrefix(p.ActionRef, "exit-") || !strings.HasPrefix(p.EffectID, "exit-") ||
		!atomicV3ExitID(p.ReleaseRef) || p.ReleaseEpoch < 1 || p.Symbol != bi2xAtomicSymbol || !atomicV3ExitWriterID.MatchString(p.WriterID) || p.WriterGeneration < 1 ||
		!atomicV3ExitID(p.ApprovalRef) || !atomicV3ExitDigest(p.ApprovalSHA256) || !atomicV3ExitID(p.CheckpointRef) || p.SourceSequence < 1 || p.BookSequence < 1 ||
		!atomicV3ExitDigest(p.SourceSHA256) || !atomicV3ExitDigest(p.BookSHA256) || p.ObservedUnix < 1 || p.ExpiresUnix <= p.ObservedUnix || p.ExpiresUnix > 999999999999 || !atomicV3ExitValidLeg(p.First) || !ownerModeDigestsV3(p.ApprovalSHA256, p.SourceSHA256, p.BookSHA256, p.First.CustodySHA256, p.First.PolicySHA256) {
		return nil, ErrOwnerModeInvalidV3
	}
	switch p.Kind {
	case "CANCEL":
		if p.CloseQtyRaw != 0 || p.Second != nil || p.Clearing != nil || p.PriceRaw != 0 || p.MakerSide != "" || p.TradeID != "" || p.MatchEvidenceRef != "" || p.MatchEvidenceSHA256 != "" || p.First.LotID != "" || p.First.EntryNotionalRaw != 0 || p.First.InstructionRef != "" || p.First.LimitRaw != 0 {
			return nil, ErrOwnerModeInvalidV3
		}
	case "WHOLE_PAIRED_CLOSE", "PARTIAL_PAIRED_CLOSE":
		if p.Second == nil || p.Clearing == nil || !atomicV3ExitValidLeg(*p.Second) || p.First.Side != "LONG" || p.Second.Side != "SHORT" ||
			p.First.OwnerID == p.Second.OwnerID || p.First.OrderID == p.Second.OrderID || p.First.QtyRaw != p.Second.QtyRaw || !atomicV3ExitID(p.First.LotID) || !atomicV3ExitID(p.Second.LotID) || p.First.LotID == p.Second.LotID ||
			p.First.EntryNotionalRaw <= 0 || p.Second.EntryNotionalRaw <= 0 || !atomicV3ExitID(p.First.InstructionRef) || !atomicV3ExitID(p.Second.InstructionRef) || p.First.InstructionRef == p.Second.InstructionRef ||
			p.PriceRaw <= 0 || p.First.LimitRaw <= 0 || p.Second.LimitRaw <= 0 || p.First.LimitRaw > p.PriceRaw || p.Second.LimitRaw < p.PriceRaw || !atomicV3ExitID(p.TradeID) || !atomicV3ExitID(p.MatchEvidenceRef) || !ownerModeDigestsV3(p.MatchEvidenceSHA256, p.Second.CustodySHA256, p.Second.PolicySHA256) ||
			(p.MakerSide != "LONG" && p.MakerSide != "SHORT") || (p.MakerSide == "LONG" && p.First.LimitRaw != p.PriceRaw) || (p.MakerSide == "SHORT" && p.Second.LimitRaw != p.PriceRaw) {
			return nil, ErrOwnerModeInvalidV3
		}
		if p.Kind == "WHOLE_PAIRED_CLOSE" && p.CloseQtyRaw != 0 {
			return nil, ErrOwnerModeInvalidV3
		}
		if p.Kind == "PARTIAL_PAIRED_CLOSE" {
			if _, _, _, ok := atomicV3ExitAllocatedLegs(AtomicV3ExitPlan(p)); !ok {
				return nil, ErrOwnerModeInvalidV3
			}
		}
		c := p.Clearing
		if !atomicV3ExitID(c.OwnerID) || c.OwnerID == p.First.OwnerID || c.OwnerID == p.Second.OwnerID || !atomicV3ExitID(c.CustodyRef) || c.CustodyRef == p.First.CustodyRef || c.CustodyRef == p.Second.CustodyRef ||
			c.Version < 1 || c.Version == math.MaxInt64 || !ownerModeDigestsV3(c.CustodySHA256) || c.FundedRaw <= 0 || c.PrincipalRaw < 0 || c.PrincipalRaw > c.FundedRaw || c.SurplusRaw < 0 ||
			c.SurplusRaw > math.MaxInt64-c.PrincipalRaw || (c.SurplusRaw > 0 && c.PrincipalRaw != c.FundedRaw) {
			return nil, ErrOwnerModeInvalidV3
		}
	default:
		return nil, ErrOwnerModeInvalidV3
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > 16384 {
		return nil, ErrOwnerModeInvalidV3
	}
	return raw, nil
}

// Exact null mark shape for release-only cancellation. Close requires
// the existing protected reader's original mark, not direct exchange or
// actual fill-price substitution. Native independent match supplies price.
func (p BI2XAtomicExitPlanV1) ValidateEnvelope() error {
	if p.Version != 1 || p.CustodyLane != BI2XAtomicCustodyLaneV1 {
		return ErrOwnerModeInvalidV3
	}
	x := p.Plan
	if _, e := encodeAtomicBI2XExitCoreV4(x); e != nil {
		return e
	}
	if x.Kind == "CANCEL" {
		if p.Mark != nil || p.MarkSHA256 != "" || p.MarkSignature != nil {
			return ErrOwnerModeInvalidV3
		}
		return nil
	}
	if p.Mark == nil || len(p.MarkSignature) != ed25519.SignatureSize {
		return ErrOwnerModeInvalidV3
	}
	m := *p.Mark
	b, e := BI2XAtomicMarkSignBytesV1(m)
	if e != nil || p.MarkSHA256 != ownerModeDigestV3(b) || m.ReleaseRef != x.ReleaseRef || m.ReleaseEpoch != x.ReleaseEpoch ||
		m.WriterID != x.WriterID || m.WriterGeneration != x.WriterGeneration || m.CheckpointRef != x.CheckpointRef ||
		m.SourceSequence != x.SourceSequence || m.BookSequence != x.BookSequence || m.SourceHeadSHA256 != x.SourceSHA256 || m.BookHeadSHA256 != x.BookSHA256 ||
		x.ObservedUnix < m.ReadAtMillis/1000 || x.ExpiresUnix > m.ExpiresMillis/1000 {
		return ErrOwnerModeInvalidV3
	}
	return nil
}
func EncodeBI2XAtomicExitPlanV1(p BI2XAtomicExitPlanV1) ([]byte, error) {
	if e := p.ValidateEnvelope(); e != nil {
		return nil, e
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > bi2xExitMaxPlanV1 {
		return nil, ErrOwnerModeInvalidV3
	}
	return raw, nil
}
func DecodeBI2XAtomicExitPlanV1(raw []byte) (BI2XAtomicExitPlanV1, error) {
	var p BI2XAtomicExitPlanV1
	if !ownerModeDecodeV3(raw, &p, bi2xExitMaxPlanV1) || p.ValidateEnvelope() != nil {
		return BI2XAtomicExitPlanV1{}, ErrOwnerModeInvalidV3
	}
	return p, nil
}
func BI2XAtomicExitPlanDigestV1(p BI2XAtomicExitPlanV1) (string, error) {
	raw, e := EncodeBI2XAtomicExitPlanV1(p)
	if e != nil {
		return "", e
	}
	return ownerModeDigestV3(raw), nil
}

// Fresh trade only: actual sole protected standing reader observation
// + independently pinned mark signer, current clock. Cancellation never
// calls this function; historical replay verifies original mark separately.
func VerifyBI2XAtomicExitMarkV1(p BI2XAtomicExitPlanV1, o BI2XStandingObservationV1,
	signer, host, policy string, key ed25519.PublicKey, now time.Time) error {
	if p.ValidateEnvelope() != nil || p.Plan.Kind == "CANCEL" || p.Mark == nil || now.IsZero() ||
		len(key) != ed25519.PublicKeySize || bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) || !ownerModeIDsV3(signer, host) || !ownerModeValidDigestV3(policy) {
		return ErrOwnerModeInvalidV3
	}
	m := *p.Mark
	if m.MarkSignerRef != signer || m.HostRef != host || m.ReaderPolicySHA256 != policy ||
		m.HostRef != o.HostRef || m.ReleaseRef != o.ReleaseRef || m.ReaderPolicySHA256 != o.ReaderPolicySHA256 ||
		m.ReaderLeaseGeneration != o.ReaderLeaseGeneration || m.ReaderLeaseStartMillis != o.ReaderLeaseStartMillis || m.ReaderLeaseEndMillis != o.ReaderLeaseEndMillis ||
		m.PriceRaw != o.PriceRaw || m.OriginalTimestampMillis != o.SourceTimestampMillis || m.ReadAtMillis != o.ReadAtMillis || m.RawFrameSHA256 != o.RawFrameSHA256 ||
		m.ReadAtMillis > now.UnixMilli() || m.ExpiresMillis <= now.UnixMilli() || p.Plan.ExpiresUnix <= now.Unix() || p.Plan.ObservedUnix > now.Unix() {
		return ErrOwnerModeInvalidV3
	}
	b, e := BI2XAtomicMarkSignBytesV1(m)
	if e != nil || !ed25519.Verify(key, b, p.MarkSignature) {
		return ErrOwnerModeInvalidV3
	}
	return nil
}

// Native exact PostgreSQL JSONB text, direct version4 + custodyLane.
// No new wrapped substitute and no legacy V3 action bytes.
type BI2XAtomicExitReceiptV1 struct {
	Version            int                          `json:"version"`
	CustodyLane        string                       `json:"custodyLane"`
	Kind               string                       `json:"kind"`
	ActionRef          string                       `json:"actionRef"`
	EffectID           string                       `json:"effectId"`
	PlanSHA256         string                       `json:"planSha256"`
	Status             string                       `json:"status"`
	WriterGeneration   int64                        `json:"writerGeneration"`
	DecisionUnix       int64                        `json:"decisionUnix"`
	QtyRaw             int64                        `json:"qtyRaw"`
	CanceledOrderID    string                       `json:"canceledOrderId"`
	CanceledVersion    int64                        `json:"canceledVersion"`
	CancelHeldReleased int64                        `json:"cancelHeldReleased"`
	LongLotID          string                       `json:"longLotId"`
	ShortLotID         string                       `json:"shortLotId"`
	TradeID            string                       `json:"tradeId"`
	LongPnLRaw         int64                        `json:"longPnlRaw"`
	ShortPnLRaw        int64                        `json:"shortPnlRaw"`
	LongHeldReleased   int64                        `json:"longHeldReleased"`
	ShortHeldReleased  int64                        `json:"shortHeldReleased"`
	PoolPrincipalAfter int64                        `json:"poolPrincipalAfter"`
	PoolSurplusAfter   int64                        `json:"poolSurplusAfter"`
	PoolVersionAfter   int64                        `json:"poolVersionAfter"`
	ExecutionFeeRaw    int64                        `json:"executionFeeRaw"`
	Slice              *AtomicV3PartialSliceReceipt `json:"slice,omitempty"`
}

func decodeBI2XAtomicExitReceiptV1(raw, planBytes []byte, p AtomicBI2XExitCoreV4) (BI2XAtomicExitReceiptV1, error) {
	var r BI2XAtomicExitReceiptV1
	if len(raw) == 0 || len(raw) > 8192 {
		return r, ErrOwnerModeInvalidV3
	}
	expectedKeys := []string{"version", "custodyLane", "kind", "actionRef", "effectId", "planSha256", "status", "writerGeneration", "decisionUnix", "qtyRaw", "canceledOrderId", "canceledVersion", "cancelHeldReleased", "longLotId", "shortLotId", "tradeId", "longPnlRaw", "shortPnlRaw", "longHeldReleased", "shortHeldReleased", "poolPrincipalAfter", "poolSurplusAfter", "poolVersionAfter", "executionFeeRaw"}
	if p.Kind == "PARTIAL_PAIRED_CLOSE" {
		expectedKeys = append(expectedKeys, "slice")
	}
	if !ownerModeReadObjectV3(raw, &r, expectedKeys...) {
		return BI2XAtomicExitReceiptV1{}, ErrOwnerModeInvalidV3
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(new(any)) != io.EOF {
		return BI2XAtomicExitReceiptV1{}, ErrOwnerModeInvalidV3
	}
	var fields map[string]json.RawMessage
	count := 24
	if p.Kind == "PARTIAL_PAIRED_CLOSE" {
		count++
	}
	if json.Unmarshal(raw, &fields) != nil || len(fields) != count {
		return BI2XAtomicExitReceiptV1{}, ErrOwnerModeInvalidV3
	}
	// PostgreSQL JSONB source is unique-key data; explicitly match its complete
	// known roster including expected zero-valued fields.
	shape, _ := json.Marshal(BI2XAtomicExitReceiptV1{})
	var expected map[string]json.RawMessage
	_ = json.Unmarshal(shape, &expected)
	for k := range expected {
		if v, ok := fields[k]; !ok || bytes.Equal(v, []byte("null")) {
			return BI2XAtomicExitReceiptV1{}, ErrOwnerModeInvalidV3
		}
	}
	if p.Kind == "PARTIAL_PAIRED_CLOSE" {
		var exact struct {
			Long  json.RawMessage `json:"long"`
			Short json.RawMessage `json:"short"`
		}
		var outer map[string]json.RawMessage
		if !ownerModeReadObjectV3(fields["slice"], &exact, "long", "short") || r.Slice == nil || json.Unmarshal(fields["slice"], &outer) != nil || len(outer) != 2 {
			return BI2XAtomicExitReceiptV1{}, ErrOwnerModeInvalidV3
		}
		shape, _ := json.Marshal(AtomicV3PartialLegReceipt{})
		var wanted map[string]json.RawMessage
		_ = json.Unmarshal(shape, &wanted)
		for _, key := range []string{"long", "short"} {
			var got map[string]json.RawMessage
			var exactLeg AtomicV3PartialLegReceipt
			if !ownerModeReadObjectV3(outer[key], &exactLeg, "lotVersionBefore", "lotVersionAfter", "quantityBefore", "quantityClosed", "quantityAfter", "basisBefore", "basisReleased", "basisAfter", "riskBefore", "riskReleased", "riskAfter", "feeBefore", "feeReleased", "feeAfter") ||
				json.Unmarshal(outer[key], &got) != nil || len(got) != len(wanted) {
				return BI2XAtomicExitReceiptV1{}, ErrOwnerModeInvalidV3
			}
			for k := range wanted {
				if val, ok := got[k]; !ok || bytes.Equal(val, []byte("null")) {
					return BI2XAtomicExitReceiptV1{}, ErrOwnerModeInvalidV3
				}
			}
		}
	} else if _, ok := fields["slice"]; ok {
		return BI2XAtomicExitReceiptV1{}, ErrOwnerModeInvalidV3
	}
	qty := p.First.QtyRaw
	if p.Kind == "PARTIAL_PAIRED_CLOSE" {
		qty = p.CloseQtyRaw
	}
	h := sha256.Sum256(planBytes)
	if r.Version != 4 || r.CustodyLane != BI2XAtomicCustodyLaneV1 || r.Kind != p.Kind || r.ActionRef != p.ActionRef || r.EffectID != p.EffectID || r.PlanSHA256 != hex.EncodeToString(h[:]) || r.Status != "COMMITTED" ||
		r.WriterGeneration != p.WriterGeneration || r.DecisionUnix < p.ObservedUnix || r.DecisionUnix >= p.ExpiresUnix || r.QtyRaw != qty || r.ExecutionFeeRaw != 0 {
		return BI2XAtomicExitReceiptV1{}, ErrOwnerModeInvalidV3
	}
	if p.Kind == "CANCEL" {
		if r.CanceledOrderID != p.First.OrderID || r.CanceledVersion != p.First.Version+1 || r.CancelHeldReleased != p.First.RiskRaw+p.First.FeeRaw ||
			r.LongLotID != "" || r.ShortLotID != "" || r.TradeID != "" || r.LongPnLRaw != 0 || r.ShortPnLRaw != 0 || r.LongHeldReleased != 0 || r.ShortHeldReleased != 0 || r.PoolPrincipalAfter != 0 || r.PoolSurplusAfter != 0 || r.PoolVersionAfter != 0 {
			return BI2XAtomicExitReceiptV1{}, ErrOwnerModeInvalidV3
		}
	} else {
		a, b, slice, allocated := atomicV3ExitAllocatedLegs(AtomicV3ExitPlan(p))
		if !allocated || (slice == nil) != (r.Slice == nil) || (slice != nil && *slice != *r.Slice) {
			return BI2XAtomicExitReceiptV1{}, ErrOwnerModeInvalidV3
		}
		l, s, pr, su, ok := atomicV3WholeCloseMath(AtomicV3ExitPlan(p))
		if !ok || r.CanceledOrderID != "" || r.CanceledVersion != 0 || r.CancelHeldReleased != 0 || r.LongLotID != p.First.LotID || r.ShortLotID != p.Second.LotID || r.TradeID != p.TradeID ||
			r.LongPnLRaw != l || r.ShortPnLRaw != s || r.LongHeldReleased != a.RiskRaw+a.FeeRaw || r.ShortHeldReleased != b.RiskRaw+b.FeeRaw ||
			r.PoolPrincipalAfter != pr || r.PoolSurplusAfter != su || r.PoolVersionAfter != p.Clearing.Version+1 {
			return BI2XAtomicExitReceiptV1{}, ErrOwnerModeInvalidV3
		}
	}
	return r, nil
}

func DecodeBI2XAtomicExitReceiptV1(raw, planRaw []byte) (BI2XAtomicExitReceiptV1, error) {
	p, e := DecodeBI2XAtomicExitPlanV1(planRaw)
	if e != nil {
		return BI2XAtomicExitReceiptV1{}, e
	}
	return decodeBI2XAtomicExitReceiptV1(raw, planRaw, p.Plan)
}
