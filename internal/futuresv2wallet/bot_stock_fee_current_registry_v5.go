package futuresv2wallet

import (
	"bytes"
	"math"
	"math/big"
	"strconv"
)

const stockFeeBotCurrentRegistryKindV5 = "STOCK_FEE_V5_BOT_REGISTRY_CURRENT_ORIGINAL"

// Exact C protected current-original port. Its raw output alone does not
// grant or dispatch an order. There is no writer token in this envelope.
type stockFeeBotCurrentRegistryOriginalV5 struct {
	Version                   int    `json:"version"`
	Kind                      string `json:"kind"`
	Lane                      string `json:"lane"`
	CustodyLane               string `json:"custodyLane"`
	RootSHA256                string `json:"rootSha256"`
	RegistryReaderApprovalRef string `json:"registryReaderApprovalRef"`
	RegistrySnapshotOriginal  []byte `json:"registrySnapshotOriginal"`
	RegistryReadProof         []byte `json:"registryReadProof"`
	RegistryReadSignature     []byte `json:"registryReadSignature"`
}

type StockFeeBotCurrentRegistryPinsV5 struct {
	Scope      StockFeeBotOpenScopeV5
	Enrollment StockFeeBotEnrollmentPinsV5
	Registry   StockFeeBotOriginalRegistryPinsV5
}

type VerifiedStockFeeBotCurrentRegistryV5 struct {
	parsed   stockFeeBotCurrentRegistryOriginalV5
	claimed  StockFeeBotOpenBytesV5
	expires  int64
	claimSHA string
}

func (v VerifiedStockFeeBotCurrentRegistryV5) OriginalCommitments() (read, signature, snapshot []byte, commitments StockFeeBotOpenBytesV5, validUntil int64, claimSHA string, ok bool) {
	if !ownerModeDigestsV3(v.claimSHA) || !v.claimed.valid() || v.expires <= 0 {
		return nil, nil, nil, StockFeeBotOpenBytesV5{}, 0, "", false
	}
	return bytes.Clone(v.parsed.RegistryReadProof), bytes.Clone(v.parsed.RegistryReadSignature), bytes.Clone(v.parsed.RegistrySnapshotOriginal), v.claimed, v.expires, v.claimSHA, true
}

// VerifyStockFeeBotCurrentRegistryOriginalV5 replays exact native C
// durable original rows under independent pins at the current candidate
// time. Native still needs its own same-XID physical proof and authorizer.
func VerifyStockFeeBotCurrentRegistryOriginalV5(p StockFeeBotCurrentRegistryPinsV5, raw, dispatchOriginal []byte, now int64) (VerifiedStockFeeBotCurrentRegistryV5, error) {
	fail := func() (VerifiedStockFeeBotCurrentRegistryV5, error) {
		return VerifiedStockFeeBotCurrentRegistryV5{}, ErrOwnerModeInvalidV3
	}
	if !p.Scope.valid() || len(raw) == 0 || len(raw) > 20<<20 || len(dispatchOriginal) == 0 || len(dispatchOriginal) > 2<<20 ||
		now < 1 || now >= p.Scope.RegistryReadExpiresUnix {
		return fail()
	}
	raw, dispatchOriginal = bytes.Clone(raw), bytes.Clone(dispatchOriginal)
	var v stockFeeBotCurrentRegistryOriginalV5
	if !ownerModeReadObjectV3(raw, &v, "version", "kind", "lane", "custodyLane", "rootSha256", "registryReaderApprovalRef", "registrySnapshotOriginal", "registryReadProof", "registryReadSignature") ||
		v.Version != 1 || v.Kind != stockFeeBotCurrentRegistryKindV5 || v.Lane != OwnerFeeLaneV1 || v.CustodyLane != "STOCK_NINE" ||
		v.RootSHA256 != p.Scope.Root.RootSHA256 || v.RegistryReaderApprovalRef != p.Scope.RegistryReaderApprovalRef ||
		ownerModeDigestV3(v.RegistrySnapshotOriginal) != p.Scope.RegistrySnapshotSHA256 ||
		ownerModeDigestV3(append(bytes.Clone(v.RegistryReadProof), v.RegistryReadSignature...)) != p.Scope.RegistryReadProofSHA256 {
		return fail()
	}
	en := p.Enrollment
	principals := append([]OwnerFeeSignerPinV1{en.Enrollment, en.Grant, en.Binding, en.RegistryReader, en.Owner, en.Policy, en.CurrentRecipient, en.Checkpoint, en.Publication}, en.Makers...)
	refs, keys := map[string]bool{}, map[string]bool{}
	for _, x := range principals {
		refs[x.Ref] = true
		keys[ownerModeDigestV3(x.Key)] = true
	}
	for _, x := range p.Registry.signers() {
		d := ownerModeDigestV3(x.Key)
		if !feeSignerPinGoodV1(x) || x.Ref == p.Scope.Head.WriterID || x.Ref == p.Scope.WorkerID || x.Ref == StockFeeBotNativeExecutorRoleV5 ||
			x.Ref == StockFeeBotOriginalReaderRoleV5 || x.Ref == StockFeeBotPublicationRoleV5 || refs[x.Ref] || keys[d] {
			return fail()
		}
		refs[x.Ref] = true
		keys[d] = true
	}
	var q AtomicFeeV5CurrentOpenRequest
	if !ownerModeDecodeV3(dispatchOriginal, &q, 2<<20) || q.Symbol != p.Scope.Root.Symbol {
		return fail()
	}
	f, err := decodeOwnerFeePlanRecipientModeV1(q.Plan, true)
	if err != nil {
		return fail()
	}
	i, err := DecodeOwnerModePlanV3(f.InnerPlan)
	if err != nil || i.Intent.OrderType != "MARKET" || i.Intent.TimeInForce != "IOC" || i.Intent.MarginMode != "ISOLATED" ||
		i.Intent.PostOnly || i.Intent.ReduceOnly || i.Intent.OrderID != p.Scope.OrderID || i.Intent.ClientID != p.Scope.ClientID ||
		i.Intent.OwnerID != p.Scope.Root.OwnerID || i.Intent.Symbol != p.Scope.Root.Symbol || i.Intent.ReleaseRef != p.Scope.Root.ReleaseRef ||
		i.Intent.ReleaseEpoch != p.Scope.Root.ReleaseEpoch || i.ExpiresUnix <= now || i.ObservedUnix > now {
		return fail()
	}
	var rows []stockFeeBotRegistryRecordV5
	var read stockFeeBotRegistryReadV5
	if !ownerModeDecodeV3(v.RegistrySnapshotOriginal, &rows, 14<<20) || len(rows) < 5 ||
		!ownerModeDecodeV3(v.RegistryReadProof, &read, 16384) || !ownerModeDigestsV3(read.DurableChildClaimSHA256) {
		return fail()
	}
	if _, err = VerifyStockFeeBotEnrollmentOriginalV5(en, p.Scope, i.Intent.QtyRaw, rows[0].Raw, rows[0].Signature, now); err != nil {
		return fail()
	}
	original := StockFeeBotOriginalReadV5{Scope: p.Scope, DispatchOriginal: dispatchOriginal, RegistrySnapshotOriginal: v.RegistrySnapshotOriginal,
		RegistryReadOriginal: v.RegistryReadProof, RegistryReadSignature: v.RegistryReadSignature,
		LaneEnrollmentOriginal: rows[0].Raw, LaneEnrollmentSignature: rows[0].Signature}
	d := StockFeeBotOriginalDigestsV5{LaneEnrollmentSHA256: p.Scope.LaneEnrollmentSHA256, RegistryReadProofSHA256: p.Scope.RegistryReadProofSHA256,
		RegistrySnapshotSHA256: p.Scope.RegistrySnapshotSHA256, DurableChildClaimSHA256: read.DurableChildClaimSHA256, DecisionUnix: now}
	if !stockFeeBotMatchRegistryReadV5(original, q, f, en.RegistryReader, p.Registry, d) {
		return fail()
	}
	return VerifiedStockFeeBotCurrentRegistryV5{v, read.Bytes, read.ExpiresUnix, read.DurableChildClaimSHA256}, nil
}

// MatchStockFeeBotNativeOpenTerminalV5 is an exact current native response
// check; it neither commits a transaction nor creates the independently
// verified historical terminal. Only the private native caller may return
// a successful current result, after its controlled transaction commits.
func MatchStockFeeBotNativeOpenTerminalV5(raw []byte, original StockFeeBotOpenBindingEvidenceV5,
	verifiedPlan OwnerFeePlanV1, preDispatch, now int64) (StockFeeBotPositiveTerminalV5, error) {
	fail := func() (StockFeeBotPositiveTerminalV5, error) {
		return StockFeeBotPositiveTerminalV5{}, ErrOwnerModeInvalidV3
	}
	t, ok := stockFeeBotPositiveTerminalShapeV5(raw)
	g, b, gs, bs, admitted := original.Manifest()
	i, err := DecodeOwnerModePlanV3(verifiedPlan.InnerPlan)
	outer, outerErr := EncodeOwnerFeeCurrentRecipientPlanProposalV1(verifiedPlan)
	if !ok || !admitted || err != nil || outerErr != nil || ownerModeDigestV3(outer) != g.Bytes.OuterPlanSHA256 ||
		verifiedPlan.InnerPlanSHA256 != g.Bytes.InnerPlanSHA256 || t.Scope != g.Scope || b.Scope != g.Scope ||
		t.PlanRef != i.PlanRef || t.GrantEvidenceSHA256 != gs || t.BindingEvidenceSHA256 != bs || t.CurrentRecipientSHA256 != g.Bytes.RecipientProofSHA256 ||
		t.RequestedRaw != i.Intent.QtyRaw || t.FilledRaw != i.MatchableQtyRaw || t.CanceledRaw != i.Intent.QtyRaw-i.MatchableQtyRaw ||
		t.PreDispatch != preDispatch || t.DispatchNo-1 != preDispatch || t.DecisionUnix < b.IssuedUnix || t.DecisionUnix > now || t.ExpiresUnix <= now ||
		t.ExpiresUnix > min(g.ExpiresUnix, b.ExpiresUnix, g.Scope.RegistryReadExpiresUnix) || t.PreSourceSHA256 != g.Scope.Head.SourceSHA256 || t.PreBookSHA256 != g.Scope.Head.BookSHA256 ||
		len(t.ChildLots) != len(i.Fills) || len(i.Fills) != len(verifiedPlan.Fills) || len(i.Fills) == 0 {
		return fail()
	}
	before := []*big.Int{new(big.Int), new(big.Int), new(big.Int), new(big.Int), new(big.Int), new(big.Int)}
	for n, f := range verifiedPlan.Fills {
		match, l := i.Fills[n], t.ChildLots[n]
		notional := f.TakerAllocation.NotionalRaw
		risk, _, held := feePositionHoldV1(notional, i.Intent.Leverage, 0)
		// The signed intent fixes leverage, not the separately stored
		// position-reserve rate. The actual native policy enforces its
		// configured rate; independently enforce its absolute valid bound
		// (<=100%) and signed-int64 combined hold here without guessing it.
		if !held || l.RiskRaw != risk || l.FeeRaw < 0 || l.FeeRaw > min(notional, math.MaxInt64-risk) ||
			f.EffectID != match.Effect.EffectID || l.EffectID != f.EffectID || l.OrderID != g.Scope.OrderID ||
			l.OwnerID != i.Intent.OwnerID || l.Side != i.Intent.Side || l.QtyRaw != match.QtyRaw || l.EntryPriceRaw != match.PriceRaw ||
			l.LotID != match.TradeID+":"+l.Side || l.EntryNotionalRaw != strconv.FormatInt(f.TakerAllocation.NotionalRaw, 10) {
			return fail()
		}
		for j, x := range []int64{f.MakerAllocation.FeeRaw, f.MakerAllocation.ReferralRaw, f.MakerAllocation.TreasuryRaw} {
			before[j].Add(before[j], big.NewInt(x))
		}
		for j, x := range []int64{f.TakerAllocation.FeeRaw, f.TakerAllocation.ReferralRaw, f.TakerAllocation.TreasuryRaw} {
			before[j].Add(before[j], big.NewInt(x))
			before[j+3].Add(before[j+3], big.NewInt(x))
		}
	}
	for n, s := range []string{t.PaidFeeRaw, t.ReferralPaidRaw, t.TreasuryPaidRaw, t.ChildPaidFeeRaw, t.ChildReferralPaidRaw, t.ChildTreasuryPaidRaw} {
		if before[n].String() != s {
			return fail()
		}
	}
	return t, nil
}
