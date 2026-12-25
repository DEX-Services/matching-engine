package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"math"
	"strconv"
)

const BI2XFeeNativePrestateMaxV8 = 7 << 20

// Exact separate V8 current read producer ABI agreed with the native role.
// Raw observations are not authority: the complete native image is checked
// against a separately independently pinned and signed current checkpoint.
type BI2XFeeNativePrestateReadV8 struct {
	Version          int    `json:"version"`
	Lane             string `json:"lane"`
	CustodyLane      string `json:"custodyLane"`
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	Symbol           string `json:"symbol"`
	WriterID         string `json:"writerId"`
	WriterGeneration int64  `json:"writerGeneration"`
	SourceSequence   int64  `json:"sourceSequence"`
	BookSequence     int64  `json:"bookSequence"`
	SourceSHA256     string `json:"sourceSha256"`
	BookSHA256       string `json:"bookSha256"`
	SourceBytes      []byte `json:"sourceBytes"`
	BookBytes        []byte `json:"bookBytes"`
}

// The head names Current* are the independently expected CURRENT PRE-state
// here, not a historical outcome or a repinned prior mirror. A distinct
// eventual recovery role is fixed by the same independent configuration.
type BI2XFeeFreshPinV8 struct {
	Head                  OwnerModeRecoveryPinV3
	NativePins            BI2XFeeNativePinsV8
	Kind, OuterPlanSHA256 string
}
type BI2XFeeFreshAuthorityV8 struct {
	pin   BI2XFeeFreshPinV8
	valid bool
}

// Snapshot exact protected pins; no signer, policy, writer lease or role is
// generated. The actual authorization and SQL membership remain external.
// Reuses only the existing bounded pin/role-ownership helper; the fresh
// verification clock below is real, not a recovered historical admission.
func NewBI2XFeeFreshAuthorityV8(p BI2XFeeFreshPinV8, nowMillis int64) (BI2XFeeFreshAuthorityV8, error) {
	var z BI2XFeeFreshAuthorityV8
	q, ok := ownBI2XFeeRecoveryPinsV8(BI2XFeeRecoveryPinV8{Current: p.Head, CurrentCheckpointSigner: p.NativePins.Checkpoint, OriginalPins: p.NativePins, OriginalLeaseSHA256: p.Head.LeaseSHA256, OriginalAuthenticationMillis: nowMillis, OuterPlanSHA256: p.OuterPlanSHA256, Kind: p.Kind})
	if !ok || nowMillis/1000 >= q.Current.ExpiresUnix || q.Current.ExpiresUnix > 999999999999 || !feeSignerPinGoodV1(q.OriginalPins.Policy) || len(q.OriginalPins.Owners) == 0 || (q.Kind != "CANCEL" && (!feeSignerPinGoodV1(q.OriginalPins.Mark) || !feeSignerPinGoodV1(q.OriginalPins.ReaderIssuer) || !feeSignerPinGoodV1(q.OriginalPins.Recipients) || !ownerModeIDsV3(q.OriginalPins.HostRef) || !ownerModeDigestsV3(q.OriginalPins.ReaderPolicySHA256))) || (q.Kind == "CLOSE" && (!feeSignerPinGoodV1(q.OriginalPins.Match) || len(q.OriginalPins.Clearing) == 0)) {
		return z, ErrOwnerModeInvalidV3
	}
	return BI2XFeeFreshAuthorityV8{BI2XFeeFreshPinV8{Head: q.Current, NativePins: q.OriginalPins, Kind: q.Kind, OuterPlanSHA256: q.OuterPlanSHA256}, true}, nil
}
func (a BI2XFeeFreshAuthorityV8) Matches(release, symbol, writer, checkpoint string, releaseEpoch, generation int64, leaseSHA, kind string) bool {
	p := a.pin.Head
	return a.valid && p.ReleaseRef == release && p.Symbol == symbol && p.WriterID == writer && p.CurrentCheckpointRef == checkpoint && p.ReleaseEpoch == releaseEpoch && p.WriterGeneration == generation && p.LeaseSHA256 == leaseSHA && a.pin.Kind == kind
}
func (a BI2XFeeFreshAuthorityV8) MatchesMarkPin(host, release, readerPolicy, signer string, key ed25519.PublicKey) bool {
	p := a.pin.NativePins
	return a.valid && a.pin.Kind != "CANCEL" && p.HostRef == host && a.pin.Head.ReleaseRef == release && p.ReaderPolicySHA256 == readerPolicy && p.Mark.Ref == signer && len(key) == 32 && bytes.Equal(p.Mark.Key, key)
}

// Independently approved final exact V8 outer bytes and all original proof
// inputs, carried as immutable source evidence. The backend must independently
// verify them under actual configured roles and approved native intake.
type BI2XFeeFreshPlanV8 struct {
	authority                BI2XFeeFreshAuthorityV8
	raw                      []byte
	proof                    BI2XFeeNativeProofV8
	transcript               []byte
	checkpoint               BI2XFeeCheckpointV8
	authMillis, expiryMillis int64
	valid                    bool
}

func VerifyBI2XFeeFreshPlanV8(a BI2XFeeFreshAuthorityV8, raw []byte, proof BI2XFeeNativeProofV8, nowMillis int64) (BI2XFeeFreshPlanV8, error) {
	var z BI2XFeeFreshPlanV8
	fail := ErrOwnerModeInvalidV3
	if !a.valid || !bi2xMillisV1(nowMillis) || len(raw) == 0 || len(raw) > feeMaxPlanBytesV1 || nowMillis/1000 >= a.pin.Head.ExpiresUnix {
		return z, fail
	}
	raw = bytes.Clone(raw)
	proof, ok := ownBI2XFeeRecoveryOriginalV8(proof, a.pin.Kind)
	if !ok || ownerModeDigestV3(raw) != a.pin.OuterPlanSHA256 {
		return z, fail
	}
	c, _, ok := bi2xFeeRecoveryPlanContextV8(raw, a.pin.Kind)
	h := a.pin.Head
	if !ok || c.release != h.ReleaseRef || c.epoch != h.ReleaseEpoch || c.symbol != h.Symbol || c.writer != h.WriterID || c.generation != h.WriterGeneration || c.checkpoint != h.CurrentCheckpointRef || c.sourceSeq != h.CurrentSourceSequence || c.bookSeq != h.CurrentBookSequence || c.sourceHash != h.CurrentSourceSHA256 || c.bookHash != h.CurrentBookSHA256 || c.expires > h.ExpiresUnix {
		return z, fail
	}
	transcript, e := VerifyBI2XFeeNativeProofV8(raw, proof, a.pin.NativePins, h.LeaseSHA256, a.pin.Kind, nowMillis)
	if e != nil {
		return z, e
	}
	var cp BI2XFeeCheckpointV8
	if !ownerModeDecodeV3(proof.CheckpointBytes, &cp, 8192) || cp.ExpiresUnix > h.ExpiresUnix {
		return z, fail
	}
	expiry := min(c.expires, h.ExpiresUnix, cp.ExpiresUnix) * 1000
	if a.pin.Kind != "CANCEL" {
		var recipient BI2XFeeCurrentRecipientProofV1
		if !ownerModeDecodeV3(proof.RecipientBytes, &recipient, ownerFeeCurrentRecipientMaxV1) || recipient.ObservedUnix < c.observed || recipient.ExpiresUnix > c.expires {
			return z, fail
		}
		expiry = min(expiry, recipient.ExpiresUnix*1000)
		if a.pin.Kind == "OPEN" {
			outer, e := DecodeBI2XFeeOpeningPlanV1(raw)
			if e != nil {
				return z, fail
			}
			marked, e := DecodeBI2XAtomicPlanV1(outer.InnerPlan)
			if e != nil {
				return z, fail
			}
			expiry = min(expiry, marked.Mark.ExpiresMillis)
		} else {
			outer, e := DecodeBI2XFeeExitPlanV1(raw)
			if e != nil {
				return z, fail
			}
			marked, e := DecodeBI2XAtomicExitPlanV1(outer.InnerExitPlan)
			if e != nil || marked.Mark == nil {
				return z, fail
			}
			expiry = min(expiry, marked.Mark.ExpiresMillis)
		}
	}
	if nowMillis >= expiry {
		return z, fail
	}
	return BI2XFeeFreshPlanV8{authority: a, raw: raw, proof: proof, transcript: bytes.Clone(transcript), checkpoint: cp, authMillis: nowMillis, expiryMillis: expiry, valid: true}, nil
}
func (v BI2XFeeFreshPlanV8) ExpiryMillis() (int64, bool) { return v.expiryMillis, v.valid }
func (v BI2XFeeFreshPlanV8) PlanSHA256() string {
	if !v.valid {
		return ""
	}
	return v.authority.pin.OuterPlanSHA256
}
func (v BI2XFeeFreshPlanV8) Kind() string {
	if !v.valid {
		return ""
	}
	return v.authority.pin.Kind
}

// A private transport must always reauthenticate all evidence under its
// configured native role, never accept a caller-produced transcript as
// execution authority. Exact copies only; no raw lease token accessor.
func (v BI2XFeeFreshPlanV8) Submission() (plan []byte, proof BI2XFeeNativeProofV8, ok bool) {
	if !v.valid {
		return nil, proof, false
	}
	proof, ok = ownBI2XFeeRecoveryOriginalV8(v.proof, v.Kind())
	if !ok {
		return nil, proof, false
	}
	return bytes.Clone(v.raw), proof, true
}
func (v BI2XFeeFreshPlanV8) Reverify(nowMillis int64) (BI2XFeeFreshPlanV8, error) {
	if !v.valid {
		return BI2XFeeFreshPlanV8{}, ErrOwnerModeInvalidV3
	}
	q, e := VerifyBI2XFeeFreshPlanV8(v.authority, v.raw, v.proof, nowMillis)
	if e != nil || !bytes.Equal(q.transcript, v.transcript) || q.expiryMillis != v.expiryMillis {
		return BI2XFeeFreshPlanV8{}, ErrOwnerModeInvalidV3
	}
	return q, nil
}

type BI2XFeeFreshPrestateV8 struct {
	projection   []OwnerModeRecoveryBookRowV3
	expiryMillis int64
	planSHA      string
	valid        bool
}

func (v BI2XFeeFreshPrestateV8) CurrentBook(planSHA string, nowMillis int64) ([]OwnerModeRecoveryBookRowV3, bool) {
	if !v.valid || planSHA != v.planSHA || !bi2xMillisV1(nowMillis) || nowMillis >= v.expiryMillis {
		return nil, false
	}
	return append([]OwnerModeRecoveryBookRowV3{}, v.projection...), true
}

// Compare actual complete state and independently signed current checkpoint,
// then current exact source maker/order/lot/fee rows. Actual price/FIFO
// preview still must run on the restored private Book before dispatch. The
// source lacks the live native policy/approval rows; no affordability or
// economic execution success is implied by a matching snapshot.
func VerifyBI2XFeeFreshPrestateV8(v BI2XFeeFreshPlanV8, raw []byte, nowMillis int64) (BI2XFeeFreshPrestateV8, error) {
	var z BI2XFeeFreshPrestateV8
	fail := ErrOwnerModeInvalidV3
	if !v.valid || !bi2xMillisV1(nowMillis) || nowMillis >= v.expiryMillis || len(raw) == 0 || len(raw) > BI2XFeeNativePrestateMaxV8 {
		return z, fail
	}
	raw = bytes.Clone(raw)
	var r BI2XFeeNativePrestateReadV8
	cp := v.checkpoint
	if !rnDecodeV1(raw, &r, BI2XFeeNativePrestateMaxV8) || r.Version != 8 || r.Lane != BI2XFeeLaneV1 || r.CustodyLane != BI2XAtomicCustodyLaneV1 || r.ReleaseRef != cp.ReleaseRef || r.ReleaseEpoch != cp.ReleaseEpoch || r.Symbol != cp.Symbol || r.WriterID != cp.WriterID || r.WriterGeneration != cp.WriterGeneration || r.SourceSequence != cp.SourceSequence || r.BookSequence != cp.BookSequence || r.SourceSHA256 != cp.SourceSHA256 || r.BookSHA256 != cp.BookSHA256 {
		return z, fail
	}
	img, ok := parseBI2XFeeNativeImagesV8(r.SourceBytes, r.BookBytes, cp)
	if !ok || !verifyBI2XFeeFreshImagePlanV8(v, img.Source) {
		return z, fail
	}
	return BI2XFeeFreshPrestateV8{projection: append([]OwnerModeRecoveryBookRowV3{}, img.projection...), expiryMillis: v.expiryMillis, planSHA: v.PlanSHA256(), valid: true}, nil
}
func verifyBI2XFeeFreshImagePlanV8(v BI2XFeeFreshPlanV8, s bi2xFeeNativeSourceV8) bool {
	for _, o := range s.Outcomes {
		if o.OuterPlanSHA256 == v.PlanSHA256() {
			return false
		}
	}
	custody := bi2xFeeRowsV8(s.Custody, func(x bi2xFeeNativeCustodyV8) string { return x.OwnerID })
	orders := bi2xFeeRowsV8(s.Orders, func(x bi2xFeeNativeOrderV8) string { return x.ID })
	lots := bi2xFeeRowsV8(s.Positions, func(x bi2xFeeNativeLotV8) string { return x.ID })
	effects := map[string]bool{}
	for _, e := range s.Effects {
		effects[e.EffectID] = true
	}
	actualCustody := func(owner, ref string, rev int64, digest string) bool {
		c, ok := custody[owner]
		return ok && c.CustodyRef == ref && c.Revision == rev && c.CustodySHA256 == digest
	}
	oppositeLot := func(owner, side string) bool {
		for _, l := range s.Positions {
			if l.OwnerID == owner && l.QtyRaw > 0 && l.Side != side {
				return true
			}
		}
		return false
	}
	if v.Kind() != "CANCEL" && !bi2xFeeOriginalRecipientPreimageV8(v.proof.RecipientBytes, s) {
		return false
	}
	if v.Kind() == "OPEN" {
		outer, e := DecodeBI2XFeeOpeningPlanV1(v.raw)
		if e != nil {
			return false
		}
		marked, e := DecodeBI2XAtomicPlanV1(outer.InnerPlan)
		if e != nil {
			return false
		}
		p, i := marked.Plan, marked.Plan.Intent
		if !actualCustody(i.OwnerID, i.CustodyRef, i.CustodyVersion, i.CustodySHA256) || oppositeLot(i.OwnerID, i.Side) {
			return false
		}
		for _, x := range s.Identities {
			if x.OrderID == i.OrderID || (x.OwnerID == i.OwnerID && x.ClientID == i.ClientID) {
				return false
			}
		}
		if _, ok := orders[i.OrderID]; ok {
			return false
		}
		if (p.Reserve != nil && effects[p.Reserve.EffectID]) || (p.Remainder != nil && effects[p.Remainder.EffectID]) {
			return false
		}
		for j, f := range p.Fills {
			maker, ok := orders[f.MakerOrderID]
			mc, good := custody[f.MakerOwnerID]
			if !ok || !good || effects[f.Effect.EffectID] || maker.State != "OPEN" || maker.OwnerID != f.MakerOwnerID || maker.OwnerID == i.OwnerID || maker.Side != f.MakerSide || maker.Version != f.MakerOrderVersion || maker.RemainingRaw != f.MakerAvailableQtyRaw || maker.LimitRaw != f.PriceRaw || maker.CeilingRaw < maker.LimitRaw || maker.PolicyDigest != "\\x"+f.MakerPolicySHA256 || maker.TermsDigest != "\\x"+outer.Fills[j].MakerTermsSHA256 || mc.Revision != f.MakerCustodyVersion || mc.CustodySHA256 != f.MakerCustodySHA256 || oppositeLot(maker.OwnerID, maker.Side) {
				return false
			}
		}
		// Cross-protocol/global identity, independently active product policy,
		// exact native reserve and physical available funds remain native checks.
		return true
	}
	outer, e := DecodeBI2XFeeExitPlanV1(v.raw)
	if e != nil {
		return false
	}
	marked, e := DecodeBI2XAtomicExitPlanV1(outer.InnerExitPlan)
	if e != nil {
		return false
	}
	p := marked.Plan
	l := p.First
	if effects[p.EffectID] || !actualCustody(l.OwnerID, l.CustodyRef, l.CustodyVersion, l.CustodySHA256) {
		return false
	}
	if v.Kind() == "CANCEL" {
		o, ok := orders[l.OrderID]
		return ok && o.State == "OPEN" && o.OwnerID == l.OwnerID && o.Side == l.Side && o.Version == l.Version && o.RemainingRaw == l.QtyRaw && o.RiskRaw == l.RiskRaw && o.PositionFeeRaw == l.FeeRaw && o.OpeningFeeRaw == outer.CancelOpeningFeeRaw && o.TermsDigest == "\\x"+outer.CancelOriginalTermsSHA256 && o.PolicyRef == l.PolicyRef && o.PolicyDigest == "\\x"+l.PolicySHA256
	}
	lot := func(l AtomicV3ExitLeg) bool {
		x, ok := lots[l.LotID]
		return ok && x.OwnerID == l.OwnerID && x.OriginOrderID == l.OrderID && x.Side == l.Side && x.Version == l.Version && x.QtyRaw == l.QtyRaw && x.EntryRaw == l.EntryNotionalRaw && x.RiskRaw == l.RiskRaw && x.PositionFeeRaw == l.FeeRaw && actualCustody(l.OwnerID, l.CustodyRef, l.CustodyVersion, l.CustodySHA256)
	}
	if p.Second == nil || p.Clearing == nil || !lot(p.First) || !lot(*p.Second) || len(s.Clearing) != 1 {
		return false
	}
	x, y := s.Clearing[0], p.Clearing
	return x.OwnerID == y.OwnerID && x.CustodyRef == y.CustodyRef && x.Version == y.Version && x.CustodySHA256 == y.CustodySHA256 && x.FundedRaw.String() == strconv.FormatInt(y.FundedRaw, 10) && x.PrincipalRaw.String() == strconv.FormatInt(y.PrincipalRaw, 10) && x.SurplusRaw.String() == strconv.FormatInt(y.SurplusRaw, 10)
}

// Explicitly bind the subsequently supplied independently approved current
// head to the same fixed recovery signer and current role scope as the
// attempt. Original authentication time and original proof come only from
// the final actual verification performed immediately before dispatch.
// A later writer/lease rotation needs a separate protected recovery binding.
func (v BI2XFeeFreshPlanV8) RecoveryInputs(current OwnerModeRecoveryPinV3, manifest, signature, cpRaw, cpSignature []byte, nowUnix int64) (BI2XFeeRecoveryInputsV8, error) {
	var z BI2XFeeRecoveryInputsV8
	if !v.valid || len(current.RecoverySigner) != 32 {
		return z, ErrOwnerModeInvalidV3
	}
	current.RecoverySigner = bytes.Clone(current.RecoverySigner)
	p := v.authority.pin.Head
	if current.ReleaseRef != p.ReleaseRef || current.ReleaseEpoch != p.ReleaseEpoch || current.Symbol != p.Symbol || current.WriterID != p.WriterID || current.WriterGeneration != p.WriterGeneration || current.LeaseSHA256 != p.LeaseSHA256 || current.RecoverySignerRef != p.RecoverySignerRef || !bytes.Equal(current.RecoverySigner, p.RecoverySigner) || current.CheckpointSignerRef != p.CheckpointSignerRef || current.CheckpointSignerSHA256 != p.CheckpointSignerSHA256 || current.CurrentCheckpointRef == p.CurrentCheckpointRef || current.CurrentSourceSequence <= p.CurrentSourceSequence || current.CurrentBookSequence <= p.CurrentBookSequence {
		return z, ErrOwnerModeInvalidV3
	}
	pin := BI2XFeeRecoveryPinV8{Current: current, CurrentCheckpointSigner: v.authority.pin.NativePins.Checkpoint, OriginalPins: v.authority.pin.NativePins, OriginalLeaseSHA256: p.LeaseSHA256, OriginalAuthenticationMillis: v.authMillis, OuterPlanSHA256: v.PlanSHA256(), Kind: v.Kind()}
	return NewBI2XFeeRecoveryInputsV8(pin, v.proof, v.raw, manifest, signature, cpRaw, cpSignature, nowUnix)
}

// A native submit acknowledgement is provisional only. Verify the closed
// actual original result and exact expected scope, and retain only its
// digest for later independently signed original recovery correlation.
// An absent, malformed or unverifiable acknowledgement never permits retry.
func (v BI2XFeeFreshPlanV8) ProvisionalOriginalSHA256(raw []byte) (string, error) {
	if !v.valid || len(raw) == 0 || len(raw) > 2<<20 {
		return "", ErrOwnerModeInvalidV3
	}
	raw = bytes.Clone(raw)
	var result BI2XFeeNativeOutcomeV8
	var e error
	if v.Kind() == "CANCEL" {
		result, e = DecodeBI2XFeeNativeOutcomeV8(raw, v.raw, v.Kind())
	} else {
		p := v.authority.pin
		recipients, err := VerifyBI2XFeeCurrentRecipientsV1(v.raw, v.proof.RecipientBytes, v.proof.RecipientSignature, p.NativePins.Recipients, p.Head.LeaseSHA256, v.Kind(), v.authMillis/1000)
		if err != nil {
			return "", ErrOwnerModeInvalidV3
		}
		result, e = DecodeBI2XFeeNativeOutcomeWithRecipientsV8(raw, v.raw, v.Kind(), recipients)
	}
	cp := v.checkpoint
	if e != nil || result.OuterPlanSHA256 != v.PlanSHA256() || result.Kind != v.Kind() || result.ReleaseRef != cp.ReleaseRef || result.ReleaseEpoch != cp.ReleaseEpoch || result.Symbol != cp.Symbol || result.WriterID != cp.WriterID || result.WriterGeneration != cp.WriterGeneration || cp.SourceSequence == math.MaxInt64 || cp.BookSequence == math.MaxInt64 || result.SourceSequence != cp.SourceSequence+1 || result.BookSequence != cp.BookSequence+1 || result.DecisionUnix < v.authMillis/1000 || result.DecisionUnix >= ((v.expiryMillis+999)/1000) {
		return "", ErrOwnerModeInvalidV3
	}
	return ownerModeDigestV3(raw), nil
}
