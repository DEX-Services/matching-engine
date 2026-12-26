package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"math"
	"slices"
)

// V7 native paid-fee originals are a separate, currently held reader.
// No terminal, reserve, ADL, deferred-payable or publication capability is
// produced by this verifier.
const RiskNativePaidFeeOriginalMaxV7 = 65536
const riskNativePaidFeePostingMaxV7 = 16384
const RiskNativePaidFeeTermsDomainV7 = "BITDX_FUTURES_V7_FORCED_PAID_FEE_V1\n"

type RiskNativePaidFeeScopeV7 struct {
	Release                                                         RiskNativeScopeV1
	EffectID, Kind, Leg, PayerID, PayerLotID, CheckpointRef         string
	PlanSHA256, EffectApprovalSHA256, FeePolicySHA256, SourceSHA256 string
	PayerLotVersion, SourceSequence                                 int64
}

type riskNativePaidFeeTermsV7 struct {
	Version                                                            int
	Scope                                                              RiskNativePaidFeeScopeV7
	SignerRef, Resolution, ReferralEvidenceRef, ReferralEvidenceSHA256 string
	ShareRaw4                                                          int64
	Beneficiary                                                        *OwnerFeeRecipientV1
	Treasury                                                           OwnerFeeRecipientV1
	ObservedMS, ExpiresMS                                              int64
}

type riskNativePaidFeeReadbackV7 struct {
	Version               int                              `json:"version"`
	EffectID              string                           `json:"effectId"`
	TermsOriginal         []byte                           `json:"termsOriginal"`
	TermsSHA256           string                           `json:"termsSha256"`
	SignerRef             string                           `json:"signerRef"`
	KeySHA256             string                           `json:"keySha256"`
	Signature             []byte                           `json:"signature"`
	Postings              []riskNativePaidFeeReadPostingV7 `json:"postings"`
	OriginalReceiptSHA256 string                           `json:"originalReceiptSha256"`
	SourceWitnessSHA256   string                           `json:"sourceWitnessSha256"`
	NativeTxID            string                           `json:"nativeTxId"`
}

type riskNativePaidFeeReadPostingV7 struct {
	Kind           string `json:"kind"`
	OriginalBytes  []byte `json:"originalBytes"`
	OriginalSHA256 string `json:"originalSha256"`
}

type riskNativePaidFeePostingV7 struct {
	Version                                                    int
	EffectID, Leg, Kind                                        string
	Scope                                                      RiskNativePaidFeeScopeV7
	TermsSHA256, CashPostingSHA256                             string
	RecipientBefore, RecipientAfter                            OwnerFeeRecipientV1
	CreditedBeforeRaw, CreditedAfterRaw, AmountRaw, NativeTxID string
}

// Each recipient is independently matched to the original role, consent
// and true before/after custody; no current lookup or re-rating is used.
// The native custody head hashes are opaque independently retained exact
// commitments; don't recreate them by reserializing PostgreSQL JSONB.
type RiskNativePaidFeeRecipientPinV7 struct {
	Kind                                                                         string
	Before, After                                                                OwnerFeeRecipientV1
	CreditedBeforeRaw, CreditedAfterRaw, IndependentOriginalRecipientProofSHA256 string
	OriginalEnrollmentExpiresMS                                                  int64
}

type RiskNativePaidFeeSignerPinV7 struct{ Role, Ref, KeySHA256 string }

// These pins come from the protected original reader and independently
// authenticated original fee resolution/recipient/role records. They must
// not be derived from the submitted result. OtherAuthoritySigners is the
// complete independently configured roster (namespace/checkpoint/effect/
// paired/funded/willing/composition/mark/clearing), not a reply field.
type RiskNativePaidFundedReviewPinV7 struct {
	PaidReadSHA256, TermsSHA256, SignatureSHA256, IndependentPaidReadProofSHA256, IndependentTermProofSHA256, IndependentSignerRosterProofSHA256 string
	OutboxOriginalSHA256, ClearingOwnerID, IndependentClearingProofSHA256                                                                        string
	OriginalNamespaceExpiresMS, OriginalFeeAuthorityExpiresMS, OriginalEffectExpiresMS, OriginalMarkExpiresMS, OriginalMarkObservedMS            int64
	NamespaceRef, NamespaceSHA256                                                                                                                string
	FeeSigner                                                                                                                                    OwnerFeeSignerPinV1
	Resolution, ReferralEvidenceRef, ReferralEvidenceSHA256                                                                                      string
	ShareRaw4                                                                                                                                    int64
	OtherAuthoritySigners                                                                                                                        []RiskNativePaidFeeSignerPinV7
	Recipients                                                                                                                                   []RiskNativePaidFeeRecipientPinV7
}

type RiskNativeVerifiedPaidFundedOriginalV7 struct {
	scope                                                RiskNativeScopeV1
	effectID, receiptSHA, factsSHA, witnessSHA, termsSHA string
	paidRaw, unpaidRaw, beneficiaryRaw, treasuryRaw      string
	valid                                                bool
}

func (v RiskNativeVerifiedPaidFundedOriginalV7) OriginalFeeCredits() (paid, unpaid, beneficiary, treasury string, ok bool) {
	return v.paidRaw, v.unpaidRaw, v.beneficiaryRaw, v.treasuryRaw, v.valid
}

// Used only by the exact companion verifier after matching paid originals,
// before reusing the funded arithmetic checks. Nil preserves the public
// zero-paid verifier's prior behavior.
type riskNativeFundedPaidGateV7 struct {
	scope                                                 RiskNativeScopeV1
	effectID, receiptSHA, sourceWitnessSHA, txID, paidRaw string
}

func (g *riskNativeFundedPaidGateV7) matches(r RiskNativeReceiptV1, f RiskNativeFactsV1, receiptSHA string) bool {
	return g != nil && r.Kind == "LIQUIDATION" && r.Scope.Mode == "ISOLATED" && r.Scope == g.scope &&
		r.EffectID == g.effectID && receiptSHA == g.receiptSHA && f.NativeSourceWitnessSHA256 == g.sourceWitnessSHA &&
		f.NativeTxID == g.txID && f.Debtor != nil && f.Debtor.FeePaidRaw == g.paidRaw && g.paidRaw != "0" &&
		r.TradingDeficitAddedRaw == "0" && r.TradingCoveredRaw == "0" && f.Coverage == nil
}

func verifyRiskNativePaidFeeTermsV7(raw riskNativePaidFeeReadbackV7, p RiskNativePaidFundedReviewPinV7, q RiskIncidentEntryReviewPinV7, r RiskNativeReceiptV1, f RiskNativeFactsV1) (riskNativePaidFeeTermsV7, bool) {
	var t riskNativePaidFeeTermsV7
	if f.Debtor == nil || q.Funded == nil || q.Operation == nil || len(p.OtherAuthoritySigners) != 9 ||
		!feeSignerPinGoodV1(p.FeeSigner) || !ownerModeDigestsV3(p.IndependentTermProofSHA256, p.IndependentSignerRosterProofSHA256, p.TermsSHA256, p.SignatureSHA256, p.ReferralEvidenceSHA256) ||
		!ownerModeIDsV3(p.ReferralEvidenceRef) || raw.TermsSHA256 != p.TermsSHA256 || raw.KeySHA256 != ownerModeDigestV3(p.FeeSigner.Key) || raw.SignerRef != p.FeeSigner.Ref || raw.SignerRef == f.BeforeHead.WriterID || raw.SignerRef == f.BeforeHead.AuthorityRef ||
		ownerModeDigestV3(raw.TermsOriginal) != p.TermsSHA256 || ownerModeDigestV3(raw.Signature) != p.SignatureSHA256 ||
		!ownerModeDecodeV3(raw.TermsOriginal, &t, 8192) || !feeVerifyV1(p.FeeSigner, RiskNativePaidFeeTermsDomainV7, raw.TermsOriginal, raw.Signature) {
		return t, false
	}
	if !riskNativePaidFeeSignerRosterV7(p, q, raw.SignerRef, raw.KeySHA256) {
		return t, false
	}
	feeScope := RiskNativePaidFeeScopeV7{Release: r.Scope, EffectID: r.EffectID, Kind: "LIQUIDATION", Leg: "DEBTOR",
		PayerID: f.Debtor.Before.OwnerID, PayerLotID: f.Debtor.Before.ID, CheckpointRef: f.BeforeHead.CheckpointRef, PlanSHA256: q.Operation.OriginalSHA256,
		EffectApprovalSHA256: f.IndependentSettlementApprovalSHA256, FeePolicySHA256: f.BankruptcyFeePolicySHA256, SourceSHA256: f.BeforeHead.SourceSHA256,
		PayerLotVersion: f.Debtor.Before.Version, SourceSequence: f.BeforeHead.SourceSequence}
	if t.Version != 1 || t.Scope != feeScope || t.SignerRef != raw.SignerRef || t.Resolution != p.Resolution ||
		t.ReferralEvidenceRef != p.ReferralEvidenceRef || t.ReferralEvidenceSHA256 != p.ReferralEvidenceSHA256 || t.ShareRaw4 != p.ShareRaw4 || t.ShareRaw4 < 0 || t.ShareRaw4 > 10000 ||
		p.OriginalMarkObservedMS <= 0 || t.ObservedMS < p.OriginalMarkObservedMS ||
		t.ObservedMS < f.BeforeHead.ObservedMS || t.ObservedMS > r.DecisionMS || t.ExpiresMS <= r.DecisionMS || t.ExpiresMS > f.BeforeHead.ExpiresMS ||
		!feeRecipientValidV1(t.Treasury) || t.Treasury.RecipientID == feeScope.PayerID {
		return t, false
	}
	switch t.Resolution {
	case "NONE_VERIFIED":
		return t, t.ShareRaw4 == 0 && t.Beneficiary == nil
	case "REFERRAL", "AFFILIATE":
		return t, t.Beneficiary != nil && feeRecipientValidV1(*t.Beneficiary) && t.Beneficiary.RecipientID != feeScope.PayerID &&
			t.Beneficiary.RecipientID != t.Treasury.RecipientID && t.Beneficiary.CustodyRef != t.Treasury.CustodyRef
	default:
		return t, false
	}
}

// Verify the exact role roster retained independently at the original
// decision. Its provenance is an external requirement; a database row
// containing the paid signer digest does not establish these authorities.
func riskNativePaidFeeSignerRosterV7(p RiskNativePaidFundedReviewPinV7, q RiskIncidentEntryReviewPinV7, ref, key string) bool {
	expect := map[string]RiskNativePaidFeeSignerPinV7{
		"NAMESPACE": {}, "CHECKPOINT": {}, "MARK": {}, "CLEARING": {},
		"EFFECT":      {Ref: q.Approval.SignerRef, KeySHA256: q.Approval.KeySHA256},
		"PAIRED":      {Ref: q.Operation.SignerRef, KeySHA256: q.Operation.KeySHA256},
		"FUNDED":      {Ref: q.Funded.FundedPlanSigner, KeySHA256: q.Funded.FundedPlanKeySHA256},
		"WILLING":     {KeySHA256: q.Funded.WillingConsentKeySHA256},
		"COMPOSITION": {Ref: q.Composition.SignerRef, KeySHA256: q.Composition.KeySHA256},
	}
	if len(p.OtherAuthoritySigners) != len(expect) {
		return false
	}
	for _, x := range p.OtherAuthoritySigners {
		k, ok := expect[x.Role]
		if !ok || !ownerModeIDsV3(x.Ref) || !ownerModeDigestsV3(x.KeySHA256) || x.Ref == ref || x.KeySHA256 == key ||
			k.Ref != "" && k.Ref != x.Ref || k.KeySHA256 != "" && k.KeySHA256 != x.KeySHA256 {
			return false
		}
		delete(expect, x.Role)
	}
	return len(expect) == 0
}

func riskNativePaidFeeClearingOriginalV7(pre, post riskDeferredSourceV7, c riskFundedPairReadV7, r RiskNativeReceiptV1, p RiskNativePaidFundedReviewPinV7) bool {
	if !ownerModeIDsV3(p.ClearingOwnerID) || !ownerModeDigestsV3(p.IndependentClearingProofSHA256) ||
		p.ClearingOwnerID == c.Debtor.Before.OwnerID || p.ClearingOwnerID == c.Willing.Before.OwnerID ||
		c.Timing.CustodyRef == c.Debtor.Before.Custody.CustodyRef || c.Timing.CustodyRef == c.Willing.Before.Custody.CustodyRef ||
		c.Timing.FundingRef == c.Debtor.Before.Custody.FundingEvidenceRef || c.Timing.FundingRef == c.Willing.Before.Custody.FundingEvidenceRef ||
		c.Timing.FundingSHA256 == c.Debtor.Before.Custody.FundingSHA256 || c.Timing.FundingSHA256 == c.Willing.Before.Custody.FundingSHA256 {
		return false
	}
	for _, a := range p.Recipients {
		if a.Before.CustodyRef == c.Timing.CustodyRef || a.Before.RecipientID == p.ClearingOwnerID {
			return false
		}
	}
	b, a := c.Timing.BeforeVersion, c.Timing.AfterVersion
	bd, ad := c.Timing.BeforeSHA256, c.Timing.AfterSHA256
	match := func(source riskDeferredSourceV7, v int64, d string) ([]riskDeferredClearingHeadV7, bool) {
		n := 0
		unrelated := make([]riskDeferredClearingHeadV7, 0, len(source.Clearing))
		for _, row := range source.Clearing {
			if row.Symbol != r.Scope.Symbol {
				unrelated = append(unrelated, row)
				continue
			}
			if row.OwnerID != p.ClearingOwnerID || row.CustodyRef != c.Timing.CustodyRef || row.Version != v || row.CustodySHA256 != d {
				return nil, false
			}
			n++
		}
		return unrelated, n == 1
	}
	aBefore, aOK := match(pre, b, bd)
	aAfter, bOK := match(post, a, ad)
	return aOK && bOK && slices.Equal(aBefore, aAfter)
}

// Native current-lot documents embed the actual account-wide custody, so
// unchanged lots owned by one of the two affected traders will still carry
// its updated custody. Require that exact projection; preserve every other
// lot field, old receipts and unrelated actual physical originals.
func riskNativePaidFeeStableSourceV7(pre, post riskDeferredSourceV7, effect string, d, w RiskNativeReductionV1) bool {
	rawEq := func(a, b json.RawMessage) bool { return bytes.Equal(a, b) }
	if !slices.EqualFunc(pre.OldOriginals, post.OldOriginals, rawEq) || !slices.EqualFunc(pre.PairedPhysicalComponents, post.PairedPhysicalComponents, rawEq) ||
		!slices.EqualFunc(pre.Reserves, post.Reserves, rawEq) || !slices.EqualFunc(pre.Sinks, post.Sinks, rawEq) {
		return false
	}
	// The native source has deterministic order. Preserve the exact ordered
	// historical roster, including valid paid originals for older effects.
	j := 0
	for _, row := range post.Physical {
		if row.EffectID == effect {
			continue
		}
		if j >= len(pre.Physical) || pre.Physical[j] != row {
			return false
		}
		j++
	}
	if j != len(pre.Physical) || len(pre.Custody) != len(post.Custody) || len(pre.Positions) != len(post.Positions) {
		return false
	}
	cuts := map[string]RiskNativeReductionV1{d.Before.OwnerID: d, w.Before.OwnerID: w}
	for j, row := range pre.Custody {
		if c, ok := cuts[row.OwnerID]; ok {
			if row != c.Before.Custody {
				return false
			}
			row = c.After.Custody
		}
		if row != post.Custody[j] {
			return false
		}
	}
	for j, row := range pre.Positions {
		if c, ok := cuts[row.OwnerID]; ok {
			if row.Custody != c.Before.Custody {
				return false
			}
			if row.ID == c.Before.ID {
				if row != c.Before {
					return false
				}
				row = c.After
			} else {
				row.Custody = c.After.Custody
			}
		}
		if row != post.Positions[j] {
			return false
		}
	}
	return true
}

func riskNativePaidFeePostingOriginalV7(x riskNativePaidFeeReadPostingV7, a RiskNativePaidFeeRecipientPinV7, pinned OwnerFeeRecipientV1, kind, expectedAmount string, t riskNativePaidFeeTermsV7, raw riskNativePaidFeeReadbackV7, cashSHA string) bool {
	var w riskNativePaidFeePostingV7
	if x.Kind != kind || a.Kind != kind || a.OriginalEnrollmentExpiresMS < t.ExpiresMS || !ownerModeDigestsV3(x.OriginalSHA256, a.IndependentOriginalRecipientProofSHA256) || ownerModeDigestV3(x.OriginalBytes) != x.OriginalSHA256 ||
		!riskNativeExactReadV7(x.OriginalBytes, &w, riskNativePaidFeePostingMaxV7, "Version", "EffectID", "Leg", "Kind", "Scope", "TermsSHA256", "CashPostingSHA256", "RecipientBefore", "RecipientAfter", "CreditedBeforeRaw", "CreditedAfterRaw", "AmountRaw", "NativeTxID") ||
		w.Version != 1 || w.EffectID != raw.EffectID || w.Leg != "DEBTOR" || w.Kind != kind || w.Scope != t.Scope || w.TermsSHA256 != raw.TermsSHA256 || w.CashPostingSHA256 != cashSHA || w.NativeTxID != raw.NativeTxID || w.AmountRaw != expectedAmount ||
		w.RecipientBefore != pinned || w.RecipientBefore != a.Before || w.RecipientAfter != a.After || w.CreditedBeforeRaw != a.CreditedBeforeRaw || w.CreditedAfterRaw != a.CreditedAfterRaw ||
		!feeRecipientValidV1(w.RecipientAfter) || w.RecipientBefore.CustodyVersion == math.MaxInt64 ||
		w.RecipientBefore.RecipientID != w.RecipientAfter.RecipientID || w.RecipientBefore.CustodyRef != w.RecipientAfter.CustodyRef ||
		w.RecipientBefore.ApprovalRef != w.RecipientAfter.ApprovalRef || w.RecipientBefore.ApprovalSHA256 != w.RecipientAfter.ApprovalSHA256 {
		return false
	}
	b, bok := rnAmount(w.CreditedBeforeRaw)
	e, eok := rnAmount(w.CreditedAfterRaw)
	n, nok := rnAmount(w.AmountRaw)
	if !bok || !eok || !nok || rnAdd(b, n).Cmp(e) != 0 {
		return false
	}
	if n.Sign() == 0 {
		return w.RecipientBefore == w.RecipientAfter
	}
	return w.RecipientAfter.CustodyVersion == w.RecipientBefore.CustodyVersion+1 && w.RecipientAfter.CustodySHA256 != w.RecipientBefore.CustodySHA256
}

// The native V7 SQL projects ALL physical facts ORDER BY effect ID,
// fact kind, then leg, each COLLATE "C". Go string comparison is bytewise;
// checking each step also rejects duplicate canonical keys.
func riskNativePaidFeePhysicalOrderV7(rows []riskDeferredPhysicalFactV7) bool {
	for j, x := range rows {
		if !ownerModeIDsV3(x.EffectID, x.IncidentID, x.Kind, x.FactKind, x.Leg) || !ownerModeDigestsV3(x.SHA256) {
			return false
		}
		if j == 0 {
			continue
		}
		before := rows[j-1]
		if before.EffectID > x.EffectID || before.EffectID == x.EffectID && (before.FactKind > x.FactKind || before.FactKind == x.FactKind && before.Leg >= x.Leg) {
			return false
		}
	}
	return true
}
func riskNativePaidFeeFactsRosterV7(pre, post riskDeferredSourceV7, r RiskNativeReceiptV1, f RiskNativeFactsV1, c riskFundedPairReadV7, q RiskNativeFundedReadPinV7, raw riskNativePaidFeeReadbackV7) bool {
	if !riskNativePaidFeePhysicalOrderV7(pre.Physical) || !riskNativePaidFeePhysicalOrderV7(post.Physical) {
		return false
	}
	for _, x := range pre.Physical {
		if x.EffectID == r.EffectID {
			return false
		}
	}
	want := map[string]string{
		"CASH/DEBTOR": f.Debtor.NativeCashPostingSHA256, "CASH/WILLING": c.Willing.NativeCashPostingSHA256,
		"LOT/DEBTOR": f.Debtor.NativeLotSliceSHA256, "LOT/WILLING": c.Willing.NativeLotSliceSHA256,
		"FUNDED_COMPONENT/FUNDED": q.OriginalSHA256, "ORDINARY_TIMING/CLEARING": q.TimingPostingSHA256,
		"PAID_FEE_TERMS/DEBTOR": raw.TermsSHA256,
	}
	for _, x := range raw.Postings {
		want["PAID_FEE_CREDIT/DEBTOR:"+x.Kind] = x.OriginalSHA256
	}
	for _, x := range post.Physical {
		if x.EffectID != r.EffectID {
			continue
		}
		key := x.FactKind + "/" + x.Leg
		if d, ok := want[key]; !ok || !ownerModeDigestsV3(d) || x.Kind != r.Kind || x.IncidentID != r.Scope.IncidentID || x.SHA256 != d {
			return false
		}
		delete(want, key)
	}
	return len(want) == 0
}

func riskNativePaidFundedReadbackV7(raw []byte, p RiskNativePaidFundedReviewPinV7, x RiskNativeEffectInputV1, f RiskNativeFactsV1, r RiskNativeReceiptV1) (riskNativePaidFeeReadbackV7, bool) {
	var w riskNativePaidFeeReadbackV7
	if len(raw) == 0 || len(raw) > RiskNativePaidFeeOriginalMaxV7 || ownerModeDigestV3(raw) != p.PaidReadSHA256 ||
		!riskNativeExactReadV7(raw, &w, RiskNativePaidFeeOriginalMaxV7, "version", "effectId", "termsOriginal", "termsSha256", "signerRef", "keySha256", "signature", "postings", "originalReceiptSha256", "sourceWitnessSha256", "nativeTxId") ||
		w.Version != 1 || w.EffectID != r.EffectID || w.NativeTxID != f.NativeTxID || w.OriginalReceiptSHA256 != x.Pin.OriginalReceiptSHA256 || w.SourceWitnessSHA256 != f.NativeSourceWitnessSHA256 ||
		len(w.TermsOriginal) == 0 || len(w.TermsOriginal) > 8192 || len(w.Signature) != 64 || len(w.Postings) < 1 || len(w.Postings) > 2 {
		return w, false
	}
	for j, x := range w.Postings {
		if len(x.OriginalBytes) == 0 || len(x.OriginalBytes) > riskNativePaidFeePostingMaxV7 || j > 0 && x.Kind <= w.Postings[j-1].Kind {
			return w, false
		}
	}
	return w, true
}

// Verify only original, fully funded native LIQUIDATION debtor fee credits.
// The main V7 incident dispatcher still uses the original zero-paid reader
// and cannot treat this companion result as a terminal marker or an order.
func VerifyRiskNativePaidFundedOriginalV7(start []byte, entries []RiskNativeEffectInputV1, ledger RiskNativeLedgerPinV1, index int, e RiskIncidentOriginalEntryV7, q RiskIncidentEntryReviewPinV7, paidRaw []byte, p RiskNativePaidFundedReviewPinV7) (RiskNativeVerifiedPaidFundedOriginalV7, error) {
	var z RiskNativeVerifiedPaidFundedOriginalV7
	fail := ErrRiskFundedSettlementV1
	if index < 0 || index >= len(entries) || e.Funded == nil || q.Funded == nil || e.Operation == nil || q.Operation == nil || q.PairedPrice == nil ||
		e.Marker != nil || e.Paired != nil || e.Coverage != nil || e.DeferredTimingSHA256 != nil || len(e.Disbursements) != 0 ||
		q.Marker != nil || q.Coverage != nil || q.Deferred != nil || len(q.Disbursements.Rows) != 0 || len(q.Disbursements.ActualPostCustody) != 0 || len(q.Disbursements.ActualPostClearing) != 0 || q.Disbursements.ActualPostSourceProofSHA256 != "" ||
		len(p.Recipients) < 1 || len(p.Recipients) > 2 || !ownerModeDigestsV3(p.PaidReadSHA256, p.IndependentPaidReadProofSHA256, p.NamespaceSHA256, p.OutboxOriginalSHA256) || !ownerModeIDsV3(p.NamespaceRef) {
		return z, fail
	}
	// Snapshot only after conservative explicit aggregate bounds. The exact
	// peer entry includes native source, Book, witness and ordinary proof.
	for _, b := range [][]byte{e.PreSource, e.PostSource, e.PreBook, e.PostBook} {
		if len(b) == 0 || len(b) > 2097152 {
			return z, fail
		}
	}
	for _, b := range [][]byte{e.OriginalReceipt, e.NativeFacts, e.SameXIDWitness, e.SourceWitness, e.Outbox, e.ApprovalOriginal, e.Operation.PlanOriginal,
		e.Composition.ApprovalOriginal, e.Composition.CheckpointRosterOriginal} {
		if len(b) == 0 || len(b) > 65536 {
			return z, fail
		}
	}
	if !riskFundedOriginalBoundsV7(*e.Funded) || len(paidRaw) == 0 || len(paidRaw) > RiskNativePaidFeeOriginalMaxV7 ||
		len(e.ApprovalKeyDigest) != 32 || len(e.ApprovalSignature) != 64 || len(e.Operation.KeyDigest) != 32 || len(e.Operation.Signature) != 64 || len(e.Operation.PlanProofDigest) != 32 ||
		len(e.Composition.KeyDigest) != 32 || len(e.Composition.Signature) != 64 || len(e.Composition.CheckpointRosterProofDigest) != 32 || len(p.OtherAuthoritySigners) != 9 || len(p.FeeSigner.Key) != 32 {
		return z, fail
	}
	// Coarsely bounded owned exact copy, never JSON-remarshal native proof
	// payloads themselves. Nil source/claim/recovery aliases are disallowed.
	e.PreSource, e.PostSource, e.PreBook, e.PostBook = bytes.Clone(e.PreSource), bytes.Clone(e.PostSource), bytes.Clone(e.PreBook), bytes.Clone(e.PostBook)
	e.OriginalReceipt, e.NativeFacts, e.SameXIDWitness, e.SourceWitness, e.Outbox = bytes.Clone(e.OriginalReceipt), bytes.Clone(e.NativeFacts), bytes.Clone(e.SameXIDWitness), bytes.Clone(e.SourceWitness), bytes.Clone(e.Outbox)
	e.ApprovalOriginal, e.ApprovalKeyDigest, e.ApprovalSignature = bytes.Clone(e.ApprovalOriginal), bytes.Clone(e.ApprovalKeyDigest), bytes.Clone(e.ApprovalSignature)
	op, cp, funded := *e.Operation, e.Composition, *e.Funded
	op.PlanOriginal, op.PlanProofDigest, op.KeyDigest, op.Signature = bytes.Clone(op.PlanOriginal), bytes.Clone(op.PlanProofDigest), bytes.Clone(op.KeyDigest), bytes.Clone(op.Signature)
	cp.ApprovalOriginal, cp.KeyDigest, cp.Signature, cp.CheckpointRosterOriginal, cp.CheckpointRosterProofDigest = bytes.Clone(cp.ApprovalOriginal), bytes.Clone(cp.KeyDigest), bytes.Clone(cp.Signature), bytes.Clone(cp.CheckpointRosterOriginal), bytes.Clone(cp.CheckpointRosterProofDigest)
	funded.OriginalBytes, funded.FundedPlanBytes, funded.FundedPlanKey, funded.FundedPlanSignature = bytes.Clone(funded.OriginalBytes), bytes.Clone(funded.FundedPlanBytes), bytes.Clone(funded.FundedPlanKey), bytes.Clone(funded.FundedPlanSignature)
	funded.WillingConsentBytes, funded.WillingConsentKey, funded.WillingConsentSignature, funded.TimingPostingBytes, funded.OriginalReceiptDigest, funded.SourceWitnessDigest = bytes.Clone(funded.WillingConsentBytes), bytes.Clone(funded.WillingConsentKey), bytes.Clone(funded.WillingConsentSignature), bytes.Clone(funded.TimingPostingBytes), bytes.Clone(funded.OriginalReceiptDigest), bytes.Clone(funded.SourceWitnessDigest)
	e.Operation, e.Composition, e.Funded = &op, cp, &funded
	fp, qp, pp := *q.Funded, *q.Operation, *q.PairedPrice
	q.Funded, q.Operation, q.PairedPrice = &fp, &qp, &pp
	p.FeeSigner.Key, p.OtherAuthoritySigners, p.Recipients = bytes.Clone(p.FeeSigner.Key), append([]RiskNativePaidFeeSignerPinV7{}, p.OtherAuthoritySigners...), append([]RiskNativePaidFeeRecipientPinV7{}, p.Recipients...)
	paidRaw = bytes.Clone(paidRaw)
	start, entries, owned := ownRiskNativeReviewLedgerV7(start, entries)
	if !owned {
		return z, fail
	}
	if _, err := VerifyRiskNativeIncidentLedgerV1(start, entries, ledger); err != nil {
		return z, fail
	}
	x := entries[index]
	var r RiskNativeReceiptV1
	var f RiskNativeFactsV1
	var c riskFundedPairReadV7
	var nativePlan riskFundedPlanReadV7
	var out riskDeferredOriginalEventV7
	var xid riskIncidentSameXIDWitnessV7
	if x.Pin != q.Receipt || !bytes.Equal(x.OriginalReceipt, e.OriginalReceipt) || !bytes.Equal(x.NativeFacts, e.NativeFacts) || len(e.CurrentRank) != 0 ||
		ownerModeDigestV3(e.SameXIDWitness) != x.Pin.SameXIDWitnessSHA256 || !q.Approval.matches(e.ApprovalSignerRef, e.ApprovalOriginal, e.ApprovalKeyDigest, e.ApprovalSignature) ||
		!rnDecodeV1(x.OriginalReceipt, &r, 32768) || !rnDecodeV1(x.NativeFacts, &f, 65536) || !rnDecodeV1(e.Funded.OriginalBytes, &c, 65536) || !rnDecodeV1(e.Funded.FundedPlanBytes, &nativePlan, 32768) ||
		!rnDecodeV1(e.SameXIDWitness, &xid, 16384) || !rnDecodeV1(e.Outbox, &out, 16384) ||
		r.Kind != "LIQUIDATION" || r.Scope.Mode != "ISOLATED" || q.EffectID != r.EffectID || e.EffectID != r.EffectID || e.Sequence != r.Sequence || e.Kind != r.Kind || e.NativeTxID != f.NativeTxID ||
		xid != (riskIncidentSameXIDWitnessV7{EffectID: r.EffectID, OriginalReceiptSHA256: x.Pin.OriginalReceiptSHA256, NativeFactsSHA256: x.Pin.NativeFactsSHA256, ActualNativeSourceWitnessSHA256: f.NativeSourceWitnessSHA256, TxID: f.NativeTxID}) ||
		ownerModeDigestV3(e.SourceWitness) != f.NativeSourceWitnessSHA256 || c.Willing == nil || c.Debtor == nil || f.Debtor == nil ||
		r.TradingCoveredRaw != "0" || r.TradingDeficitAddedRaw != "0" || r.DebtorTradingPaidRaw != r.ActualTradingLossRaw || f.Coverage != nil || c.Coverage != nil ||
		ownerModeDigestV3(e.Outbox) != p.OutboxOriginalSHA256 || out.Version != 7 || out.DispatchNo < 1 || out.GrantGeneration < 1 || !ownerModeIDsV3(out.GrantRef) || out.EffectID != r.EffectID || out.IncidentID != r.Scope.IncidentID || out.Lane != r.Scope.Lane || out.ReleaseRef != r.Scope.ReleaseRef || out.ReleaseEpoch != r.Scope.ReleaseEpoch ||
		out.Symbol != r.Scope.Symbol || out.Kind != r.Kind || out.NativeTxID != f.NativeTxID || out.OriginalReceiptSHA256 != x.Pin.OriginalReceiptSHA256 || out.ActualSourceWitnessSHA256 != f.NativeSourceWitnessSHA256 ||
		out.ActualPostSourceSHA256 != f.AfterHead.SourceSHA256 || out.ActualPostBookSHA256 != f.AfterHead.BookSHA256 || out.OriginalPlanSHA256 != q.Operation.OriginalSHA256 ||
		out.OriginalCompositionSHA256 != ownerModeDigestV3(e.Composition.ApprovalOriginal) {
		return z, fail
	}
	plan, atoms, ok := riskIncidentPairedPriceV7(e, r, f, q)
	if !ok || c.ActualPlanDigest != q.Operation.OriginalSHA256 || nativePlan.OperationPlanSHA256 != q.Operation.OriginalSHA256 ||
		plan.OppositeFeePolicySHA256 != fp.OppositeFeePolicySHA256 || c.Willing.Before != plan.Opposite || c.Willing.TradingCreditRaw != atoms.Opposite.TradingCreditRaw ||
		f.Debtor.FeePaidRaw != atoms.Debtor.FeePaidRaw || f.Debtor.FeeUnpaidRaw != atoms.Debtor.FeeUnpaidRaw || c.Willing.FeePaidRaw != "0" || c.Willing.FeeUnpaidRaw != "0" {
		return z, fail
	}
	pay, ok := rnAmount(f.Debtor.FeePaidRaw)
	if !ok || pay.Sign() <= 0 {
		return z, fail
	}
	_, post, ok := riskIncidentWitnessOriginalV7(e, r.Scope, f, r, q, p.NamespaceRef, p.NamespaceSHA256)
	pre, pok := riskDeferredSourceOriginalV7(e.PreSource, e.PreBook, r.Scope, f.BeforeHead, out.DispatchNo-1)
	read, rok := riskNativePaidFundedReadbackV7(paidRaw, p, x, f, r)
	if !ok || !pok || !rok || !riskIncidentReductionSourceV7(e, r, f, post, *c.Willing, q) || !riskNativePaidFeeFactsRosterV7(pre, post, r, f, c, fp, read) ||
		!riskNativePaidFeeClearingOriginalV7(pre, post, c, r, p) || !riskNativePaidFeeStableSourceV7(pre, post, r.EffectID, *c.Debtor, *c.Willing) {
		return z, fail
	}
	terms, ok := verifyRiskNativePaidFeeTermsV7(read, p, q, r, f)
	if !ok || terms.ExpiresMS > plan.ExpiresMS || terms.ExpiresMS > nativePlan.ExpiresMS || terms.ExpiresMS > p.OriginalNamespaceExpiresMS ||
		terms.ExpiresMS > p.OriginalFeeAuthorityExpiresMS || terms.ExpiresMS > p.OriginalEffectExpiresMS || terms.ExpiresMS > p.OriginalMarkExpiresMS || len(read.Postings) != len(p.Recipients) || (terms.Beneficiary == nil) != (len(read.Postings) == 1) {
		return z, fail
	}
	ben := rnFloor(pay, rnI(terms.ShareRaw4), 10000)
	tr := rnSub(pay, ben)
	for j, row := range read.Postings {
		kind, rec, amount := "TREASURY", terms.Treasury, tr.String()
		if j == 0 && len(read.Postings) == 2 {
			kind, rec, amount = terms.Resolution, *terms.Beneficiary, ben.String()
		}
		if rec.CustodyRef == f.Debtor.Before.Custody.CustodyRef || rec.CustodyRef == c.Willing.Before.Custody.CustodyRef || rec.CustodyRef == c.Timing.CustodyRef ||
			!riskNativePaidFeePostingOriginalV7(row, p.Recipients[j], rec, kind, amount, terms, read, f.Debtor.NativeCashPostingSHA256) {
			return z, fail
		}
	}
	gate := riskNativeFundedPaidGateV7{r.Scope, r.EffectID, x.Pin.OriginalReceiptSHA256, f.NativeSourceWitnessSHA256, f.NativeTxID, pay.String()}
	if _, err := verifyRiskNativeFundedOwnedCoreV7(start, entries, index, funded, fp, &gate); err != nil {
		return z, fail
	}
	return RiskNativeVerifiedPaidFundedOriginalV7{r.Scope, r.EffectID, x.Pin.OriginalReceiptSHA256, x.Pin.NativeFactsSHA256, x.Pin.SameXIDWitnessSHA256, read.TermsSHA256, pay.String(), r.UnpaidFeeAddedRaw, ben.String(), tr.String(), true}, nil
}
