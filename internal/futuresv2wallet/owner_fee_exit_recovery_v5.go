package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"math"
	"strconv"
)

const OwnerFeeExitRecoveryReadMaxV5 = 5 << 20 // exact native read-only repository response bound

// A separate fee exit signed recovery uses the original posting authority
// only for paired close, never for a mark-free no-fee cancellation. The
// original lease hash cannot be substituted with the current reader lease.
type OwnerFeeExitRecoveryPinV5 struct {
	OwnerFeeRecoveryPinV5
	OriginalRecipientSigner OwnerFeeSignerPinV1
	OriginalLeaseSHA256     string
}
type OwnerFeeExitRecoveryManifestV5 struct {
	Version               int    `json:"version"`
	Lane                  string `json:"lane"`
	SignerRef             string `json:"signerRef"`
	ReleaseRef            string `json:"releaseRef"`
	ReleaseEpoch          int64  `json:"releaseEpoch"`
	Symbol                string `json:"symbol"`
	WriterID              string `json:"writerId"`
	WriterGeneration      int64  `json:"writerGeneration"`
	CurrentCheckpointRef  string `json:"currentCheckpointRef"`
	ActionRef             string `json:"actionRef"`
	EffectID              string `json:"effectId"`
	Kind                  string `json:"kind"`
	OuterPlanSHA256       string `json:"outerPlanSha256"`
	InnerPlanSHA256       string `json:"innerPlanSha256"`
	ReceiptSHA256         string `json:"receiptSha256"`
	ConservationSHA256    string `json:"conservationSha256"`
	ReaderSHA256          string `json:"readerSha256"`
	PreSourceSequence     int64  `json:"preSourceSequence"`
	PreBookSequence       int64  `json:"preBookSequence"`
	PreSourceSHA256       string `json:"preSourceSha256"`
	PreBookSHA256         string `json:"preBookSha256"`
	PostSourceSequence    int64  `json:"postSourceSequence"`
	PostBookSequence      int64  `json:"postBookSequence"`
	PostSourceSHA256      string `json:"postSourceSha256"`
	PostBookSHA256        string `json:"postBookSha256"`
	CurrentSourceSequence int64  `json:"currentSourceSequence"`
	CurrentBookSequence   int64  `json:"currentBookSequence"`
	CurrentSourceSHA256   string `json:"currentSourceSha256"`
	CurrentBookSHA256     string `json:"currentBookSha256"`
	ObservedUnix          int64  `json:"observedUnix"`
	ExpiresUnix           int64  `json:"expiresUnix"`
}
type ownerFeeExitRecoveryReadV5 struct {
	Version               int    `json:"version"`
	Lane                  string `json:"lane"`
	ReleaseRef            string `json:"releaseRef"`
	ReleaseEpoch          int64  `json:"releaseEpoch"`
	Symbol                string `json:"symbol"`
	WriterID              string `json:"writerId"`
	WriterGeneration      int64  `json:"writerGeneration"`
	ActionRef             string `json:"actionRef"`
	EffectID              string `json:"effectId"`
	Kind                  string `json:"kind"`
	OuterPlanSHA256       string `json:"outerPlanSha256"`
	InnerPlanSHA256       string `json:"innerPlanSha256"`
	ReceiptSHA256         string `json:"receiptSha256"`
	ReceiptBytes          string `json:"receiptBytes"`
	PreSourceSequence     int64  `json:"preSourceSequence"`
	PreBookSequence       int64  `json:"preBookSequence"`
	PreSourceSHA256       string `json:"preSourceSha256"`
	PreBookSHA256         string `json:"preBookSha256"`
	PostSourceSequence    int64  `json:"postSourceSequence"`
	PostBookSequence      int64  `json:"postBookSequence"`
	PostSourceSHA256      string `json:"postSourceSha256"`
	PostBookSHA256        string `json:"postBookSha256"`
	PostSourceBytes       string `json:"postSourceBytes"`
	PostBookBytes         string `json:"postBookBytes"`
	CurrentSourceSequence int64  `json:"currentSourceSequence"`
	CurrentBookSequence   int64  `json:"currentBookSequence"`
	CurrentSourceSHA256   string `json:"currentSourceSha256"`
	CurrentBookSHA256     string `json:"currentBookSha256"`
	ConservationBytes     string `json:"conservationBytes"`
	ConservationSHA256    string `json:"conservationSha256"`
}

type OwnerFeeVerifiedExitRecoveryV5 struct {
	manifest  OwnerFeeExitRecoveryManifestV5
	receipt   []byte
	book      []OwnerFeeRecoveryBookRowV5
	immediate bool
}

func (v OwnerFeeVerifiedExitRecoveryV5) OriginalReceipt() ([]byte, bool) {
	if len(v.receipt) == 0 {
		return nil, false
	}
	return bytes.Clone(v.receipt), true
}
func (v OwnerFeeVerifiedExitRecoveryV5) ObservationExpiresUnix() (int64, bool) {
	return v.manifest.ExpiresUnix, len(v.receipt) > 0
}
func (v OwnerFeeVerifiedExitRecoveryV5) CurrentBook() (OwnerFeeExitRecoveryManifestV5, []OwnerFeeRecoveryBookRowV5, bool) {
	if !v.immediate || len(v.receipt) == 0 {
		return OwnerFeeExitRecoveryManifestV5{}, nil, false
	}
	return v.manifest, append([]OwnerFeeRecoveryBookRowV5{}, v.book...), true
}

func validFeeExitRecipientPinV5(p OwnerFeeExitRecoveryPinV5, cancel bool) bool {
	if cancel {
		return p.OriginalRecipientSigner.Ref == "" && len(p.OriginalRecipientSigner.Key) == 0 && p.OriginalLeaseSHA256 == ""
	}
	return feeSignerPinGoodV1(p.OriginalRecipientSigner) && ownerModeDigestsV3(p.OriginalLeaseSHA256) && p.OriginalRecipientSigner.Ref != p.RecoverySignerRef && p.OriginalRecipientSigner.Ref != p.CheckpointSignerRef && !bytes.Equal(p.OriginalRecipientSigner.Key, p.RecoverySigner) && ownerModeDigestV3(p.OriginalRecipientSigner.Key) != p.CheckpointSignerSHA256
}

// Verify original native receipt, independent signed current checkpoint and
// same-XID locked/allocated/custody/recipient facts under fixed fee exit scope.
// A later original result may be returned, but never a stale private Book.
func VerifyOwnerFeeExitRecoveryV5(pin OwnerFeeExitRecoveryPinV5, planRaw, readerRaw, manifestRaw, signature []byte, now int64) (OwnerFeeVerifiedExitRecoveryV5, error) {
	var z OwnerFeeVerifiedExitRecoveryV5
	deny := ErrOwnerModeInvalidV3
	if pin.Lane != OwnerFeeLaneV1 || len(pin.RecoverySigner) != 32 || (len(pin.OriginalRecipientSigner.Key) != 0 && len(pin.OriginalRecipientSigner.Key) != 32) || now < 1 || now >= pin.ExpiresUnix || len(planRaw) == 0 || len(planRaw) > 65536 || len(readerRaw) == 0 || len(readerRaw) > OwnerFeeExitRecoveryReadMaxV5 || len(manifestRaw) == 0 || len(manifestRaw) > 8192 || len(signature) != 64 {
		return z, deny
	}
	planRaw, readerRaw, manifestRaw, signature = bytes.Clone(planRaw), bytes.Clone(readerRaw), bytes.Clone(manifestRaw), bytes.Clone(signature)
	pin.RecoverySigner = bytes.Clone(pin.RecoverySigner)
	pin.OriginalRecipientSigner.Key = bytes.Clone(pin.OriginalRecipientSigner.Key)
	p, e := DecodeOwnerFeeExitPlanV1(planRaw)
	if e != nil || !ownerModeRecoveryPinValidV3(pin.OwnerModeRecoveryPinV3) {
		return z, deny
	}
	i, e := DecodeAtomicV3ExitPlan(p.InnerExitPlan)
	if e != nil || !validFeeExitRecipientPinV5(pin, i.Kind == "CANCEL") {
		return z, deny
	}
	var m OwnerFeeExitRecoveryManifestV5
	if !ownerModeDecodeV3(manifestRaw, &m, 8192) || !ed25519.Verify(pin.RecoverySigner, append([]byte(OwnerFeeExitRecoveryDomainV5), manifestRaw...), signature) || m.Version != 5 || m.Lane != pin.Lane || m.SignerRef != pin.RecoverySignerRef || m.CurrentCheckpointRef != pin.CurrentCheckpointRef || m.CurrentCheckpointRef == i.CheckpointRef || m.ReleaseRef != pin.ReleaseRef || m.ReleaseEpoch != pin.ReleaseEpoch || m.Symbol != pin.Symbol || m.WriterID != pin.WriterID || m.WriterGeneration != pin.WriterGeneration || m.ActionRef != i.ActionRef || m.EffectID != i.EffectID || m.Kind != i.Kind || m.OuterPlanSHA256 != ownerModeDigestV3(planRaw) || m.InnerPlanSHA256 != p.InnerExitPlanSHA256 || m.ReaderSHA256 != ownerModeDigestV3(readerRaw) || m.CurrentSourceSequence != pin.CurrentSourceSequence || m.CurrentBookSequence != pin.CurrentBookSequence || m.CurrentSourceSHA256 != pin.CurrentSourceSHA256 || m.CurrentBookSHA256 != pin.CurrentBookSHA256 || m.ObservedUnix < 1 || m.ObservedUnix > now || m.ExpiresUnix <= now || m.ExpiresUnix > pin.ExpiresUnix || m.ObservedUnix >= m.ExpiresUnix || i.ReleaseRef != pin.ReleaseRef || i.ReleaseEpoch != pin.ReleaseEpoch || i.Symbol != pin.Symbol || i.WriterGeneration > m.WriterGeneration || (i.WriterGeneration == m.WriterGeneration && i.WriterID != m.WriterID) {
		return z, deny
	}
	var r ownerFeeExitRecoveryReadV5
	if !ownerModeReadObjectV3(readerRaw, &r, "version", "lane", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "actionRef", "effectId", "kind", "outerPlanSha256", "innerPlanSha256", "receiptSha256", "receiptBytes", "conservationSha256", "conservationBytes", "preSourceSequence", "preBookSequence", "preSourceSha256", "preBookSha256", "postSourceSequence", "postBookSequence", "postSourceSha256", "postBookSha256", "postSourceBytes", "postBookBytes", "currentSourceSequence", "currentBookSequence", "currentSourceSha256", "currentBookSha256") || r.Version != m.Version || r.Lane != m.Lane || r.ReleaseRef != m.ReleaseRef || r.ReleaseEpoch != m.ReleaseEpoch || r.Symbol != m.Symbol || r.WriterID != m.WriterID || r.WriterGeneration != m.WriterGeneration || r.ActionRef != m.ActionRef || r.EffectID != m.EffectID || r.Kind != m.Kind || r.OuterPlanSHA256 != m.OuterPlanSHA256 || r.InnerPlanSHA256 != m.InnerPlanSHA256 || r.ReceiptSHA256 != m.ReceiptSHA256 || r.ConservationSHA256 != m.ConservationSHA256 || r.PreSourceSequence != m.PreSourceSequence || r.PreBookSequence != m.PreBookSequence || r.PreSourceSHA256 != m.PreSourceSHA256 || r.PreBookSHA256 != m.PreBookSHA256 || r.PostSourceSequence != m.PostSourceSequence || r.PostBookSequence != m.PostBookSequence || r.PostSourceSHA256 != m.PostSourceSHA256 || r.PostBookSHA256 != m.PostBookSHA256 || r.CurrentSourceSequence != m.CurrentSourceSequence || r.CurrentBookSequence != m.CurrentBookSequence || r.CurrentSourceSHA256 != m.CurrentSourceSHA256 || r.CurrentBookSHA256 != m.CurrentBookSHA256 || r.PreSourceSequence != i.SourceSequence || r.PreBookSequence != i.BookSequence || r.PreSourceSHA256 != i.SourceSHA256 || r.PreBookSHA256 != i.BookSHA256 || r.PreSourceSequence == math.MaxInt64 || r.PostSourceSequence != r.PreSourceSequence+1 || (r.PostBookSequence != r.PreBookSequence && (r.PreBookSequence == math.MaxInt64 || r.PostBookSequence != r.PreBookSequence+1)) || (r.PostBookSequence == r.PreBookSequence) != (r.PostBookSHA256 == r.PreBookSHA256) || r.PostSourceSHA256 == r.PreSourceSHA256 || r.CurrentSourceSequence < r.PostSourceSequence || r.CurrentBookSequence < r.PostBookSequence || r.CurrentBookSequence-r.PostBookSequence > r.CurrentSourceSequence-r.PostSourceSequence || (r.CurrentSourceSequence == r.PostSourceSequence && r.WriterGeneration == i.WriterGeneration && r.CurrentSourceSHA256 != r.PostSourceSHA256) || (r.CurrentBookSequence == r.PostBookSequence && r.CurrentBookSHA256 != r.PostBookSHA256) || !ownerModeDigestsV3(r.ReceiptSHA256, r.PostBookSHA256, r.PostSourceSHA256, r.ConservationSHA256) || (i.Kind == "CANCEL" && r.PostBookSequence == r.PreBookSequence) {
		return z, deny
	}
	out, ok := ownerModeRecoveryB64V3(r.ReceiptBytes, 131072)
	if !ok || ownerModeDigestV3(out) != r.ReceiptSHA256 {
		return z, deny
	}
	b, ok := ownerModeRecoveryB64V3(r.PostBookBytes, ownerModeMaxRecoveryBookV3)
	if !ok || ownerModeDigestV3(b) != r.PostBookSHA256 {
		return z, deny
	}
	s, ok := ownerModeRecoveryB64V3(r.PostSourceBytes, ownerFeeRecoverySourceMaxV5)
	if !ok || ownerModeDigestV3(s) != r.PostSourceSHA256 {
		return z, deny
	}
	w, ok := ownerModeRecoveryB64V3(r.ConservationBytes, 262144)
	if !ok || ownerModeDigestV3(w) != r.ConservationSHA256 {
		return z, deny
	}
	// Original post-image is scoped to the original writer; the supplied current
	// writer may be newer for historical evidence only. No legacy parser changes.
	imagePlan := OwnerModePlanV3{Intent: OwnerModeIntentV3{ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol}, WriterID: i.WriterID, WriterGeneration: i.WriterGeneration}
	imageRead := ownerFeeRecoveryReadV5{OuterPlanSHA256: r.OuterPlanSHA256, OutcomeSHA256: r.ReceiptSHA256, PostSourceSequence: r.PostSourceSequence, PostBookSequence: r.PostBookSequence, PostBookSHA256: r.PostBookSHA256}
	v, ok := readOwnerFeeNativeImagesModeV5(imagePlan, imageRead, b, s, true, true)
	if !ok {
		return z, deny
	}
	if !verifyFeeExitConservationV5(pin, p, i, r, planRaw, out, w, m.ObservedUnix, v) {
		return z, deny
	}
	immediate := r.CurrentSourceSequence == r.PostSourceSequence && r.CurrentBookSequence == r.PostBookSequence && r.CurrentSourceSHA256 == r.PostSourceSHA256 && r.CurrentBookSHA256 == r.PostBookSHA256 && r.WriterID == i.WriterID && r.WriterGeneration == i.WriterGeneration
	if !immediate {
		v.book = nil
	}
	return OwnerFeeVerifiedExitRecoveryV5{m, out, v.book, immediate}, nil
}

type feeExitConservationV5 struct {
	Version                                        int    `json:"version"`
	Lane                                           string `json:"lane"`
	Kind                                           string `json:"kind"`
	OuterPlanSHA256                                string `json:"outerPlanSha256"`
	InnerPlanSHA256                                string `json:"innerPlanSha256"`
	ReceiptSHA256                                  string `json:"receiptSha256"`
	Legs, Postings, RecipientHeads, RecipientTails []json.RawMessage
	CurrentRecipientProofBytes                     *string `json:"currentRecipientProofBytes"`
	CurrentRecipientProofSHA256                    *string `json:"currentRecipientProofSha256"`
	CurrentRecipientSignerRef                      *string `json:"currentRecipientSignerRef"`
	CurrentRecipientSignerKeySHA256                *string `json:"currentRecipientSignerKeySha256"`
	CurrentRecipientSignature                      *string `json:"currentRecipientSignature"`
}

func verifyFeeExitConservationV5(pin OwnerFeeExitRecoveryPinV5, p OwnerFeeExitPlanV1, i AtomicV3ExitPlan, r ownerFeeExitRecoveryReadV5, planRaw, out, wRaw []byte, observed int64, v *ownerFeeImagesV5) bool {
	var w feeExitConservationV5
	nullable := map[string]bool{"currentRecipientProofBytes": true, "currentRecipientProofSha256": true, "currentRecipientSignerRef": true, "currentRecipientSignerKeySha256": true, "currentRecipientSignature": true}
	if !feeReadOutcomeObjectV1(wRaw, &w, []string{"version", "lane", "kind", "outerPlanSha256", "innerPlanSha256", "receiptSha256", "legs", "postings", "recipientHeads", "recipientTails", "currentRecipientProofBytes", "currentRecipientProofSha256", "currentRecipientSignerRef", "currentRecipientSignerKeySha256", "currentRecipientSignature"}, nullable) || w.Version != 5 || w.Lane != OwnerFeeLaneV1 || w.Kind != i.Kind || w.OuterPlanSHA256 != r.OuterPlanSHA256 || w.InnerPlanSHA256 != r.InnerPlanSHA256 || w.ReceiptSHA256 != r.ReceiptSHA256 || w.Legs == nil || w.Postings == nil || w.RecipientHeads == nil || w.RecipientTails == nil || len(w.Legs) > 2 || len(w.Postings) > 4 || len(w.RecipientHeads) > 4 || len(w.RecipientTails) > 4 {
		return false
	}
	var clock struct {
		DecisionUnix int64 `json:"decisionUnix"`
	}
	if json.Unmarshal(out, &clock) != nil || clock.DecisionUnix > observed {
		return false
	}
	var current *VerifiedOwnerFeeExitRecipientsV1
	if i.Kind == "CANCEL" {
		if w.CurrentRecipientProofBytes != nil || w.CurrentRecipientProofSHA256 != nil || w.CurrentRecipientSignerRef != nil || w.CurrentRecipientSignerKeySHA256 != nil || w.CurrentRecipientSignature != nil || len(w.RecipientHeads) != 0 || len(w.RecipientTails) != 0 {
			return false
		}
	} else {
		if w.CurrentRecipientProofBytes == nil || w.CurrentRecipientProofSHA256 == nil || w.CurrentRecipientSignerRef == nil || w.CurrentRecipientSignerKeySHA256 == nil || w.CurrentRecipientSignature == nil || *w.CurrentRecipientSignerRef != pin.OriginalRecipientSigner.Ref || *w.CurrentRecipientSignerKeySHA256 != ownerModeDigestV3(pin.OriginalRecipientSigner.Key) {
			return false
		}
		pr, ok := ownerModeRecoveryB64V3(*w.CurrentRecipientProofBytes, ownerFeeCurrentRecipientMaxV1)
		if !ok || ownerModeDigestV3(pr) != *w.CurrentRecipientProofSHA256 {
			return false
		}
		sig, ok := ownerModeRecoveryB64V3(*w.CurrentRecipientSignature, 64)
		if !ok || len(sig) != 64 {
			return false
		}
		verified, e := VerifyOwnerFeeExitCurrentRecipientsV1(planRaw, pr, sig, pin.OriginalRecipientSigner, pin.OriginalLeaseSHA256, clock.DecisionUnix)
		if e != nil {
			return false
		}
		current = &verified
	}
	receipt, e := DecodeOwnerFeeExitReceiptV1(out, planRaw, current)
	if e != nil || receipt.DecisionUnix != clock.DecisionUnix || len(receipt.Legs) != len(w.Legs) || len(receipt.Postings) != len(w.Postings) || v.effectCount != 1 || v.postingCount != len(w.Postings) || !v.events[r.OuterPlanSHA256] {
		return false
	}
	kind := "exit-close"
	if i.Kind == "CANCEL" {
		kind = "exit-cancel"
	}
	if !v.matchEffect(i.EffectID, kind, "", r.OuterPlanSHA256, r.ReceiptSHA256) {
		return false
	}
	if !feeExitVerifyLegFactV5(w.Legs[0], receipt.Legs[0], i, i.First, receipt, v) {
		return false
	}
	if i.Kind != "CANCEL" {
		if !feeExitVerifyLegFactV5(w.Legs[1], receipt.Legs[1], i, *i.Second, receipt, v) {
			return false
		}
		c, ok := v.custody[i.Clearing.OwnerID]
		if !ok || c.CustodyRef != i.Clearing.CustodyRef || c.Version != receipt.PoolVersionAfter || c.CustodySHA256 == i.Clearing.CustodySHA256 {
			return false
		}
	}
	heads, ok := feeRecoveryHeadsV5(w.RecipientHeads)
	if !ok {
		return false
	}
	tails, ok := feeRecoveryHeadsV5(w.RecipientTails)
	if !ok {
		return false
	}
	if current == nil {
		return len(heads) == 0 && len(tails) == 0 && len(w.Postings) == 0
	}
	if len(heads) != len(current.heads) || len(tails) != len(heads) {
		return false
	}
	live := map[string]OwnerFeeRecipientHeadV1{}
	last := ""
	for _, h := range heads {
		id := h.Recipient.RecipientID
		if id <= last || current.heads[id] != h {
			return false
		}
		live[id] = h
		last = id
	}
	for j, f := range w.Postings {
		var fact struct {
			OriginalSHA256  string          `json:"originalSha256"`
			RecipientBefore json.RawMessage `json:"recipientBefore"`
			RecipientAfter  json.RawMessage `json:"recipientAfter"`
		}
		var posting OwnerFeeRecipientPostingV1
		original := receipt.Postings[j]
		if !ownerModeReadObjectV3(f, &fact, "originalSha256", "recipientBefore", "recipientAfter") || fact.OriginalSHA256 != original.OriginalSHA256 || json.Unmarshal(original.OriginalBytes, &posting) != nil {
			return false
		}
		before, ok := feeRecoveryHeadsV5([]json.RawMessage{fact.RecipientBefore})
		if !ok {
			return false
		}
		after, ok := feeRecoveryHeadsV5([]json.RawMessage{fact.RecipientAfter})
		if !ok {
			return false
		}
		old, ok := live[posting.RecipientID]
		if !ok || old != before[0] {
			return false
		}
		tail := old
		tail.CreditedRaw = posting.CreditedAfterRaw
		tail.Recipient.CustodyVersion = posting.CustodyVersionAfter
		tail.Recipient.CustodySHA256 = posting.CustodySHA256After
		if tail != after[0] {
			return false
		}
		live[posting.RecipientID] = tail
		actual := v.postings[(ownerFeeImagePostingV5{EffectID: i.EffectID, Role: posting.Role, Kind: posting.Kind}).key()]
		if actual != (ownerFeeImagePostingV5{EffectID: i.EffectID, Role: posting.Role, Kind: posting.Kind, RecipientID: posting.RecipientID, CustodyRef: posting.CustodyRef, CreditRaw: posting.CreditRaw, VersionAfter: posting.CustodyVersionAfter, OuterPlanSHA256: r.OuterPlanSHA256, PostingSHA256: original.OriginalSHA256}) {
			return false
		}
	}
	last = ""
	for _, h := range tails {
		id := h.Recipient.RecipientID
		if id <= last || live[id] != h || v.recipients[i.Symbol+"\x00"+id].head() != h {
			return false
		}
		last = id
	}
	return true
}

// These fixed snake_case records are PostgreSQL to_jsonb of the native
// locked composite and actual table/view rows. Match numeric literals and
// bytea text exactly; do not remarshal them into a purported native hash.
type feeExitFactObjectV5 map[string]json.RawMessage

func feeExitFactReadV5(raw []byte, nullable map[string]bool, keys ...string) (feeExitFactObjectV5, bool) {
	var x feeExitFactObjectV5
	ok := feeReadOutcomeObjectV1(raw, &x, keys, nullable)
	return x, ok
}
func (x feeExitFactObjectV5) str(k string) string {
	var s string
	if json.Unmarshal(x[k], &s) != nil {
		return ""
	}
	return s
}
func (x feeExitFactObjectV5) num(k string, n int64) bool {
	return string(x[k]) == strconv.FormatInt(n, 10)
}
func (x feeExitFactObjectV5) decimal(k, s string) bool {
	_, ok := feeDecimal38V1(s)
	return ok && string(x[k]) == s
}
func (x feeExitFactObjectV5) isNull(k string) bool {
	return bytes.Equal(bytes.TrimSpace(x[k]), []byte("null"))
}
func (x feeExitFactObjectV5) text(k, s string) bool {
	var q string
	return len(x[k]) > 0 && !x.isNull(k) && json.Unmarshal(x[k], &q) == nil && q == s
}
func feeExitFactLockedV5(raw []byte, l AtomicV3ExitLeg, qty, basis, risk, fee int64, receipt OwnerFeeExitLegReceiptV1) bool {
	x, ok := feeExitFactReadV5(raw, nil, "owner_id", "order_id", "lot_id", "side", "version", "qty_raw", "risk_raw", "fee_raw", "entry_notional_raw", "policy_ref", "policy_digest", "custody_ref", "custody_digest", "custody_version", "total_before", "held_before")
	return ok && x.text("owner_id", l.OwnerID) && x.text("order_id", l.OrderID) && x.text("lot_id", l.LotID) && x.text("side", l.Side) && x.num("version", l.Version) && x.num("qty_raw", qty) && x.num("entry_notional_raw", basis) && x.num("risk_raw", risk) && x.num("fee_raw", fee) && x.text("policy_ref", l.PolicyRef) && x.text("policy_digest", `\x`+l.PolicySHA256) && x.text("custody_ref", l.CustodyRef) && x.text("custody_digest", `\x`+l.CustodySHA256) && x.num("custody_version", l.CustodyVersion) && x.decimal("total_before", receipt.TotalBeforeRaw) && x.decimal("held_before", receipt.HeldBeforeRaw)
}
func feeExitFactCustodyV5(raw []byte, p AtomicV3ExitPlan, l AtomicV3ExitLeg, version int64, total, held string) (string, bool) {
	x, ok := feeExitFactReadV5(raw, nil, "release_ref", "release_epoch", "owner_id", "asset", "custody_ref", "independent_funding_evidence_ref", "total_raw", "held_raw", "revision")
	ref := x.str("independent_funding_evidence_ref")
	return ref, ok && atomicV3ExitID(ref) && x.text("release_ref", p.ReleaseRef) && x.num("release_epoch", p.ReleaseEpoch) && x.text("owner_id", l.OwnerID) && x.text("asset", "BI2XUSD") && x.text("custody_ref", l.CustodyRef) && x.num("revision", version) && x.decimal("total_raw", total) && x.decimal("held_raw", held)
}
func feeExitVerifyLegFactV5(raw []byte, original OwnerFeeOriginalV1, p AtomicV3ExitPlan, l AtomicV3ExitLeg, receipt OwnerFeeExitReceiptV1, v *ownerFeeImagesV5) bool {
	var r OwnerFeeExitLegReceiptV1
	var f struct {
		OriginalSHA256                                                                                string `json:"originalSha256"`
		LockedLeg, AllocatedLeg, CustodyBefore, CustodyAfter, ActualRemainingLot, ActualCanceledOrder json.RawMessage
	}
	if !feeReadOutcomeObjectV1(raw, &f, []string{"originalSha256", "lockedLeg", "allocatedLeg", "custodyBefore", "custodyAfter", "actualRemainingLot", "actualCanceledOrder"}, map[string]bool{"actualRemainingLot": true, "actualCanceledOrder": true}) || f.OriginalSHA256 != original.OriginalSHA256 || json.Unmarshal(original.OriginalBytes, &r) != nil || !feeExitFactLockedV5(f.LockedLeg, l, l.QtyRaw, l.EntryNotionalRaw, l.RiskRaw, l.FeeRaw, r) || !feeExitFactLockedV5(f.AllocatedLeg, l, r.QtyRaw, r.EntryNotionalRaw, r.RiskReleasedRaw, r.PositionFeeReleasedRaw, r) {
		return false
	}
	first, ok := feeExitFactCustodyV5(f.CustodyBefore, p, l, r.CustodyVersionBefore, r.TotalBeforeRaw, r.HeldBeforeRaw)
	second, good := feeExitFactCustodyV5(f.CustodyAfter, p, l, r.CustodyVersionAfter, r.TotalAfterRaw, r.HeldAfterRaw)
	if !ok || !good || first != second || v.custody[l.OwnerID] != (ownerModeRecoveryCustodyV3{l.OwnerID, l.CustodyRef, r.CustodyVersionAfter, r.CustodySHA256After}) {
		return false
	}
	null := func(raw []byte) bool { return bytes.Equal(bytes.TrimSpace(raw), []byte("null")) }
	if p.Kind == "CANCEL" {
		if !null(f.ActualRemainingLot) || v.orders[l.OrderID].ID != "" {
			return false
		}
		x, ok := feeExitFactReadV5(f.ActualCanceledOrder, nil, "order_id", "plan_ref", "release_ref", "release_epoch", "symbol", "owner_id", "client_id", "side", "policy_ref", "policy_digest", "time_in_force", "limit_raw", "max_price_raw", "leverage", "qty_raw", "filled_raw", "remaining_raw", "canceled_raw", "risk_raw", "fee_raw", "created_ns", "version", "state", "opening_fee_raw")
		if !ok || !x.text("order_id", l.OrderID) || !atomicV3ExitID(x.str("plan_ref")) || !x.text("release_ref", p.ReleaseRef) || !x.num("release_epoch", p.ReleaseEpoch) || !x.text("symbol", p.Symbol) || !x.text("owner_id", l.OwnerID) || !ownerModeClientV3.MatchString(x.str("client_id")) || l.OrderID != OwnerModeOrderIDV3(p.Symbol, p.ReleaseRef, l.OwnerID, x.str("client_id")) || !x.text("side", l.Side) || !x.text("policy_ref", l.PolicyRef) || !x.text("policy_digest", `\x`+l.PolicySHA256) || !x.text("time_in_force", "GTC") || !x.text("state", "CANCELED") || !x.num("remaining_raw", 0) || !x.num("canceled_raw", l.QtyRaw) || !x.num("risk_raw", 0) || !x.num("fee_raw", 0) || !x.num("opening_fee_raw", 0) || !x.num("version", receipt.CanceledVersion) {
			return false
		}
		n := func(k string) (int64, bool) {
			v, e := strconv.ParseInt(string(x[k]), 10, 64)
			return v, e == nil && x.num(k, v)
		}
		qty, qok := n("qty_raw")
		filled, fok := n("filled_raw")
		price, pok := n("limit_raw")
		maxPrice, mok := n("max_price_raw")
		lev, lok := n("leverage")
		created, cok := n("created_ns")
		return qok && fok && pok && mok && lok && cok && qty >= l.QtyRaw && filled >= 0 && filled == qty-l.QtyRaw && price > 0 && maxPrice >= price && (l.Side != "LONG" || price == maxPrice) && lev >= 1 && lev <= 100 && created > 0
	}
	if !null(f.ActualCanceledOrder) {
		return false
	}
	if p.Kind == "WHOLE_PAIRED_CLOSE" {
		return null(f.ActualRemainingLot) && v.lots[l.LotID].ID == ""
	}
	if p.Kind != "PARTIAL_PAIRED_CLOSE" || receipt.Slice == nil {
		return false
	}
	slice := receipt.Slice.Long
	if l.Side == "SHORT" {
		slice = receipt.Slice.Short
	}
	lot, ok := v.lots[l.LotID]
	if !ok || lot.Account != l.OwnerID || lot.OriginOrderID != l.OrderID || lot.Side != l.Side || lot.QtyRaw != slice.QuantityAfter || lot.Version != slice.LotVersionAfter || lot.RiskRaw != slice.RiskAfter || lot.FeeRaw != slice.FeeAfter || string(lot.EntryNotionalRaw) != strconv.FormatInt(slice.BasisAfter, 10) {
		return false
	}
	x, ok := feeExitFactReadV5(f.ActualRemainingLot, map[string]bool{"effect_id": true}, "lot_id", "origin_order_id", "effect_id", "release_ref", "release_epoch", "symbol", "owner_id", "side", "qty_raw", "entry_price_raw", "entry_notional_raw", "risk_raw", "fee_raw", "version")
	return ok && x.isNull("effect_id") && x.text("lot_id", l.LotID) && x.text("origin_order_id", l.OrderID) && x.text("release_ref", p.ReleaseRef) && x.num("release_epoch", p.ReleaseEpoch) && x.text("symbol", p.Symbol) && x.text("owner_id", l.OwnerID) && x.text("side", l.Side) && x.num("qty_raw", lot.QtyRaw) && x.num("entry_price_raw", lot.EntryPriceRaw) && x.num("entry_notional_raw", slice.BasisAfter) && x.num("risk_raw", lot.RiskRaw) && x.num("fee_raw", lot.FeeRaw) && x.num("version", lot.Version)
}
