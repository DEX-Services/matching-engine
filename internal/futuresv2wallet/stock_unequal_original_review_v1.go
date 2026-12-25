package futuresv2wallet

import "bytes"

// Unequal original role envelope is independently authenticated under
// actual provisioned authority. No established unequal signing domain in
// the canonical native source; do not try the legacy V3 exit domain or
// infer actual signature approval from raw native digests.
type StockUnequalOriginalPartyProofPinV1 struct {
	Role, OwnerID, SignerRef, KeySHA256, SignatureSHA256, IndependentProofSHA256 string
}
type StockUnequalOriginalReviewPinV1 struct {
	Scope                                                                                                                      StockUnequalOriginalReadPinV1
	OriginalReadSHA256, IndependentReadProofSHA256                                                                             string
	OriginalApprovalRef, OriginalApprovalSHA256                                                                                string
	IndependentOriginalAdmissionProofSHA256, IndependentOriginalNoProtectionProofSHA256, IndependentOriginalSameXIDProofSHA256 string
	Parties                                                                                                                    [5]StockUnequalOriginalPartyProofPinV1
}

func OwnStockUnequalOriginalReviewPinV1(p StockUnequalOriginalReviewPinV1) (StockUnequalOriginalReviewPinV1, bool) {
	var z StockUnequalOriginalReviewPinV1
	s, ok := OwnStockUnequalOriginalReadPinV1(p.Scope)
	if !ok || !ownerModeIDsV3(p.OriginalApprovalRef) || !ownerModeDigestsV3(p.OriginalReadSHA256, p.IndependentReadProofSHA256, p.OriginalApprovalSHA256, p.IndependentOriginalAdmissionProofSHA256, p.IndependentOriginalNoProtectionProofSHA256, p.IndependentOriginalSameXIDProofSHA256) {
		return z, false
	}
	p.Scope = s
	refs := map[string]bool{s.OriginalCheckpointSigner.Ref: true, s.CurrentCheckpointSigner.Ref: true, s.ReadApprovalSignerRef: true}
	keys := map[string]bool{ownerModeDigestV3(s.OriginalCheckpointSigner.Key): true, ownerModeDigestV3(s.CurrentCheckpointSigner.Key): true, s.ReadApprovalKeySHA256: true}
	roles := []string{"LONG", "SHORT", "POLICY", "CLEARING", "MATCH"}
	for j, x := range p.Parties {
		if x.Role != roles[j] || !ownerModeIDsV3(x.SignerRef) || !ownerModeDigestsV3(x.KeySHA256, x.SignatureSHA256, x.IndependentProofSHA256) || refs[x.SignerRef] || keys[x.KeySHA256] {
			return z, false
		}
		refs[x.SignerRef], keys[x.KeySHA256] = true, true
	}
	return p, true
}

type StockUnequalVerifiedOriginalV1 struct {
	original                         []byte
	readSHA, planSHA, eventSHA, txID string
	preHead, postHead                ConditionalProtectionHeadV1
	current                          NativePlanVerifiedPrestateV1
	head                             ConditionalProtectionHeadV1
	expires                          int64
	immediate, valid                 bool
}

func (v StockUnequalVerifiedOriginalV1) OriginalReceipt(now int64) ([]byte, bool) {
	if !v.valid || now >= v.expires || !conditionalStockCurrentV1(v.current, now) {
		return nil, false
	}
	return bytes.Clone(v.original), true
}
func (v StockUnequalVerifiedOriginalV1) CurrentBook(now int64) (ConditionalProtectionHeadV1, []OwnerModeRecoveryBookRowV3, bool) {
	if !v.immediate || !v.valid || now >= v.expires || !conditionalStockCurrentV1(v.current, now) {
		return ConditionalProtectionHeadV1{}, nil, false
	}
	r, ok := v.current.CurrentBook(now)
	if !ok {
		return ConditionalProtectionHeadV1{}, nil, false
	}
	return v.head, r, true
}
func (v StockUnequalVerifiedOriginalV1) ObservationExpiresUnix() (int64, bool) {
	return v.expires, v.valid
}

// Private exact immutable membership tuples retained only from a
// checkpoint-verified STOCK source. No original bytes are reconstructed.
type nativeStockImmutableHistoryV1 struct {
	effects  map[string]ownerModeRecoveryEffectV3
	outcomes map[string]ownerModeRecoveryOutcomeV3
	events   map[string]ownerModeRecoveryEventV3
}

func readNativeStockImmutableHistoryV1(raw []byte) (*nativeStockImmutableHistoryV1, bool) {
	if len(raw) == 0 || len(raw) > ownerModeMaxRecoverySourceV3 {
		return nil, false
	}
	var s ownerModeRecoverySourceImageV3
	if !ownerModeReadObjectV3(raw, &s, "version", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "sourceSequence", "bookSequence", "bookSha256", "custody", "positions", "effects", "outcomes", "outbox") || s.Version != 3 || s.Effects == nil || s.Outcomes == nil || s.Outbox == nil || len(s.Effects) > 2048 || len(s.Outcomes) > 2048 || len(s.Outbox) > 2048 {
		return nil, false
	}
	h := &nativeStockImmutableHistoryV1{effects: map[string]ownerModeRecoveryEffectV3{}, outcomes: map[string]ownerModeRecoveryOutcomeV3{}, events: map[string]ownerModeRecoveryEventV3{}}
	for _, b := range s.Effects {
		var x ownerModeRecoveryEffectV3
		if !ownerModeReadObjectV3(b, &x, "effectId", "planSha256", "receiptSha256") || !atomicV3ExitID(x.EffectID) || !ownerModeDigestsV3(x.PlanSHA256, x.ReceiptSHA256) || h.effects[x.EffectID].EffectID != "" {
			return nil, false
		}
		h.effects[x.EffectID] = x
	}
	for _, b := range s.Outcomes {
		var x ownerModeRecoveryOutcomeV3
		if !ownerModeReadObjectV3(b, &x, "planSha256", "outcomeSha256") || !ownerModeDigestsV3(x.PlanSHA256, x.OutcomeSHA256) || h.outcomes[x.PlanSHA256].PlanSHA256 != "" {
			return nil, false
		}
		h.outcomes[x.PlanSHA256] = x
	}
	for _, b := range s.Outbox {
		var x ownerModeRecoveryEventV3
		if !ownerModeReadObjectV3(b, &x, "planSha256", "eventSha256") || !ownerModeDigestsV3(x.PlanSHA256, x.EventSHA256) || h.events[x.PlanSHA256].PlanSHA256 != "" {
			return nil, false
		}
		h.events[x.PlanSHA256] = x
	}
	return h, true
}
func stockHistoryRetainsV1(before, after *nativeStockImmutableHistoryV1) bool {
	if before == nil || after == nil {
		return false
	}
	for id, x := range before.effects {
		if after.effects[id] != x {
			return false
		}
	}
	for id, x := range before.outcomes {
		if after.outcomes[id] != x {
			return false
		}
	}
	for id, x := range before.events {
		if after.events[id] != x {
			return false
		}
	}
	return true
}
func unequalOriginalHistoryV1(pre, post, current *nativeStockImmutableHistoryV1, plan, receipt, event, effect string) bool {
	if !stockHistoryRetainsV1(pre, post) || !stockHistoryRetainsV1(post, current) || len(post.effects) != len(pre.effects)+1 || len(post.outcomes) != len(pre.outcomes)+1 || len(post.events) != len(pre.events)+1 {
		return false
	}
	return pre.effects[effect].EffectID == "" && pre.outcomes[plan].PlanSHA256 == "" && pre.events[plan].PlanSHA256 == "" && post.effects[effect] == (ownerModeRecoveryEffectV3{effect, plan, receipt}) && post.outcomes[plan] == (ownerModeRecoveryOutcomeV3{plan, receipt}) && post.events[plan] == (ownerModeRecoveryEventV3{plan, event})
}

// An ordinary paired close cannot modify the unrelated resting order
// roster. The native Book projection may change only because exact
// same-XID involved custody revisions change. All unrelated source lots,
// custody and effect identities remain intact; no new opening or cancel.
func unequalOriginalDeltaV1(pre NativePlanVerifiedPrestateV1, post *ownerModeRecoveryImagesV3, plan StockUnequalPairedPlanV1, postBookSeq int64) bool {
	if post == nil || len(pre.currentRows) != len(post.book) || len(pre.custody) != len(post.cust) || len(post.effects) != len(pre.effects)+1 {
		return false
	}
	affected := map[string]bool{plan.First.OwnerID: true, plan.Second.OwnerID: true, plan.Clearing.OwnerID: true}
	for id, c := range pre.custody {
		after, ok := post.cust[id]
		if !ok {
			return false
		}
		if affected[id] {
			if c.CustodyRef != after.CustodyRef || after.Version != c.Version+1 || c.CustodySHA256 == after.CustodySHA256 {
				return false
			}
		} else if c != after {
			return false
		}
	}
	changed := false
	for j, old := range pre.currentRows {
		after := post.book[j]
		expected := old
		if affected[old.Account] {
			c := post.cust[old.Account]
			expected.CustodyVersion, expected.CustodySHA256 = c.Version, c.CustodySHA256
		}
		if after != expected {
			return false
		}
		changed = changed || old != after
	}
	wantSeq := pre.pin.BookSequence
	if changed {
		wantSeq++
	}
	if postBookSeq != wantSeq {
		return false
	}
	count := 0
	for id, old := range pre.lots {
		after, exists := post.lots[id]
		if id == plan.First.LotID || id == plan.Second.LotID {
			if exists {
				if old.EntryPriceRaw != after.EntryPriceRaw || old.OriginOrderID != after.OriginOrderID {
					return false
				}
				count++
			}
			continue
		}
		if !exists || after != old {
			return false
		}
		count++
	}
	if count != len(post.lots) {
		return false
	}
	for id := range pre.effects {
		if _, ok := post.effects[id]; !ok {
			return false
		}
	}
	return true
}

// Independently authenticated original read/approval proof, original
// historical checkpoint/lease and genuine current separately verified
// source. No synthesized owner consent, stale image or old actor fallback.
func VerifyStockUnequalOriginalV1(raw []byte, p StockUnequalOriginalReviewPinV1, pre, current NativePlanVerifiedPrestateV1, now int64) (StockUnequalVerifiedOriginalV1, error) {
	var z StockUnequalVerifiedOriginalV1
	fail := ErrStockUnequalOriginalReadV1
	p, ok := OwnStockUnequalOriginalReviewPinV1(p)
	s := p.Scope
	if !ok || len(raw) == 0 || len(raw) > StockUnequalOriginalReadMaxV1 || !conditionalStockCurrentV1(current, now) || conditionalHeadV1(current) != s.Head || s.ExpiresUnix > min(current.pin.ExpiresUnix, current.checkpoint.ExpiresUnix) || current.pin.CheckpointSignerRef != s.CurrentCheckpointSigner.Ref || !bytes.Equal(current.pin.CheckpointSigner, s.CurrentCheckpointSigner.Key) || ownerModeDigestV3(slCheckpointBytesV1(current)) != s.CurrentCheckpointManifestSHA256 {
		return z, fail
	}
	raw = bytes.Clone(raw)
	if ownerModeDigestV3(raw) != p.OriginalReadSHA256 {
		return z, fail
	}
	r, e := DecodeStockUnequalOriginalReadbackV1(raw, s, now)
	if e != nil {
		return z, fail
	}
	plan, e := DecodeStockUnequalPairedPlanV1(r.PlanOriginal)
	if e != nil {
		return z, fail
	}
	receipt, e := DecodeStockUnequalPairedOriginalV1(r.PlanOriginal, r.ReceiptOriginal, r.LongLegOriginal, r.ShortLegOriginal)
	if e != nil || receipt.DecisionUnix > current.checkpoint.ObservedUnix {
		return z, fail
	}
	h := ConditionalProtectionHeadV1{plan.ReleaseRef, plan.ReleaseEpoch, plan.Symbol, plan.WriterID, plan.WriterGeneration, s.OriginalWriterLeaseSHA256, plan.CheckpointRef, plan.SourceSequence, plan.BookSequence, plan.SourceSHA256, plan.BookSHA256}
	if !conditionalStockCurrentV1(pre, receipt.DecisionUnix) || conditionalHeadV1(pre) != h || pre.pin.CheckpointSignerRef != s.OriginalCheckpointSigner.Ref || !bytes.Equal(pre.pin.CheckpointSigner, s.OriginalCheckpointSigner.Key) || ownerModeDigestV3(slCheckpointBytesV1(pre)) != s.OriginalCheckpointManifestSHA256 || pre.effects[plan.EffectID] || plan.ApprovalRef != p.OriginalApprovalRef || plan.ApprovalSHA256 != p.OriginalApprovalSHA256 || !conditionalLotMatchesV1(pre, plan.First) || !conditionalLotMatchesV1(pre, plan.Second) {
		return z, fail
	}
	c, owned := pre.custody[plan.Clearing.OwnerID]
	if !owned || c.CustodyRef != plan.Clearing.CustodyRef || c.Version != plan.Clearing.Version || c.CustodySHA256 != plan.Clearing.CustodySHA256 {
		return z, fail
	}
	var rows []conditionalSLExitProofRowV1
	if !rnDecodeV1(r.IndependentProofsOriginal, &rows, 8192) || len(rows) != 5 {
		return z, fail
	}
	owners := []string{plan.First.OwnerID, plan.Second.OwnerID, "", plan.Clearing.OwnerID, ""}
	for j, x := range rows {
		q := p.Parties[j]
		if q.Role != x.Role || q.OwnerID != owners[j] || q.OwnerID != x.OwnerID || q.SignerRef != x.SignerRef || q.KeySHA256 != x.KeySHA256 || q.SignatureSHA256 != ownerModeDigestV3(x.Signature) {
			return z, fail
		}
	}
	postHead := h
	postHead.SourceSequence, postHead.BookSequence, postHead.SourceSHA256, postHead.BookSHA256 = r.PostSourceSeq, r.PostBookSeq, ownerModeDigestV3(r.PostSourceOriginal), ownerModeDigestV3(r.PostBookOriginal)
	nativePost, ok := stockUnequalReadImageV1(r.PostSourceOriginal, r.PostBookOriginal, postHead, plan, s.PlanSHA256, ownerModeDigestV3(r.ReceiptOriginal), ownerModeDigestV3(r.EventOriginal))
	historical, historyOK := readNativeStockImmutableHistoryV1(r.PostSourceOriginal)
	if !ok || !historyOK || !unequalOriginalHistoryV1(pre.stockHistory, historical, current.stockHistory, s.PlanSHA256, ownerModeDigestV3(r.ReceiptOriginal), ownerModeDigestV3(r.EventOriginal), plan.EffectID) || !unequalOriginalDeltaV1(pre, nativePost, plan, r.PostBookSeq) {
		return z, fail
	}
	// The actual historical post image remains read-only if any current
	// sequence/hash/writer/lease differs, including a writer rotation.
	immediate := s.Head.WriterID == h.WriterID && s.Head.WriterGeneration == h.WriterGeneration && s.Head.LeaseSHA256 == h.LeaseSHA256 && s.Head.SourceSequence == r.PostSourceSeq && s.Head.BookSequence == r.PostBookSeq && s.Head.SourceSHA256 == ownerModeDigestV3(r.PostSourceOriginal) && s.Head.BookSHA256 == ownerModeDigestV3(r.PostBookOriginal) && s.Head.CheckpointRef != h.CheckpointRef && bytes.Equal(r.CurrentSourceBytes, r.PostSourceOriginal) && bytes.Equal(r.CurrentBookBytes, r.PostBookOriginal)
	return StockUnequalVerifiedOriginalV1{original: bytes.Clone(r.ReceiptOriginal), readSHA: p.OriginalReadSHA256, planSHA: s.PlanSHA256, eventSHA: ownerModeDigestV3(r.EventOriginal), txID: receipt.NativeTxID, preHead: h, postHead: postHead, current: current, head: s.Head, expires: s.ExpiresUnix, immediate: immediate, valid: true}, nil
}
