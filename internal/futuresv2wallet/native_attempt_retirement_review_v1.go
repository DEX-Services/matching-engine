//go:build linux || darwin

package futuresv2wallet

import "bytes"

// Read-only local review only; neither an all-native zero-liability export
// nor an operator handback/retirement/activation approval. These native
// ordinary modes have no approved used-mode/release conversion.
type NativeAttemptLocalReviewV1 struct {
	Partition, Lane, ReleaseRef, Symbol                          string
	ReleaseEpoch, WriterGeneration, SourceSequence, BookSequence int64
	RetainedOriginalCount, RestingOrders, ActiveLots             int
	LocalAttemptsReconciled                                      bool
	NativeCurrentSourceVerified                                  bool
	HandbackAuthorized                                           bool
}

func (s *StockAttemptJournalV1) ReviewLocalHandbackV1(current [2]NativePlanVerifiedPrestateV1, now int64) (NativeAttemptLocalReviewV1, error) {
	var z NativeAttemptLocalReviewV1
	if s == nil || now < 1 {
		return z, ErrAuthority
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unchangedV1() || !s.rosterValidV1() || s.pending != "" {
		return z, ErrUnknown
	}
	h := conditionalHeadV1(current[0])
	for _, v := range current {
		if !v.valid || v.pin.Lane != s.pin.Lane || conditionalHeadV1(v) != h || now < v.checkpoint.ObservedUnix || now >= v.checkpoint.ExpiresUnix || now >= v.pin.ExpiresUnix || (s.pin.Lane == OwnerFeeLaneV1 && !v.cumulativeFee) {
			return z, ErrUnknown
		}
	}
	if !s.admitHeadV1(h, current) {
		return z, ErrUnknown
	}
	return NativeAttemptLocalReviewV1{Partition: NativeStockAttemptPartitionV1, Lane: s.pin.Lane, ReleaseRef: h.ReleaseRef, Symbol: h.Symbol, ReleaseEpoch: h.ReleaseEpoch, WriterGeneration: h.WriterGeneration, SourceSequence: h.SourceSequence, BookSequence: h.BookSequence, RetainedOriginalCount: len(s.entries), RestingOrders: len(current[0].currentRows), ActiveLots: len(current[0].lots), LocalAttemptsReconciled: true, NativeCurrentSourceVerified: true}, nil
}

// The V8 current checkpoint and exact current native prestate are already
// separately defined by the actual protected source. No plan, new mark or
// recovery signature is synthesized for this read-only local review.
func (s *BI2XFeeAttemptJournalV8) ReviewLocalHandbackV8(p OwnerModeRecoveryPinV3, checkpointSigner OwnerFeeSignerPinV1, cp, sig, first, second []byte, now int64) (NativeAttemptLocalReviewV1, error) {
	var z NativeAttemptLocalReviewV1
	if s == nil || len(checkpointSigner.Key) != 32 || len(p.RecoverySigner) != 32 || len(cp) == 0 || len(cp) > 8192 || len(sig) != 64 || len(first) == 0 || len(first) > BI2XFeeNativePrestateMaxV8 || len(second) != len(first) || now < 1 {
		return z, ErrAuthority
	}
	checkpointSigner.Key = bytes.Clone(checkpointSigner.Key)
	p.RecoverySigner = bytes.Clone(p.RecoverySigner)
	cp, sig, first, second = bytes.Clone(cp), bytes.Clone(sig), bytes.Clone(first), bytes.Clone(second)
	if !bytes.Equal(first, second) || !ownerModeRecoveryPinValidInScopeV3(p, ownerModeBI2XScopeV1) || p.ExpiresUnix <= now || checkpointSigner.Ref != p.CheckpointSignerRef || ownerModeDigestV3(checkpointSigner.Key) != p.CheckpointSignerSHA256 || !feeSignerPinGoodV1(checkpointSigner) {
		return z, ErrUnknown
	}
	decoded, ok := bi2xFeeCurrentCheckpointV8(cp, sig, BI2XFeeRecoveryPinV8{Current: p, CurrentCheckpointSigner: checkpointSigner}, now)
	if !ok || decoded.ExpiresUnix > p.ExpiresUnix {
		return z, ErrUnknown
	}
	r, e := DecodeBI2XFeeNativePrestateV8(first, decoded.ReleaseRef, decoded.ReleaseEpoch, decoded.Symbol, decoded.WriterID, decoded.WriterGeneration)
	if e != nil || r.SourceSequence != decoded.SourceSequence || r.BookSequence != decoded.BookSequence || r.SourceSHA256 != decoded.SourceSHA256 || r.BookSHA256 != decoded.BookSHA256 {
		return z, ErrUnknown
	}
	img, ok := parseBI2XFeeNativeImagesV8(r.SourceBytes, r.BookBytes, decoded)
	if !ok {
		return z, ErrUnknown
	}
	h := ConditionalProtectionHeadV1{p.ReleaseRef, p.ReleaseEpoch, p.Symbol, p.WriterID, p.WriterGeneration, p.LeaseSHA256, p.CurrentCheckpointRef, p.CurrentSourceSequence, p.CurrentBookSequence, p.CurrentSourceSHA256, p.CurrentBookSHA256}
	s.mu.Lock()
	defer s.mu.Unlock()
	initial, ok := s.rosterInitialV8()
	if !ok || !s.unchangedV8() || s.pending != "" || !nativeAttemptFenceAdvanceV1(initial, h, false) || s.latestHead.WriterGeneration > 0 && !nativeAttemptFenceAdvanceV1(s.latestHead, h, false) {
		return z, ErrUnknown
	}
	heads := map[string]string{}
	for _, o := range img.Source.Outcomes {
		heads[o.OuterPlanSHA256] = o.OutcomeSHA256
	}
	for sha, a := range s.entries {
		if a.outcome == nil || heads[sha] != ownerModeDigestV3(a.outcome) {
			return z, ErrUnknown
		}
	}
	return NativeAttemptLocalReviewV1{Partition: NativeBI2XAttemptPartitionV1, Lane: BI2XFeeLaneV1, ReleaseRef: h.ReleaseRef, Symbol: h.Symbol, ReleaseEpoch: h.ReleaseEpoch, WriterGeneration: h.WriterGeneration, SourceSequence: h.SourceSequence, BookSequence: h.BookSequence, RetainedOriginalCount: len(s.entries), RestingOrders: len(img.Book.Orders), ActiveLots: len(img.Source.Positions), LocalAttemptsReconciled: true, NativeCurrentSourceVerified: true}, nil
}

// Complete stock partition report, never used to activate another mode.
// Ordinary operations retain per-symbol pending isolation; a full partition
// retirement review must observe every exact independently pinned store.
func ReviewNativeStockPartitionV1(roster *NativeAttemptRosterV1, journals []*StockAttemptJournalV1, states [][2]NativePlanVerifiedPrestateV1, now int64) ([]NativeAttemptLocalReviewV1, error) {
	if roster == nil || len(journals) != 9 || len(states) != 9 || roster.pin.Partition != NativeStockAttemptPartitionV1 {
		return nil, ErrAuthority
	}
	symbols := nativeAttemptRosterSymbolsV1(roster.pin.Partition, roster.pin.Lane)
	out := make([]NativeAttemptLocalReviewV1, 0, 9)
	for i, j := range journals {
		if j == nil || !j.matchesNativeRosterV1(roster) || j.pin.Symbol != symbols[i] {
			return nil, ErrUnknown
		}
		v, e := j.ReviewLocalHandbackV1(states[i], now)
		if e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, nil
}
