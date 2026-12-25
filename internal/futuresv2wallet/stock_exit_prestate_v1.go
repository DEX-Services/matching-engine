package futuresv2wallet

// Exact existing ordinary zero-fee V3 source only; unequal/conditional,
// historical, fee and BI2X actors are deliberately not accepted here.
func VerifyStockExitAgainstPrestateV1(v NativePlanVerifiedPrestateV1, plan []byte, now int64) (int64, error) {
	deny := ErrOwnerModeInvalidV3
	if !conditionalStockCurrentV1(v, now) {
		return 0, deny
	}
	p, e := DecodeAtomicV3ExitPlan(plan)
	if e != nil || p.ReleaseRef != v.pin.ReleaseRef || p.ReleaseEpoch != v.pin.ReleaseEpoch || p.Symbol != v.pin.Symbol || p.WriterID != v.pin.WriterID || p.WriterGeneration != v.pin.WriterGeneration || p.CheckpointRef != v.pin.CheckpointRef || p.SourceSequence != v.pin.SourceSequence || p.BookSequence != v.pin.BookSequence || p.SourceSHA256 != v.pin.SourceSHA256 || p.BookSHA256 != v.pin.BookSHA256 || p.ObservedUnix < v.checkpoint.ObservedUnix || p.ObservedUnix > now || p.ExpiresUnix <= now || p.ExpiresUnix > min(v.pin.ExpiresUnix, v.checkpoint.ExpiresUnix) || v.effects[p.EffectID] {
		return 0, deny
	}
	c, ok := v.custody[p.First.OwnerID]
	if !ok || c.CustodyRef != p.First.CustodyRef || c.Version != p.First.CustodyVersion || c.CustodySHA256 != p.First.CustodySHA256 {
		return 0, deny
	}
	l := p.First
	if p.Kind == "CANCEL" {
		for _, r := range v.currentRows {
			if r.ID == l.OrderID && r.Account == l.OwnerID && r.Side == l.Side && r.Version == l.Version && r.RemainingRaw == l.QtyRaw && r.HeldRiskRaw == l.RiskRaw && r.HeldFeeRaw == l.FeeRaw && r.PolicyRef == l.PolicyRef && r.PolicySHA256 == l.PolicySHA256 && r.CustodyRef == l.CustodyRef && r.CustodyVersion == l.CustodyVersion && r.CustodySHA256 == l.CustodySHA256 {
				return p.ExpiresUnix, nil
			}
		}
		return 0, deny
	}
	if p.Second == nil || p.Clearing == nil || !conditionalLotMatchesV1(v, p.First) || !conditionalLotMatchesV1(v, *p.Second) {
		return 0, deny
	}
	q, ok := v.custody[p.Clearing.OwnerID]
	if !ok || q.CustodyRef != p.Clearing.CustodyRef || q.Version != p.Clearing.Version || q.CustodySHA256 != p.Clearing.CustodySHA256 {
		return 0, deny
	}
	// Only actual custody identity/revision, not funded cash proof.
	return p.ExpiresUnix, nil
}
