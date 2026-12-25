package futuresv2wallet

import (
	"bytes"
	"encoding/json"
)

// Separate fixed current and original read-only paths. No checkpoint
// signing/ACK or effect submission is available through either endpoint.
const (
	CrossV6CurrentReadPath  = "/internal/v6/futures/cross/atomic/current"
	CrossV6OriginalReadPath = "/internal/v6/futures/cross/atomic/original"
	CrossV6CurrentReplyMax  = 6 << 20
	CrossV6OriginalReplyMax = 12 << 20
)

type CrossV6CurrentReadRequest struct {
	Symbol  string `json:"symbol"`
	OwnerID string `json:"ownerId"`
}
type CrossV6OriginalReadRequest struct {
	Symbol     string `json:"symbol"`
	OwnerID    string `json:"ownerId"`
	ActionRef  string `json:"actionRef"`
	PlanSHA256 string `json:"planSha256"`
}
type CrossV6CurrentReadReply struct {
	RosterBytes []byte `json:"rosterBytes"`
	HeadBytes   []byte `json:"headBytes"`
}
type CrossV6OriginalReadReply struct {
	OriginalBytes []byte `json:"originalBytes"`
	BeforeRoster  []byte `json:"beforeRoster"`
	AfterRoster   []byte `json:"afterRoster"`
	BeforeHeads   []byte `json:"beforeHeads"`
	AfterHeads    []byte `json:"afterHeads"`
}
type CrossV6ReadScope struct {
	ReleaseRef, Symbol, OwnerID, CustodyRef string
	ReleaseEpoch                            int64
}

func (s CrossV6ReadScope) Valid() bool {
	return s.ReleaseEpoch > 0 && ownerModeStockV3(s.Symbol) && ownerModeIDsV3(s.ReleaseRef, s.OwnerID, s.CustodyRef)
}
func crossV6RawRosterScope(raw []byte, s CrossV6ReadScope) (crossNativeRosterV6, bool) {
	var r crossNativeRosterV6
	if len(raw) == 0 || len(raw) > crossBytesV1 || !ownerModeReadObjectV3(raw, &r, "Version", "Scope", "CustodySHA256", "CompleteRosterSHA256", "Revision", "TotalRaw", "HeldRaw", "Orders", "Lots", "FundingHolds") || r.Version != 1 || r.Revision < 1 || !ownerModeDigestsV3(r.CustodySHA256, r.CompleteRosterSHA256) || r.Orders == nil || r.Lots == nil || r.FundingHolds == nil {
		return r, false
	}
	var scope CrossScopeV1
	if !ownerModeReadObjectV3(r.Scope, &scope, "ReleaseRef", "Lane", "Asset", "OwnerID", "CustodyRef", "FundingEvidenceRef", "FundingEvidenceSHA256", "CustodySourceSHA256", "ReleaseEpoch") || !crossScopeValidV1(scope) || scope.Lane != "STOCK_NINE" || scope.ReleaseRef != s.ReleaseRef || scope.ReleaseEpoch != s.ReleaseEpoch || scope.OwnerID != s.OwnerID || scope.CustodyRef != s.CustodyRef {
		return r, false
	}
	return r, true
}
func crossV6RawHeadsScope(raw []byte, symbol, writer, leaseSHA string, generation int64, current bool) bool {
	if len(raw) == 0 || len(raw) > 65536 {
		return false
	}
	var hs []json.RawMessage
	if json.Unmarshal(raw, &hs) != nil || len(hs) != 9 {
		return false
	}
	symbols := crossSymbolsV1("STOCK_NINE")
	found := false
	for j, b := range hs {
		var h crossNativeHeadV6
		if !ownerModeReadObjectV3(b, &h, "Symbol", "WriterID", "WriterGeneration", "LeaseSHA256", "SourceSequence", "BookSequence", "SourceSHA256", "BookSHA256") || h.Symbol != symbols[j] || !ownerModeIDsV3(h.WriterID) || h.WriterGeneration < 1 || h.SourceSequence < 1 || h.BookSequence < 1 || !ownerModeDigestsV3(h.LeaseSHA256, h.SourceSHA256, h.BookSHA256) {
			return false
		}
		if h.Symbol == symbol {
			found = true
			if current && (h.WriterID != writer || h.WriterGeneration != generation || h.LeaseSHA256 != leaseSHA) {
				return false
			}
		}
	}
	return found
}

// These bool-only checks prevent an unsigned read from exposing different
// owner/custody or writer scope. They do NOT verify an independent witness,
// a current checkpoint signature, a settlement or effect.
func ValidateCrossV6CurrentReadScope(r CrossV6CurrentReadReply, s CrossV6ReadScope, writer, leaseSHA string, generation int64) bool {
	if !s.Valid() || !ownerModeIDsV3(writer) || !ownerModeDigestsV3(leaseSHA) || generation < 1 || len(r.RosterBytes) > crossBytesV1 || len(r.HeadBytes) > 65536 {
		return false
	}
	r.RosterBytes = bytes.Clone(r.RosterBytes)
	r.HeadBytes = bytes.Clone(r.HeadBytes)
	_, ok := crossV6RawRosterScope(r.RosterBytes, s)
	return ok && crossV6RawHeadsScope(r.HeadBytes, s.Symbol, writer, leaseSHA, generation, true)
}
func ValidateCrossV6OriginalReadScope(r CrossV6OriginalReadReply, s CrossV6ReadScope, action, planSHA string) bool {
	if !s.Valid() || !ownerModeIDsV3(action) || !ownerModeDigestsV3(planSHA) || len(r.OriginalBytes) == 0 || len(r.OriginalBytes) > 16384 || len(r.BeforeRoster) > crossBytesV1 || len(r.AfterRoster) > crossBytesV1 || len(r.BeforeHeads) > 65536 || len(r.AfterHeads) > 65536 {
		return false
	}
	r = CrossV6OriginalReadReply{bytes.Clone(r.OriginalBytes), bytes.Clone(r.BeforeRoster), bytes.Clone(r.AfterRoster), bytes.Clone(r.BeforeHeads), bytes.Clone(r.AfterHeads)}
	z, ok := crossReceiptV1(r.OriginalBytes)
	if !ok || z.ReleaseRef != s.ReleaseRef || z.ReleaseEpoch != s.ReleaseEpoch || z.Symbol != s.Symbol || z.OwnerID != s.OwnerID || z.CustodyRef != s.CustodyRef || z.Lane != "STOCK_NINE" || z.Asset != "BI2XUSD" || z.ActionRef != action || z.PlanSHA256 != planSHA || !((z.Version == 1 && z.HistoricalRelease == nil && (z.Kind == "RESERVE" || z.Kind == "CANCEL")) || (z.Version == 2 && z.HistoricalRelease != nil && z.Kind == "CANCEL")) {
		return false
	}
	b, ok := crossV6RawRosterScope(r.BeforeRoster, s)
	if !ok || b.Revision != z.CustodyVersionBefore || b.CustodySHA256 != z.CustodySHA256Before || b.TotalRaw != z.TotalBeforeRaw || b.HeldRaw != z.HeldBeforeRaw {
		return false
	}
	a, ok := crossV6RawRosterScope(r.AfterRoster, s)
	if !ok || a.Revision != z.CustodyVersionAfter || a.CustodySHA256 != z.CustodySHA256After || a.TotalRaw != z.TotalAfterRaw || a.HeldRaw != z.HeldAfterRaw {
		return false
	}
	// Historical before/after heads are not the current reader lease.
	return crossV6RawHeadsScope(r.BeforeHeads, s.Symbol, "", "", 0, false) && crossV6RawHeadsScope(r.AfterHeads, s.Symbol, "", "", 0, false)
}
