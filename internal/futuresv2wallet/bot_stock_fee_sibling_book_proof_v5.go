package futuresv2wallet

import (
	"bytes"
	"math"
)

// StockFeeBotSiblingBookProofV5 is only a projection comparison for one
// nontraded stock symbol whose Book changed due to release-wide custody
// updates in an already independently authenticated paid native original.
// The caller MUST independently authenticate the exact before/after raw
// originals and hashes, same native transaction, complete target source
// and exact unique maker/taker affected owner roster, native receipt
// first/last custody chain, recipients and clearing conservation. This
// routine neither authenticates those originals nor authorizes an effect.
type StockFeeBotSiblingBookProofV5 struct {
	ReleaseRef, Symbol, TargetSymbol, BeforeSHA256, AfterSHA256, TargetPreSourceSHA256, TargetPostSourceSHA256 string
	ReleaseEpoch, BeforeSequence, AfterSequence                                                                int64
	BeforeBook, AfterBook, TargetPreSource, TargetPostSource                                                   []byte
	AffectedOwners                                                                                             []string
}

func stockFeeBotSiblingCustodyV5(raw []byte, release string, epoch int64, target string) (ownerFeeRecoverySourceV5, map[string]ownerModeRecoveryCustodyV3, bool) {
	var s ownerFeeRecoverySourceV5
	if !ownerModeReadObjectV3(raw, &s, "version", "lane", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "sourceSequence", "bookSequence", "bookSha256", "custody", "positions", "feeRecipients", "effects", "feePostings", "outcomes", "outbox") ||
		s.Version != 5 || s.Lane != OwnerFeeLaneV1 || s.ReleaseRef != release || s.ReleaseEpoch != epoch || s.Symbol != target ||
		!ownerModeIDsV3(s.WriterID) || s.WriterGeneration < 1 || s.SourceSequence < 1 || s.BookSequence < 1 || !ownerModeValidDigestV3(s.BookSHA256) ||
		s.Custody == nil || len(s.Custody) == 0 || len(s.Custody) > 4096 || s.Positions == nil || len(s.Positions) > 1024 ||
		s.FeeRecipients == nil || len(s.FeeRecipients) > 4096 || s.Effects == nil || len(s.Effects) > 4096 || s.FeePostings == nil || len(s.FeePostings) > 4096 ||
		s.Outcomes == nil || len(s.Outcomes) > 2048 || s.Outbox == nil || len(s.Outbox) > 2048 {
		return s, nil, false
	}
	rows := make(map[string]ownerModeRecoveryCustodyV3, len(s.Custody))
	refs := map[string]bool{}
	for _, b := range s.Custody {
		var c ownerModeRecoveryCustodyV3
		if !ownerModeReadObjectV3(b, &c, "ownerId", "custodyRef", "version", "custodySha256") || !atomicV3ExitID(c.OwnerID) || !atomicV3ExitID(c.CustodyRef) || c.Version < 1 ||
			!ownerModeValidDigestV3(c.CustodySHA256) || rows[c.OwnerID].OwnerID != "" || refs[c.CustodyRef] {
			return s, nil, false
		}
		rows[c.OwnerID] = c
		refs[c.CustodyRef] = true
	}
	return s, rows, true
}

// Exact existing V5 native 22-field Book row shape and sorted live order
// roster. This uses the same validations as the existing native image
// verifier but binds release-wide custody to the authenticated target
// source, not to reconstructed sibling source or normalized raw bytes.
func stockFeeBotSiblingRowsV5(raw []byte, release, symbol string, epoch, seq int64, custody map[string]ownerModeRecoveryCustodyV3) ([]OwnerFeeRecoveryBookRowV5, bool) {
	var b ownerFeeRecoveryBookV5
	if !ownerModeReadObjectV3(raw, &b, "version", "lane", "releaseRef", "releaseEpoch", "symbol", "bookSequence", "orders") ||
		b.Version != 5 || b.Lane != OwnerFeeLaneV1 || b.ReleaseRef != release || b.ReleaseEpoch != epoch || b.Symbol != symbol || b.BookSequence != seq ||
		b.Orders == nil || len(b.Orders) < 1 || len(b.Orders) > 512 {
		return nil, false
	}
	rows := make([]OwnerFeeRecoveryBookRowV5, 0, len(b.Orders))
	seen := map[string]bool{}
	prior := ""
	var last, bid, ask int64
	for _, r := range b.Orders {
		var o OwnerFeeRecoveryBookRowV5
		if !ownerModeReadObjectV3(r, &o, "id", "account", "clientId", "side", "priceRaw", "maxPriceRaw", "qtyRaw", "filledRaw", "remainingRaw", "leverage", "heldRaw", "heldRiskRaw", "heldFeeRaw", "heldOpeningFeeRaw", "openingFeeTermsSha256", "createdNS", "version", "policyRef", "policySha256", "custodyRef", "custodyVersion", "custodySha256") ||
			!ownerModeIDsV3(o.ID, o.Account, o.PolicyRef, o.CustodyRef) || !ownerModeClientV3.MatchString(o.ClientID) ||
			o.ID != OwnerModeOrderIDV3(symbol, release, o.Account, o.ClientID) || seen[o.ID] ||
			!ownerModeSideV3(o.Side) || o.PriceRaw <= 0 || o.MaxPriceRaw < o.PriceRaw || (o.Side == "LONG" && o.MaxPriceRaw != o.PriceRaw) ||
			o.QtyRaw < 1 || o.FilledRaw < 0 || o.FilledRaw >= o.QtyRaw || o.RemainingRaw != o.QtyRaw-o.FilledRaw || o.Leverage < 1 || o.Leverage > 100 ||
			o.HeldRiskRaw <= 0 || o.HeldFeeRaw < 0 || o.HeldOpeningFeeRaw < 0 || o.CreatedNS <= 0 || o.CreatedNS < last || (o.CreatedNS == last && o.ID <= prior) || o.Version < 1 ||
			!ownerModeDigestsV3(o.PolicySHA256, o.CustodySHA256, o.OpeningFeeTermsSHA256) {
			return nil, false
		}
		h, ok := ownerModeRecoveryIntegerV3(o.HeldRaw)
		if !ok || h.Cmp(feeSumV1(o.HeldRiskRaw, o.HeldFeeRaw, o.HeldOpeningFeeRaw)) != 0 {
			return nil, false
		}
		c, ok := custody[o.Account]
		if !ok || c.CustodyRef != o.CustodyRef || c.Version != o.CustodyVersion || c.CustodySHA256 != o.CustodySHA256 {
			return nil, false
		}
		if o.Side == "LONG" {
			bid = max(bid, o.PriceRaw)
		} else if ask == 0 || o.PriceRaw < ask {
			ask = o.PriceRaw
		}
		last, prior = o.CreatedNS, o.ID
		seen[o.ID] = true
		rows = append(rows, o)
	}
	if ask > 0 && bid >= ask {
		return nil, false
	}
	return rows, true
}

// MatchStockFeeBotSiblingBookCustodyOnlyV5 permits exactly one sibling
// Book-sequence increment, with identical ordered order economics and
// only custody version/hash changes already witnessed in the authenticated
// target's complete pre/post release-wide custody. A custody revision can
// advance more than one (e.g. native taker reserve/fill/remainder cancel);
// the exact actual native chain is independently required by the caller.
func MatchStockFeeBotSiblingBookCustodyOnlyV5(p StockFeeBotSiblingBookProofV5) bool {
	if !ownerModeIDsV3(p.ReleaseRef) || p.ReleaseEpoch < 1 || !ownerModeStockV3(p.Symbol) || !ownerModeStockV3(p.TargetSymbol) || p.Symbol == p.TargetSymbol ||
		p.BeforeSequence < 1 || p.BeforeSequence == math.MaxInt64 || p.AfterSequence != p.BeforeSequence+1 ||
		!ownerModeDigestsV3(p.BeforeSHA256, p.AfterSHA256, p.TargetPreSourceSHA256, p.TargetPostSourceSHA256) || p.BeforeSHA256 == p.AfterSHA256 || p.TargetPreSourceSHA256 == p.TargetPostSourceSHA256 ||
		len(p.AffectedOwners) < 2 || len(p.AffectedOwners) > 65 {
		return false
	}
	for _, entry := range []struct {
		raw *[]byte
		cap int
		sha string
	}{
		{&p.BeforeBook, ownerModeMaxRecoveryBookV3, p.BeforeSHA256}, {&p.AfterBook, ownerModeMaxRecoveryBookV3, p.AfterSHA256},
		{&p.TargetPreSource, ownerFeeRecoverySourceMaxV5, p.TargetPreSourceSHA256}, {&p.TargetPostSource, ownerFeeRecoverySourceMaxV5, p.TargetPostSourceSHA256},
	} {
		if len(*entry.raw) < 1 || len(*entry.raw) > entry.cap {
			return false
		}
		*entry.raw = bytes.Clone(*entry.raw)
		if ownerModeDigestV3(*entry.raw) != entry.sha {
			return false
		}
	}
	affected := make(map[string]bool, len(p.AffectedOwners))
	for _, id := range p.AffectedOwners {
		if !ownerModeIDsV3(id) || affected[id] {
			return false
		}
		affected[id] = true
	}
	pre, old, ok := stockFeeBotSiblingCustodyV5(p.TargetPreSource, p.ReleaseRef, p.ReleaseEpoch, p.TargetSymbol)
	post, next, nok := stockFeeBotSiblingCustodyV5(p.TargetPostSource, p.ReleaseRef, p.ReleaseEpoch, p.TargetSymbol)
	if !ok || !nok || len(old) != len(next) || pre.WriterID != post.WriterID || pre.WriterGeneration != post.WriterGeneration ||
		pre.SourceSequence == math.MaxInt64 || post.SourceSequence != pre.SourceSequence+1 ||
		post.BookSequence < pre.BookSequence || post.BookSequence-pre.BookSequence > 1 ||
		(post.BookSequence == pre.BookSequence) != (post.BookSHA256 == pre.BookSHA256) {
		return false
	}
	// All release-wide owner and clearing custody identities are stable.
	// Unaffected map entries cannot change, even if absent in sibling Book.
	for id, a := range old {
		b, exists := next[id]
		if !exists || a.CustodyRef != b.CustodyRef {
			return false
		}
		if affected[id] {
			if b.Version <= a.Version || b.CustodySHA256 == a.CustodySHA256 {
				return false
			}
		} else if a != b {
			return false
		}
	}
	for id := range affected {
		if _, exists := old[id]; !exists {
			return false
		}
	}
	left, lok := stockFeeBotSiblingRowsV5(p.BeforeBook, p.ReleaseRef, p.Symbol, p.ReleaseEpoch, p.BeforeSequence, old)
	right, rok := stockFeeBotSiblingRowsV5(p.AfterBook, p.ReleaseRef, p.Symbol, p.ReleaseEpoch, p.AfterSequence, next)
	if !lok || !rok || len(left) != len(right) {
		return false
	}
	changed := false
	for i, a := range left {
		b := right[i]
		if a.CustodyVersion != b.CustodyVersion || a.CustodySHA256 != b.CustodySHA256 {
			if !affected[a.Account] || a.CustodyVersion >= b.CustodyVersion || a.CustodySHA256 == b.CustodySHA256 {
				return false
			}
			changed = true
		}
		a.CustodyVersion, b.CustodyVersion = 0, 0
		a.CustodySHA256, b.CustodySHA256 = "", ""
		if a != b {
			return false
		}
	}
	return changed
}
