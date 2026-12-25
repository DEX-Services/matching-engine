package futuresv2wallet

import (
	"encoding/json"
	"reflect"
	"sort"
	"strconv"
)

func bi2xFeeRowsV8[K comparable, V any](rows []V, key func(V) K) map[K]V {
	out := make(map[K]V, len(rows))
	for _, r := range rows {
		out[key(r)] = r
	}
	return out
}
func bi2xFeeEffectKeyV8(e, role string) string { return e + "\x00" + role }
func bi2xFeePostingKeyV8(e, role, kind string) string {
	return bi2xFeeEffectKeyV8(e, role) + "\x00" + kind
}

// Native outcome already passed the exact shared closed decoder. This
// consumer adds the independently signed *complete* pre/post image binding:
// no untouched order/lot/custody/recipient/history entry may vanish or change.
func verifyBI2XFeeRecoveryDeltaV8(v bi2xFeeRecoveryEnvelopeV8, o BI2XFeeNativeOutcomeV8, planRaw []byte) bool {
	pre, post := v.pre.Source, v.post.Source
	m, c := v.signed, v.nativeContext
	if o.Version != 8 || o.Lane != m.Lane || o.OuterPlanSHA256 != m.OuterPlanSHA256 || o.InnerPlanSHA256 != m.InnerPlanSHA256 || o.PlanRef != m.PlanRef || o.Kind != m.Kind || o.ReleaseRef != m.ReleaseRef || o.ReleaseEpoch != m.ReleaseEpoch || o.Symbol != m.Symbol || o.WriterID != c.writer || o.WriterGeneration != c.generation || o.SourceSequence != m.PostSourceSequence || o.BookSequence != m.PostBookSequence || o.DecisionUnix < v.originalAuthMillis/1000 || o.DecisionUnix < c.observed || o.DecisionUnix >= c.expires || o.DecisionUnix >= v.originalCheckpoint.ExpiresUnix || o.DecisionUnix > m.ObservedUnix {
		return false
	}
	if m.Kind != "CANCEL" {
		var p BI2XFeeCurrentRecipientProofV1
		if !ownerModeDecodeV3(v.read.CurrentRecipientProofBytes, &p, ownerFeeCurrentRecipientMaxV1) || o.DecisionUnix < p.ObservedUnix || o.DecisionUnix >= p.ExpiresUnix {
			return false
		}
	}
	orders := bi2xFeeRowsV8(pre.Orders, func(x bi2xFeeNativeOrderV8) string { return x.ID })
	lots := bi2xFeeRowsV8(pre.Positions, func(x bi2xFeeNativeLotV8) string { return x.ID })
	custody := bi2xFeeRowsV8(pre.Custody, func(x bi2xFeeNativeCustodyV8) string { return x.OwnerID })
	effects := bi2xFeeRowsV8(pre.Effects, func(x bi2xFeeNativeEffectV8) string { return bi2xFeeEffectKeyV8(x.EffectID, x.Role) })
	postings := bi2xFeeRowsV8(pre.FeePostings, func(x bi2xFeeNativePostingV8) string { return bi2xFeePostingKeyV8(x.EffectID, x.Role, x.Kind) })
	recipients := bi2xFeeRowsV8(pre.FeeRecipients, func(x bi2xFeeNativeRecipientV8) string { return x.RecipientID })
	identities := bi2xFeeRowsV8(pre.Identities, func(x bi2xFeeNativeIdentityV8) string { return x.OrderID })
	outcomes := bi2xFeeRowsV8(pre.Outcomes, func(x bi2xFeeNativeOutcomeHeadV8) string { return x.OuterPlanSHA256 })
	outbox := bi2xFeeRowsV8(pre.Outbox, func(x bi2xFeeNativeOutboxV8) string { return x.OuterPlanSHA256 })
	if _, ok := outcomes[m.OuterPlanSHA256]; ok {
		return false
	}
	if _, ok := outbox[m.OuterPlanSHA256]; ok {
		return false
	}
	var last int64
	if len(pre.Outbox) > 0 {
		last = pre.Outbox[len(pre.Outbox)-1].DispatchNo
	}
	if v.event.DispatchNo <= last || v.event.DispatchNo-last != 1 {
		return false
	}
	outcomes[m.OuterPlanSHA256] = bi2xFeeNativeOutcomeHeadV8{m.OuterPlanSHA256, m.OutcomeSHA256}
	outbox[m.OuterPlanSHA256] = bi2xFeeNativeOutboxV8{m.OuterPlanSHA256, v.event.DispatchNo, m.EventSHA256}
	actualCustody := func(owner, ref string, version int64, digest string) bool {
		v, ok := custody[owner]
		return ok && v.CustodyRef == ref && v.Revision == version && v.CustodySHA256 == digest
	}
	if m.Kind == "OPEN" {
		outer, e := DecodeBI2XFeeOpeningPlanV1(planRaw)
		if e != nil {
			return false
		}
		inner, e := DecodeBI2XAtomicPlanV1(outer.InnerPlan)
		if e != nil {
			return false
		}
		i := inner.Plan.Intent
		if !actualCustody(i.OwnerID, i.CustodyRef, i.CustodyVersion, i.CustodySHA256) {
			return false
		}
		if _, ok := identities[i.OrderID]; ok {
			return false
		}
		identities[i.OrderID] = bi2xFeeNativeIdentityV8{i.OrderID, i.OwnerID, i.ClientID, m.OuterPlanSHA256}
	} else {
		outer, e := DecodeBI2XFeeExitPlanV1(planRaw)
		if e != nil {
			return false
		}
		inner, e := DecodeBI2XAtomicExitPlanV1(outer.InnerExitPlan)
		if e != nil {
			return false
		}
		p := inner.Plan
		if !actualCustody(p.First.OwnerID, p.First.CustodyRef, p.First.CustodyVersion, p.First.CustodySHA256) || (p.Second != nil && !actualCustody(p.Second.OwnerID, p.Second.CustodyRef, p.Second.CustodyVersion, p.Second.CustodySHA256)) {
			return false
		}
	}
	// Original outcome is sorted by original effect/role, not necessarily
	// application order. Independently checked custody revisions define exact
	// per-owner execution order, including repeated-maker and taker effects.
	legs := make([]v8NativeLeg, 0, len(o.Receipts))
	for _, x := range o.Receipts {
		var r v8NativeLeg
		if json.Unmarshal(x.OriginalBytes, &r) != nil {
			return false
		}
		k := bi2xFeeEffectKeyV8(x.EffectID, x.Role)
		if _, ok := effects[k]; ok {
			return false
		}
		effects[k] = bi2xFeeNativeEffectV8{x.EffectID, x.Role, m.OuterPlanSHA256, x.OriginalSHA256}
		legs = append(legs, r)
	}
	sort.Slice(legs, func(i, j int) bool {
		if legs[i].Owner != legs[j].Owner {
			return legs[i].Owner < legs[j].Owner
		}
		return legs[i].VersionBefore < legs[j].VersionBefore
	})
	for _, r := range legs {
		old, ok := custody[r.Owner]
		if !ok || old.Revision != r.VersionBefore || old.CustodySHA256 != r.DigestBefore || old.TotalRaw != r.TotalBefore || old.HeldRaw != r.HeldBefore {
			return false
		}
		old.Revision, old.CustodySHA256, old.TotalRaw, old.HeldRaw = r.VersionAfter, r.DigestAfter, r.TotalAfter, r.HeldAfter
		custody[r.Owner] = old
		switch r.Kind {
		case "RESERVE", "CANCEL", "OPEN_FILL":
			var after bi2xFeeNativeOrderV8
			if !rnDecodeV1(r.AfterOrder, &after, 16384) || after.ID != r.Order || after.OwnerID != r.Owner {
				return false
			}
			prior, exists := orders[r.Order]
			if r.Kind == "RESERVE" {
				if exists {
					return false
				}
			} else {
				var before bi2xFeeNativeOrderV8
				if !exists || !rnDecodeV1(r.BeforeOrder, &before, 16384) || before != prior {
					return false
				}
			}
			orders[r.Order] = after
			if r.Kind == "OPEN_FILL" {
				var lot bi2xFeeNativeLotV8
				if !rnDecodeV1(r.Lot, &lot, 16384) || lot.OwnerID != r.Owner || lot.OriginOrderID != r.Order {
					return false
				}
				if _, exists := lots[lot.ID]; exists {
					return false
				}
				lots[lot.ID] = lot
			}
		case "CLOSE":
			var before, after bi2xFeeNativeLotV8
			old, exists := lots[r.LotID]
			if !exists || !rnDecodeV1(r.BeforeLot, &before, 16384) || before != old || !rnDecodeV1(r.AfterLot, &after, 16384) || after.ID != r.LotID || after.OwnerID != r.Owner {
				return false
			}
			lots[after.ID] = after
		default:
			return false
		}
	}
	recipientPosts := make([]v8NativePosting, 0, len(o.Postings))
	for _, x := range o.Postings {
		var r v8NativePosting
		if json.Unmarshal(x.OriginalBytes, &r) != nil {
			return false
		}
		k := bi2xFeePostingKeyV8(x.EffectID, x.Role, x.Kind)
		if _, ok := postings[k]; ok {
			return false
		}
		postings[k] = bi2xFeeNativePostingV8{x.EffectID, x.Role, x.Kind, r.Recipient, json.Number(strconv.FormatInt(r.Credit, 10)), x.OriginalSHA256}
		recipientPosts = append(recipientPosts, r)
	}
	// Zero amount native postings preserve their exact revision/digest; do not
	// fabricate a credit or increment. Process same-revision zeros before the
	// actual next revision, then exact chronological chain.
	sort.Slice(recipientPosts, func(i, j int) bool {
		a, b := recipientPosts[i], recipientPosts[j]
		if a.Recipient != b.Recipient {
			return a.Recipient < b.Recipient
		}
		if a.VersionBefore != b.VersionBefore {
			return a.VersionBefore < b.VersionBefore
		}
		return a.VersionAfter < b.VersionAfter
	})
	for _, r := range recipientPosts {
		old, ok := recipients[r.Recipient]
		if !ok || old.CustodyRef != r.Custody || old.ApprovalRef != r.Approval || old.ApprovalSHA256 != r.ApprovalSHA || old.Revision != r.VersionBefore || old.CustodySHA256 != r.DigestBefore || old.CreditedRaw != r.CreditBefore {
			return false
		}
		old.Revision, old.CustodySHA256, old.CreditedRaw = r.VersionAfter, r.DigestAfter, r.CreditAfter
		recipients[r.Recipient] = old
	}
	clearing := pre.Clearing
	if o.Clearing != nil {
		if len(pre.Clearing) != 1 || len(post.Clearing) != 1 {
			return false
		}
		var r struct {
			DigestBefore string `json:"clearingSha256Before"`
			DigestAfter  string `json:"clearingSha256After"`
			// SQL exact raw pool fields, validated by shared native outcome.
			ClearingBefore json.RawMessage `json:"clearingBefore"`
			ClearingAfter  json.RawMessage `json:"clearingAfter"`
		}
		if json.Unmarshal(o.Clearing.OriginalBytes, &r) != nil {
			return false
		}
		before, ok := v8PoolRead(r.ClearingBefore)
		after, good := v8PoolRead(r.ClearingAfter)
		if !ok || !good || pre.Clearing[0] != bi2xFeePoolProjectionV8(before, r.DigestBefore) {
			return false
		}
		clearing = []bi2xFeeNativeClearingV8{bi2xFeePoolProjectionV8(after, r.DigestAfter)}
	}
	return reflect.DeepEqual(custody, bi2xFeeRowsV8(post.Custody, func(x bi2xFeeNativeCustodyV8) string { return x.OwnerID })) &&
		reflect.DeepEqual(orders, bi2xFeeRowsV8(post.Orders, func(x bi2xFeeNativeOrderV8) string { return x.ID })) &&
		reflect.DeepEqual(lots, bi2xFeeRowsV8(post.Positions, func(x bi2xFeeNativeLotV8) string { return x.ID })) &&
		reflect.DeepEqual(recipients, bi2xFeeRowsV8(post.FeeRecipients, func(x bi2xFeeNativeRecipientV8) string { return x.RecipientID })) &&
		reflect.DeepEqual(clearing, post.Clearing) &&
		reflect.DeepEqual(identities, bi2xFeeRowsV8(post.Identities, func(x bi2xFeeNativeIdentityV8) string { return x.OrderID })) &&
		reflect.DeepEqual(effects, bi2xFeeRowsV8(post.Effects, func(x bi2xFeeNativeEffectV8) string { return bi2xFeeEffectKeyV8(x.EffectID, x.Role) })) &&
		reflect.DeepEqual(postings, bi2xFeeRowsV8(post.FeePostings, func(x bi2xFeeNativePostingV8) string { return bi2xFeePostingKeyV8(x.EffectID, x.Role, x.Kind) })) &&
		reflect.DeepEqual(outcomes, bi2xFeeRowsV8(post.Outcomes, func(x bi2xFeeNativeOutcomeHeadV8) string { return x.OuterPlanSHA256 })) &&
		reflect.DeepEqual(outbox, bi2xFeeRowsV8(post.Outbox, func(x bi2xFeeNativeOutboxV8) string { return x.OuterPlanSHA256 }))
}
func bi2xFeePoolProjectionV8(pool v8NativePool, digest string) bi2xFeeNativeClearingV8 {
	return bi2xFeeNativeClearingV8{pool.Owner, pool.Custody, pool.Version, json.Number(strconv.FormatInt(pool.Funded, 10)), json.Number(strconv.FormatInt(pool.Principal, 10)), json.Number(strconv.FormatInt(pool.Surplus, 10)), digest}
}
