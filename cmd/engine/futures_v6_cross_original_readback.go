package main

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

// The separate original reader is fixed to one previously admitted action
// and plan. Current role evidence never authorizes another action, and the
// historic before/after source cannot substitute for a current account.
type standardCrossNativeOriginalReaderV6 interface {
	MatchesOriginal(wallet.CrossScopeV1, string, string, string) bool
	ReadCrossNativeOriginal(context.Context, wallet.CrossNativeReadLeaseV6) (wallet.CrossNativeOriginalReadbackV6, error)
}

func verifyStandardCrossNativeOriginalV6(ctx context.Context, current *standardCrossNativeCurrentBindingV6, r standardCrossNativeOriginalReaderV6, plan, terms, before, after []byte, p wallet.CrossTransitionPinV1, beforePin, afterPin wallet.CrossWitnessPinV1) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || current == nil || !standardV3RecoveryReaderPresent(current.reader) || !standardV3RecoveryReaderPresent(r) || len(plan) == 0 || len(plan) > 16384 || len(terms) > 8192 || len(before) == 0 || len(before) > 4<<20 || len(after) == 0 || len(after) > 4<<20 {
		return nil, wallet.ErrUnknown
	}
	plan, terms, before, after = bytes.Clone(plan), bytes.Clone(terms), bytes.Clone(before), bytes.Clone(after)
	if p.HistoricalRelease != nil {
		x := *p.HistoricalRelease
		p.HistoricalRelease = &x
	}
	var q wallet.CrossReserveCancelPlanV1
	if json.Unmarshal(plan, &q) != nil || q.Scope != p.Scope || q.Scope != beforePin.Scope || q.Scope != afterPin.Scope || q.Scope != current.pin.Scope || q.Symbol != current.target || standardV2PreflightDigest(plan) != p.PlanSHA256 || !r.MatchesOriginal(q.Scope, q.Symbol, q.ActionRef, p.PlanSHA256) {
		return nil, wallet.ErrUnknown
	}
	purpose := q.Kind
	if q.Version == 2 {
		purpose = wallet.CrossNativeHistoricalCancelPurposeV6
	}
	if current.purpose != purpose {
		return nil, wallet.ErrUnknown
	}
	now := time.Now().UnixMilli()
	_, a, e := wallet.CrossNativeExpectedTargetV6(before, beforePin, q.Symbol, purpose, now)
	if e != nil {
		return nil, wallet.ErrUnknown
	}
	_, b, e := wallet.CrossNativeExpectedTargetV6(after, afterPin, q.Symbol, purpose, now)
	if e != nil {
		return nil, wallet.ErrUnknown
	}
	_, c, e := wallet.CrossNativeExpectedTargetV6(current.witness, current.pin, q.Symbol, purpose, now)
	if e != nil {
		return nil, wallet.ErrUnknown
	}
	expiry := min(a, b, c)
	readBound, stop := context.WithTimeout(ctx, 12*time.Second)
	defer stop()
	checked, finish := context.WithDeadline(readBound, time.UnixMilli(expiry))
	defer finish()
	// Current witness is independently pinned AND read twice by the actual
	// CURRENT role; neither historical image is used for this verification.
	if _, e = current.readVerified(checked); e != nil {
		return nil, wallet.ErrUnknown
	}
	read := func() (wallet.CrossNativeOriginalReadbackV6, error) {
		var z wallet.CrossNativeOriginalReadbackV6
		bounded, end := context.WithTimeout(checked, 5*time.Second)
		defer end()
		raw, e := r.ReadCrossNativeOriginal(bounded, current.lease)
		if e != nil || bounded.Err() != nil || len(raw.OriginalBytes) == 0 || len(raw.OriginalBytes) > 16384 || len(raw.BeforeRoster) == 0 || len(raw.BeforeRoster) > 4<<20 || len(raw.AfterRoster) == 0 || len(raw.AfterRoster) > 4<<20 || len(raw.BeforeHeads) == 0 || len(raw.BeforeHeads) > 65536 || len(raw.AfterHeads) == 0 || len(raw.AfterHeads) > 65536 {
			return z, wallet.ErrUnknown
		}
		raw = wallet.CrossNativeOriginalReadbackV6{OriginalBytes: bytes.Clone(raw.OriginalBytes), BeforeRoster: bytes.Clone(raw.BeforeRoster), AfterRoster: bytes.Clone(raw.AfterRoster), BeforeHeads: bytes.Clone(raw.BeforeHeads), AfterHeads: bytes.Clone(raw.AfterHeads)}
		if e = wallet.VerifyCrossNativeReserveCancelReadbackV6(plan, terms, before, after, raw, p, beforePin, afterPin, time.Now().UnixMilli()); e != nil || bounded.Err() != nil {
			return z, wallet.ErrUnknown
		}
		return raw, nil
	}
	one, e := read()
	if e != nil {
		return nil, e
	}
	two, e := read()
	if e != nil || !bytes.Equal(one.OriginalBytes, two.OriginalBytes) || !bytes.Equal(one.BeforeRoster, two.BeforeRoster) || !bytes.Equal(one.AfterRoster, two.AfterRoster) || !bytes.Equal(one.BeforeHeads, two.BeforeHeads) || !bytes.Equal(one.AfterHeads, two.AfterHeads) || checked.Err() != nil || time.Now().UnixMilli() >= expiry {
		return nil, wallet.ErrUnknown
	}
	// Only exact original bytes; never current Book adoption, ACK, submit
	// or mutation. Existing witness horizons are not extended for replay.
	return bytes.Clone(two.OriginalBytes), nil
}
