package main

import (
	"bytes"
	"context"
	"sync"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
)

// Dedicated actual unequal native original read role. Never an ordinary
// OWNER/BOT_CANCEL reader, live settlement or dispatch. The verified
// unequal post-image may build only a private read-only Book.
type standardUnequalOriginalAttempt struct {
	client            *wallet.StockUnequalOriginalClientV1
	pin               wallet.StockUnequalOriginalReviewPinV1
	original, current wallet.NativePlanVerifiedPrestateV1
}
type standardUnequalRecoveredMirror struct {
	mu       sync.Mutex
	ref      *matching.Engine
	head     wallet.ConditionalProtectionHeadV1
	original []byte
	expires  int64
}

func (m *standardUnequalRecoveredMirror) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ref != nil {
		m.ref.Stop()
		m.ref = nil
	}
}
func (m *standardUnequalRecoveredMirror) OriginalReceipt() ([]byte, bool) {
	if m == nil {
		return nil, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.original) == 0 || time.Now().UTC().Unix() >= m.expires {
		return nil, false
	}
	return bytes.Clone(m.original), true
}
func newStandardUnequalOriginalAttempt(client *wallet.StockUnequalOriginalClientV1, p wallet.StockUnequalOriginalReviewPinV1, original, current wallet.NativePlanVerifiedPrestateV1) (*standardUnequalOriginalAttempt, error) {
	p, ok := wallet.OwnStockUnequalOriginalReviewPinV1(p)
	if !ok || client == nil || !client.MatchesScope(p.Scope) || time.Now().UTC().Unix() >= p.Scope.ExpiresUnix {
		return nil, errV2LaneAuthority
	}
	return &standardUnequalOriginalAttempt{client, p, original, current}, nil
}
func (a *standardUnequalOriginalAttempt) originalReplay(ctx context.Context) ([]byte, error) {
	if a == nil || ctx == nil || ctx.Err() != nil {
		return nil, wallet.ErrUnknown
	}
	v, e := a.client.ReadAndVerifyOriginal(ctx, a.pin, a.original, a.current)
	if e != nil {
		return nil, e
	}
	r, ok := v.OriginalReceipt(time.Now().UTC().Unix())
	if !ok || ctx.Err() != nil {
		return nil, wallet.ErrUnknown
	}
	return r, nil
}
func (a *standardUnequalOriginalAttempt) read(ctx context.Context) (wallet.StockUnequalVerifiedOriginalV1, []byte, error) {
	var z wallet.StockUnequalVerifiedOriginalV1
	if a == nil || ctx == nil || ctx.Err() != nil || !a.client.MatchesScope(a.pin.Scope) {
		return z, nil, wallet.ErrUnknown
	}
	raw, e := a.client.ReadOriginal(ctx)
	if e != nil || ctx.Err() != nil || len(raw) == 0 || len(raw) > wallet.StockUnequalOriginalReadMaxV1 {
		return z, nil, wallet.ErrUnknown
	}
	raw = bytes.Clone(raw)
	v, e := wallet.VerifyStockUnequalOriginalV1(raw, a.pin, a.original, a.current, time.Now().UTC().Unix())
	if e != nil || ctx.Err() != nil {
		return z, nil, wallet.ErrUnknown
	}
	return v, raw, nil
}
func (a *standardUnequalOriginalAttempt) restoreCurrent(ctx context.Context) (*standardUnequalRecoveredMirror, error) {
	if a == nil || ctx == nil || ctx.Err() != nil {
		return nil, wallet.ErrUnknown
	}
	bound, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	checked, end := context.WithDeadline(bound, time.Unix(a.pin.Scope.ExpiresUnix, 0))
	defer end()
	v, raw, e := a.read(checked)
	if e != nil {
		return nil, e
	}
	head, rows, ok := v.CurrentBook(time.Now().UTC().Unix())
	if !ok {
		return nil, wallet.ErrUnknown
	}
	ref, e := restoreVerifiedStandardV3Book(head.Symbol, rows)
	if e != nil {
		return nil, e
	}
	again, second, e := a.read(checked)
	if e != nil || !bytes.Equal(raw, second) {
		ref.Stop()
		return nil, wallet.ErrUnknown
	}
	now := time.Now().UTC().Unix()
	current, _, actual := again.CurrentBook(now)
	o, ok := v.OriginalReceipt(now)
	q, good := again.OriginalReceipt(now)
	expires, valid := again.ObservationExpiresUnix()
	if !actual || current != head || !ok || !good || !bytes.Equal(o, q) || !valid || expires <= now || checked.Err() != nil || !a.client.MatchesScope(a.pin.Scope) {
		ref.Stop()
		return nil, wallet.ErrUnknown
	}
	return &standardUnequalRecoveredMirror{ref: ref, head: head, original: o, expires: expires}, nil
}
