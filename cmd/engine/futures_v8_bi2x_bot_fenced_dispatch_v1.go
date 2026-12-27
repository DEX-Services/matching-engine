//go:build linux || darwin

package main

import (
	"context"
	"sync"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

// Optional isolated runner only. Never attached to shared startup,
// dispatcher, live gate, existing owner lane or ordinary journal. The
// concrete private client creates exactly one durable immutable marker
// itself, before any send. This wrapper cannot create a second permit.
type standardBI2XBotFencedDispatchV8 struct {
	mu        sync.Mutex
	attempted bool
	selector  wallet.BI2XFeeBotFencedOpenPrivateSelectorV8
	binding   wallet.BI2XFeeBotFencedAttemptBindingV8
	dir       string
	transport *wallet.BI2XFeeBotFencedOpenPrivateClientV8
}

func newStandardBI2XBotFencedDispatchV8(enabled bool, dir string, s wallet.BI2XFeeBotFencedOpenPrivateSelectorV8, c *wallet.BI2XFeeBotFencedOpenPrivateClientV8) (*standardBI2XBotFencedDispatchV8, error) {
	b, ok := c.AttemptBindingV8(dir, s)
	if !enabled || !ok {
		return nil, wallet.ErrAuthority
	}
	// A process discovering an existing complete marker has only read-only
	// recovery; never call the transport again even when it is a new object.
	if wallet.VerifyBI2XFeeBotFencedAttemptV8(dir, s, b) {
		return &standardBI2XBotFencedDispatchV8{attempted: true, dir: dir, selector: s, binding: b}, nil
	}
	return &standardBI2XBotFencedDispatchV8{dir: dir, selector: s, binding: b, transport: c}, nil
}
func newStandardBI2XBotFencedRecoveryV8(enabled bool, dir string, s wallet.BI2XFeeBotFencedOpenPrivateSelectorV8, b wallet.BI2XFeeBotFencedAttemptBindingV8) (*standardBI2XBotFencedDispatchV8, error) {
	if !enabled || !wallet.VerifyBI2XFeeBotFencedAttemptV8(dir, s, b) {
		return nil, wallet.ErrAuthority
	}
	return &standardBI2XBotFencedDispatchV8{attempted: true, dir: dir, selector: s, binding: b}, nil
}
func (g *standardBI2XBotFencedDispatchV8) dispatch(ctx context.Context) (wallet.BI2XFeeBotNativeMatchedResultV1, error) {
	var z wallet.BI2XFeeBotNativeMatchedResultV1
	if g == nil || ctx == nil || ctx.Err() != nil {
		return z, wallet.ErrAuthority
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	b, ok := g.transport.AttemptBindingV8(g.dir, g.selector)
	if g.attempted || !ok || b != g.binding {
		return z, wallet.ErrUnknown
	}
	// Even an ambiguous claim/create or transport error consumes this process's
	// attempt. The concrete writer uses O_EXCL across processes and never
	// deletes/backfills a marker. No direct network interface is injectable.
	g.attempted = true
	m, e := g.transport.DispatchV8(ctx)
	if e != nil || ctx.Err() != nil || !wallet.VerifyBI2XFeeBotFencedAttemptV8(g.dir, g.selector, g.binding) {
		return z, wallet.ErrUnknown
	}
	return m, nil
}
func (g *standardBI2XBotFencedDispatchV8) recover(ctx context.Context, r *wallet.BI2XFeeBotHistoricalPrivateClientV1) (wallet.BI2XFeeBotNativeMatchedResultV1, error) {
	var z wallet.BI2XFeeBotNativeMatchedResultV1
	if g == nil || ctx == nil || ctx.Err() != nil {
		return z, wallet.ErrAuthority
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.attempted || !wallet.VerifyBI2XFeeBotFencedAttemptV8(g.dir, g.selector, g.binding) {
		return z, wallet.ErrAuthority
	}
	return wallet.RecoverBI2XFeeBotFencedAttemptV8(ctx, g.dir, g.selector, g.binding, r)
}
