//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// RestorePendingRestrictedMarket requires the dedicated sealed transcript,
// and a genuine exclusive local process lock held for the adapter lifetime.
// Both are test-only prerequisites; a local file lock is not a cross-host
// wallet owner lease. No API startup calls this constructor by default.
func RestorePendingRestrictedMarket(ctx context.Context, symbol, privateDir string, w EvidenceWriter, c *Client) (*RestrictedMarket, error) {
	if ctx == nil || c == nil || w == nil || !bookRecoverySymbol.MatchString(symbol) {
		return nil, ErrMarketScope
	}
	release, e := lockRestrictedOwner(privateDir, symbol)
	if e != nil {
		return nil, e
	}
	handed := false
	defer func() {
		if !handed {
			release()
		}
	}()
	s, e := c.fetchCompleteRecovery(ctx, symbol, true)
	if e != nil {
		return nil, e
	}
	if s.Restriction == nil || s.Seal == nil || s.Seal.ExpiresUnix <= time.Now().Unix() {
		return nil, ErrMarketWindowProof
	}
	window, e := c.CurrentRestrictedWindow(ctx, symbol)
	if e != nil || window.ID != s.Restriction.WindowID || window.Revision != s.Restriction.WindowVersion {
		return nil, ErrMarketWindowProof
	}
	b, e := restoreVerifiedBook(ctx, s, w, c, true)
	if e != nil {
		return nil, e
	}
	m, e := restrictOwnedBook(b, c, c, c)
	if e != nil {
		b.Engine.Stop()
		return nil, e
	}
	m.pendingScope = s.Restriction
	m.releaseOwner = release
	if !m.validWindow(window, time.Now()) || s.Seal.ExpiresUnix <= time.Now().Unix() || ctx.Err() != nil {
		m.Stop()
		handed = true
		return nil, ErrMarketWindowProof
	}
	m.known = &window
	handed = true
	return m, nil
}

// PendingRecovery is only the signed scoped liability/escrow summary. A
// sealed cut is not proof that obligations were paid or that markets may reopen.
func (m *RestrictedMarket) PendingRecovery() (RecoveryRestriction, bool) {
	if m == nil {
		return RecoveryRestriction{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.pendingScope == nil {
		return RecoveryRestriction{}, false
	}
	return *m.pendingScope, true
}

func lockRestrictedOwner(dir, symbol string) (func(), error) {
	if !filepath.IsAbs(dir) || !bookRecoverySymbol.MatchString(symbol) {
		return nil, ErrMarketScope
	}
	d, e := os.Lstat(dir)
	if e != nil || !d.IsDir() || d.Mode().Perm() != 0700 {
		return nil, ErrMarketScope
	}
	ds, ok := d.Sys().(*syscall.Stat_t)
	if !ok || int(ds.Uid) != os.Getuid() {
		return nil, ErrMarketScope
	}
	f, e := os.OpenFile(filepath.Join(dir, "f2-pending-owner-"+symbol+".lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, ErrMarketScope
	}
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		_ = f.Close()
		return nil, ErrMarketScope
	}
	fs, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(fs.Uid) != os.Getuid() || fs.Nlink != 1 || syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		_ = f.Close()
		return nil, ErrMarketFundingHalt
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
}
