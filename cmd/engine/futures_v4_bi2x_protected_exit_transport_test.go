//go:build linux || darwin

package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
)

func TestBI2XProtectedExitTransportRequiresAndConsumesExactPrivateMirror(t *testing.T) {
	a, _, _ := bi2xExitRecoveryTestAttempt(t, false, false)
	m, e := a.restoreCurrent(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	s, l, epoch := a.binding.scope, a.binding.lease, a.binding.releaseEpoch
	leaf, ca, _ := protectedTestTLSPair(t)
	cert, key := leaf("spiffe://fixture.local/bi2x-exit/matcher", false)
	cp, _ := stageTestKey(t)
	recovery, _ := stageTestKey(t)
	mark, _ := stageTestKey(t)
	reader, _ := stageTestKey(t)
	config := wallet.AtomicBI2XV4ExitClientConfig{TLS: wallet.Config{Origin: "https://127.0.0.1:1", ServerName: "127.0.0.1", WalletURI: "spiffe://fixture.local/bi2x-exit/wallet", WriterURI: "spiffe://fixture.local/bi2x-exit/matcher", Symbol: s.Symbol, Writer: s.Writer, ServerCAPEM: ca, WriterCertPEM: cert, WriterKeyPEM: key}, ServerSPKISHA256: strings.Repeat("a", 64), ReleaseRef: s.Release, ReleaseEpoch: epoch, CheckpointSignerRef: "fixture-current-checkpoint", RecoverySignerRef: "fixture-exit-recovery", MarkSignerRef: "fixture-mark", ReaderIssuerRef: "fixture-reader", MarkHostRef: "fixture-host", ReaderPolicySHA256: strings.Repeat("b", 64), CheckpointSigner: cp, RecoverySigner: recovery, MarkSigner: mark, ReaderIssuer: reader}
	bad := config
	bad.TLS.Origin = "https://8.8.8.8:443"
	bad.TLS.ServerName = "8.8.8.8"
	if c, e := wallet.NewAtomicBI2XV4ExitClient(bad); c != nil || e == nil {
		t.Fatal("public origin admitted")
	}
	c, e := wallet.NewAtomicBI2XV4ExitClient(config)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	b, e := newStandardBI2XProtectedExitTransport(s, epoch, l, c)
	if e != nil {
		t.Fatal(e)
	}
	wrong := s
	wrong.Symbol = "BTC-BI2XUSD"
	if _, e = newStandardBI2XProtectedExitTransport(wrong, epoch, l, c); e == nil {
		t.Fatal("stock role admitted")
	}
	calls := 0
	test := func(ref *matching.Engine, h standardV3TransportHead) (*standardBI2XPendingNativeExit, error) {
		calls++
		if ref == nil || h.source != m.signed.CurrentSourceSHA256 || h.book != m.signed.CurrentBookSHA256 {
			t.Fatal("wrong exact current mirror")
		}
		return nil, errV2LaneAuthority
	}
	if _, e = b.withVerifiedMirror(&standardV3RecoveredMirror{}, test); e == nil || calls != 0 {
		t.Fatal("stock mirror admitted")
	}
	if _, e = b.withVerifiedMirror(&standardBI2XRecoveredExitMirror{}, test); e == nil || calls != 0 {
		t.Fatal("invented view admitted")
	}
	expiry := m.signed.ExpiresUnix
	m.signed.ExpiresUnix = time.Now().Unix()
	if _, e = b.withVerifiedMirror(m, test); e == nil || calls != 0 {
		t.Fatal("expired view admitted")
	}
	m.signed.ExpiresUnix = expiry
	if _, e = b.withVerifiedMirror(m, test); e == nil || calls != 1 || m.ref == nil {
		t.Fatal("pre-effect refusal consumed current view")
	}
	// Test the actual frozen unknown boundary with a synthetic callback,
	// no HTTP or native database connection.
	pending := &standardBI2XPendingNativeExit{}
	got, e := b.withVerifiedMirror(m, func(*matching.Engine, standardV3TransportHead) (*standardBI2XPendingNativeExit, error) {
		calls++
		return pending, wallet.ErrUnknown
	})
	if got != pending || !errors.Is(e, wallet.ErrUnknown) || m.ref != nil || calls != 2 {
		t.Fatal("ambiguous effect not frozen")
	}
	if _, e = b.withVerifiedMirror(m, test); e == nil || calls != 2 {
		t.Fatal("consumed view reused")
	}
}
