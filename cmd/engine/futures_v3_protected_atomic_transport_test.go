package main

import (
	"errors"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"strings"
	"testing"
	"time"
)

func TestStandardV3ProtectedTransportRequiresExactVerifiedPrivateView(t *testing.T) {
	// Actual private Book reconstruction from existing signed synthetic native
	// evidence. TLS material here is synthetic and no connection is opened.
	a, _, _ := v3RecoveryTestAttempt(t, false, false)
	m, e := a.restoreCurrent(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	s, l, epoch := a.binding.scope, a.binding.lease, a.binding.releaseEpoch
	leaf, ca, _ := protectedTestTLSPair(t)
	cert, key := leaf("spiffe://fixture.local/v3/matcher", false)
	pk, _ := stageTestKey(t)
	rk, _ := stageTestKey(t)
	cfg := wallet.AtomicV3ClientConfig{TLS: wallet.Config{Origin: "https://127.0.0.1:1", ServerName: "127.0.0.1", WalletURI: "spiffe://fixture.local/v3/wallet", WriterURI: "spiffe://fixture.local/v3/matcher", Symbol: s.Symbol, Writer: s.Writer, ServerCAPEM: ca, WriterCertPEM: cert, WriterKeyPEM: key}, ServerSPKISHA256: strings.Repeat("a", 64), ReleaseRef: s.Release, ReleaseEpoch: epoch, CheckpointSignerRef: "fixture-pre-signer", RecoverySignerRef: "fixture-current-signer", CheckpointSigner: pk, RecoverySigner: rk}
	for _, bad := range []struct{ origin, name string }{{"https://8.8.8.8:443", "8.8.8.8"}, {"https://wallet.example.invalid:443", "wallet.example.invalid"}, {"https://127.0.0.1", "127.0.0.1"}, {"https://127.0.0.1:01", "127.0.0.1"}, {"https://[::1]:443", "::1"}} {
		x := cfg
		x.TLS.Origin, x.TLS.ServerName = bad.origin, bad.name
		if c, e := wallet.NewAtomicV3Client(x); e == nil || c != nil {
			if c != nil {
				c.Close()
			}
			t.Fatal("unapproved target constructed")
		}
	}
	client, e := wallet.NewAtomicV3Client(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	if _, e := newStandardV3ProtectedTransport(s, epoch, l, nil); e == nil {
		t.Fatal("nil role admitted")
	}
	wrong := s
	wrong.Release = "wrong-release"
	if _, e := newStandardV3ProtectedTransport(wrong, epoch, l, client); e == nil {
		t.Fatal("wrong role scope admitted")
	}
	b, e := newStandardV3ProtectedTransport(s, epoch, l, client)
	if e != nil {
		t.Fatal(e)
	}
	calls := 0
	check := func(ref *matching.Engine, h standardV3TransportHead) (*standardV3PendingNativeDecision, error) {
		calls++
		if ref == nil || h.source != m.signed.CurrentSourceSHA256 || h.book != m.signed.CurrentBookSHA256 {
			t.Fatal("not exact signed current mirror")
		}
		return nil, errV2LaneAuthority
	}
	if _, e := b.withVerifiedMirror(nil, check); e == nil || calls != 0 {
		t.Fatal("nil view accepted")
	}
	if _, e := b.withVerifiedMirror(&standardV3RecoveredMirror{}, check); e == nil || calls != 0 {
		t.Fatal("invented view accepted")
	}
	originalExpiry := m.signed.ExpiresUnix
	m.signed.ExpiresUnix = time.Now().Unix()
	if _, e := b.withVerifiedMirror(m, check); e == nil || calls != 0 {
		t.Fatal("stale mirror accepted")
	}
	m.signed.ExpiresUnix = originalExpiry
	if _, e := b.withVerifiedMirror(m, check); e == nil || calls != 1 || m.ref == nil {
		t.Fatal("pre-dispatch refusal consumed legitimate view")
	}
	// Test only the actual consumption boundary without an HTTP request. An
	// unresolved callback consumes the view and never permits reuse.
	pending := &standardV3PendingNativeDecision{kind: "OPEN"}
	got, e := b.withVerifiedMirror(m, func(*matching.Engine, standardV3TransportHead) (*standardV3PendingNativeDecision, error) {
		calls++
		return pending, wallet.ErrUnknown
	})
	if got != pending || !errors.Is(e, wallet.ErrUnknown) || m.ref != nil || calls != 2 {
		t.Fatal("pending did not close prior private mirror")
	}
	if _, e := b.withVerifiedMirror(m, check); e == nil || calls != 2 {
		t.Fatal("consumed mirror reused")
	}
}
