//go:build linux || darwin

package futuresv2wallet

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func stockFeeBotPositiveAttemptTestFixtureV5(t *testing.T) stockFeeBotPositiveDurableAttemptV5 {
	t.Helper()
	p, raw, _, now := stockFeeBotPositiveMatcherFixtureV5(t)
	v, e := VerifyStockFeeBotPositivePrivateRequestV5(p, raw, now)
	if e != nil {
		t.Fatal("canonical signed positive fixture", e)
	}
	d, q := stockFeeBotPositiveCommittedAdmissionFixtureV5(t, p, v, now)
	a, ok := stockFeeBotPositiveAttemptForV5(p, v, d, q, "https://127.0.0.1:5228", stockFeeBotPositiveFixtureTLSIdentityV5("server"), stockFeeBotPositiveFixtureTLSIdentityV5("writer"), stockFeeBotPositiveFixtureTLSIdentityV5("reader"), stockFeeBotPositiveFixtureTLSIdentityV5("actor"), now)
	if !ok {
		t.Fatal("independently bound signed synthetic stock attempt")
	}
	return a
}
func stockFeeBotPositiveAttemptTestDirV5(t *testing.T) string {
	t.Helper()
	d, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	return d
}
func TestStockFeeBotPositiveDurableAttemptAtomicV5(t *testing.T) {
	a := stockFeeBotPositiveAttemptTestFixtureV5(t)
	dir := stockFeeBotPositiveAttemptTestDirV5(t)
	if _, ok := readStockFeeBotPositiveAttemptV5(dir, a.Scope); ok {
		t.Fatal("missing marker")
	}
	if e := os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	}
	if e := claimStockFeeBotPositiveAttemptV5(dir, a); e != ErrAuthority {
		t.Fatal("unprivate root accepted", e)
	}
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if claimStockFeeBotPositiveAttemptV5(dir, a) == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || !verifyStockFeeBotPositiveAttemptV5(dir, a) {
		t.Fatal("only one durable winner", wins.Load())
	}
	name := filepath.Join(dir, stockFeeBotPositiveAttemptNameV5(a.Scope))
	before, e := os.ReadFile(name)
	if e != nil {
		t.Fatal(e)
	}
	for _, edit := range []func(*stockFeeBotPositiveDurableAttemptV5){
		func(b *stockFeeBotPositiveDurableAttemptV5) {
			b.RequestSHA256 = ownerModeDigestV3([]byte("new attempt"))
		},
		func(b *stockFeeBotPositiveDurableAttemptV5) { b.AdmissionTransactionID = "4294967471" },
		func(b *stockFeeBotPositiveDurableAttemptV5) {
			b.CommittedObserverSHA256 = ownerModeDigestV3([]byte("new callback"))
		},
		func(b *stockFeeBotPositiveDurableAttemptV5) { b.Scope.WorkerGeneration++; b.Commit.Scope = b.Scope },
		func(b *stockFeeBotPositiveDurableAttemptV5) {
			b.Reader.CertificateSHA256 = ownerModeDigestV3([]byte("new reader"))
		},
	} {
		b := a
		edit(&b)
		if stockFeeBotPositiveAttemptNameV5(b.Scope) != stockFeeBotPositiveAttemptNameV5(a.Scope) || claimStockFeeBotPositiveAttemptV5(dir, b) == nil || verifyStockFeeBotPositiveAttemptV5(dir, b) {
			t.Fatal("changed request/worker/proof cannot resend")
		}
	}
	after, e := os.ReadFile(name)
	if e != nil || string(before) != string(after) {
		t.Fatal("original overwritten")
	}
}
func TestStockFeeBotPositiveDurableAttemptPartialAndAliasV5(t *testing.T) {
	a := stockFeeBotPositiveAttemptTestFixtureV5(t)
	for _, mode := range []string{"partial", "symlink", "hardlink", "unsafe-mode"} {
		t.Run(mode, func(t *testing.T) {
			d := stockFeeBotPositiveAttemptTestDirV5(t)
			name := filepath.Join(d, stockFeeBotPositiveAttemptNameV5(a.Scope))
			b, ok := stockFeeBotPositiveAttemptBytesV5(a)
			if !ok {
				t.Fatal("fixture")
			}
			switch mode {
			case "partial":
				b = []byte("{")
			case "unsafe-mode":
				if os.WriteFile(name, b, 0644) != nil {
					t.Fatal("fixture")
				}
			case "symlink", "hardlink":
				other := filepath.Join(d, "other")
				if os.WriteFile(other, b, 0600) != nil {
					t.Fatal("fixture")
				}
				var e error
				if mode == "symlink" {
					e = os.Symlink(other, name)
				} else {
					e = os.Link(other, name)
				}
				if e != nil {
					t.Fatal(e)
				}
			}
			if mode == "partial" && os.WriteFile(name, b, 0600) != nil {
				t.Fatal("fixture")
			}
			if verifyStockFeeBotPositiveAttemptV5(d, a) || claimStockFeeBotPositiveAttemptV5(d, a) == nil {
				t.Fatal("incomplete or aliased original authorizes retry")
			}
		})
	}
	d := stockFeeBotPositiveAttemptTestDirV5(t)
	alias := filepath.Join(stockFeeBotPositiveAttemptTestDirV5(t), "alias")
	if os.Symlink(d, alias) != nil {
		t.Fatal("fixture")
	}
	if claimStockFeeBotPositiveAttemptV5(alias, a) == nil || verifyStockFeeBotPositiveAttemptV5(alias, a) {
		t.Fatal("symlink root accepted")
	}
}

// This valid independently signed historical reader belongs to the older
// full archived world, not the new current-return positive fixture. It
// must be refused. No network even on a faulty recovery branch.
func TestStockFeeBotPositiveDurableRecoveryDifferentWorldHeldV5(t *testing.T) {
	p, raw, _, now := stockFeeBotPositiveMatcherFixtureV5(t)
	v, e := VerifyStockFeeBotPositivePrivateRequestV5(p, raw, now)
	if e != nil {
		t.Fatal(e)
	}
	d, q := stockFeeBotPositiveCommittedAdmissionFixtureV5(t, p, v, now)
	f := newStockFeeBotOriginalPrivateFixtureV5(t)
	r, e := NewStockFeeBotPositivePrivateRecoveryV5(f.config)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	if !stockFeeBotPositiveActualRecoveryReaderV5(r, r.reader) || stockFeeBotPositiveActualRecoveryReaderV5(r, r.writer) {
		t.Fatal("actual historical TLS leaf identity")
	}
	tr, ok := r.read.http.Transport.(*http.Transport)
	if !ok {
		t.Fatal("fixed original TLS transport")
	}
	var calls atomic.Int32
	tr.DialContext = func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		return nil, errors.New("synthetic no network")
	}
	tr.DialTLSContext = func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		return nil, errors.New("synthetic no TLS")
	}
	if r.read.pins.Binding.Scope == v.Scope() {
		t.Fatal("this regression requires the independently valid distinct archive")
	}
	dir := stockFeeBotPositiveAttemptTestDirV5(t)
	m, ok := stockFeeBotPositiveAttemptForV5(p, v, d, q, r.origin, r.server, r.writer, r.reader, r.actor, now)
	if !ok || claimStockFeeBotPositiveAttemptV5(dir, m) != nil {
		t.Fatal("exact new attempt marker")
	}
	cfg := StockFeeBotPositiveDurableRecoveryConfigV5{Pins: p, DispatchPins: d, DispatchProof: q, AttemptDirectory: dir, Origin: r.origin, Server: r.server, Writer: r.writer, Reader: r.reader, NativeActor: r.actor}
	got, e := RecoverStockFeeBotPositiveDurableAttemptV5(context.Background(), cfg, raw, r)
	if _, _, ok := got.Terminal(); e == nil || ok || calls.Load() != 0 {
		t.Fatal("different valid original accepted or contacted", e, calls.Load())
	}
	cfg.AttemptDirectory = stockFeeBotPositiveAttemptTestDirV5(t)
	got, e = RecoverStockFeeBotPositiveDurableAttemptV5(context.Background(), cfg, raw, r)
	if _, _, ok := got.Terminal(); e == nil || ok || calls.Load() != 0 {
		t.Fatal("missing marker accepted or contacted")
	}
}
