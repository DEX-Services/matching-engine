//go:build linux || darwin

package futuresv2wallet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type bi2xFencedRTV8 func(*http.Request) (*http.Response, error)

func (f bi2xFencedRTV8) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func bi2xFencedFixtureV8(t *testing.T) (bi2xFencedOpenProofConfigV8, BI2XFeeBotFencedOpenPrivateSelectorV8, BI2XFeeBotVerifiedRetainedOpenV1, []byte, int64) {
	t.Helper()
	x := newBI2XCommittedAttestationFixtureV1(t)
	f := x.signed.candidate
	p := bi2xFencedOpenProofConfigV8{x.pins, f.c16, f.outer, f.proof, x.proof, "paired-native-promotion", "4294967341", "4294967340", x.document.ExpiresUnix}
	own, ok := ownBI2XFencedProofConfigV8(p)
	if !ok {
		t.Fatal("bounded same-world proof")
	}
	sel, v, e := verifyBI2XFencedOpenSelectorAtV8(own, f.now)
	if e != nil {
		t.Fatal("genuine paired signed attestation+native", e)
	}
	var saved struct {
		NativeRaw []byte `json:"nativeRaw"`
	}
	var raw bi2xFeeBotOriginalReadEvidenceV1
	if json.Unmarshal(bi2xC16PairedOriginalPaidFixtureV1, &saved) != nil || json.Unmarshal(saved.NativeRaw, &raw) != nil {
		t.Fatal("paired same-world retained original")
	}
	ret, e := json.Marshal(bi2xFeeBotNativeReturnV1{1, "BI2X_V8_BOT_OPEN_RETURN", raw.TerminalOriginalBytes, raw.NativeOutcomeOriginalBytes, raw.NativeEventOriginalBytes, raw.ArchiveSHA256, raw.ArchiveObservedMillis})
	if e != nil {
		t.Fatal(e)
	}
	got, e := v.MatchNativeReturn(ret)
	if e != nil || !bi2xFencedTerminalMatchesV8(sel, got) {
		t.Fatal("actual paired paid original", e)
	}
	return own, sel, v, ret, f.now
}
func TestBI2XFeeBotFencedPrivateExactSelectorV8(t *testing.T) {
	p, sel, _, _, now := bi2xFencedFixtureV8(t)
	raw, _ := json.Marshal(sel)
	if len(raw) > BI2XFeeBotFencedOpenPrivateSelectorMaxV8 || !strings.Contains(string(raw), "\"effectRosterSha256\"") || strings.Contains(string(raw), "leaseToken") || strings.Contains(string(raw), "readerLeaseBytes") {
		t.Fatal("selector scope")
	}
	for _, tc := range []struct {
		name string
		edit func(*bi2xFencedOpenProofConfigV8)
	}{
		{"alternate committed", func(p *bi2xFencedOpenProofConfigV8) {
			p.Committed.CommittedRowOriginal = bytes.Clone(p.Committed.CommittedRowOriginal)
			p.Committed.CommittedRowOriginal[0] ^= 1
		}},
		{"wrong attestor", func(p *bi2xFencedOpenProofConfigV8) { p.Pins.Attestor.Ref = "wrong-attestor" }},
		{"same prior XID", func(p *bi2xFencedOpenProofConfigV8) { p.PromotionXID = p.StageXID }},
		{"old signed horizon", func(p *bi2xFencedOpenProofConfigV8) { p.PromotionExpiresUnix = now / 1000 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := p
			tc.edit(&q)
			if _, _, e := verifyBI2XFencedOpenSelectorAtV8(q, now); e == nil {
				t.Fatal("accepted alternate")
			}
		})
	}
	if _, _, e := verifyBI2XFencedOpenSelectorAtV8(p, sel.ExpiresMillis); e == nil {
		t.Fatal("expired")
	}
	if _, e := NewBI2XFeeBotFencedOpenPrivateClientV8(BI2XFeeBotFencedOpenPrivateConfigV8{}); e == nil {
		t.Fatal("default off")
	}
}
func bi2xFencedTestBindingV8(stage string) BI2XFeeBotFencedAttemptBindingV8 {
	p := func(uri, cert, key string) BI2XFeeBotFencedTransportPinV8 {
		return BI2XFeeBotFencedTransportPinV8{"spiffe://fixture.local/bi2x-fenced/" + uri, ownerModeDigestV3([]byte(cert)), ownerModeDigestV3([]byte(key))}
	}
	return BI2XFeeBotFencedAttemptBindingV8{
		StageTransactionID: stage, Server: p("server", "s-cert", "s-spki"),
		Dispatch: p("dispatch", "d-cert", "d-spki"), HistoricalReader: p("reader", "r-cert", "r-spki"),
		NativeActor: p("actor", "a-cert", "a-spki"),
	}
}
func TestBI2XFeeBotFencedPrivateMarkerV8(t *testing.T) {
	p, s, _, _, _ := bi2xFencedFixtureV8(t)
	b := bi2xFencedTestBindingV8(p.StageXID)
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	// testing.TempDir's numbered child is created with 0777 subject to
	// umask. Exercise the production permission check, then provision the
	// exact 0700 directory the fixture represents.
	if e := os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	}
	if e := claimBI2XFencedAttemptV8(dir, s, b); !errors.Is(e, ErrAuthority) {
		t.Fatalf("non-private directory: %v", e)
	}
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if VerifyBI2XFeeBotFencedAttemptV8(dir, s, b) {
		t.Fatal("missing")
	}
	var n atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if claimBI2XFencedAttemptV8(dir, s, b) == nil {
				n.Add(1)
			}
		}()
	}
	wg.Wait()
	if n.Load() != 1 || !VerifyBI2XFeeBotFencedAttemptV8(dir, s, b) {
		t.Fatalf("atomic marker winners %d", n.Load())
	}
	alt := s
	alt.ExpiresMillis--
	if bi2xFencedAttemptNameV8(alt) != bi2xFencedAttemptNameV8(s) || claimBI2XFencedAttemptV8(dir, alt, b) == nil || VerifyBI2XFeeBotFencedAttemptV8(dir, alt, b) {
		t.Fatal("new horizon cannot create or read different marker")
	}
	name := filepath.Join(dir, bi2xFencedAttemptNameV8(s))
	existing, e := os.ReadFile(name)
	if e != nil {
		t.Fatal(e)
	}
	if claimBI2XFencedAttemptV8(dir, s, b) == nil {
		t.Fatal("reopen send")
	}
	again, _ := os.ReadFile(name)
	if !bytes.Equal(existing, again) {
		t.Fatal("rewritten")
	}
	for _, alternate := range []BI2XFeeBotFencedAttemptBindingV8{
		func() BI2XFeeBotFencedAttemptBindingV8 { x := b; x.StageTransactionID = "4294967339"; return x }(),
		func() BI2XFeeBotFencedAttemptBindingV8 {
			x := b
			x.HistoricalReader.CertificateSHA256 = ownerModeDigestV3([]byte("alternate certificate"))
			return x
		}(),
	} {
		if VerifyBI2XFeeBotFencedAttemptV8(dir, s, alternate) || claimBI2XFencedAttemptV8(dir, s, alternate) == nil {
			t.Fatal("alternate independent restart binding")
		}
	}
	sub, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(sub, 0700); e != nil {
		t.Fatal(e)
	}
	partial := filepath.Join(sub, bi2xFencedAttemptNameV8(s))
	if os.WriteFile(partial, []byte("{"), 0600) != nil {
		t.Fatal("partial test marker")
	}
	if VerifyBI2XFeeBotFencedAttemptV8(sub, s, b) || claimBI2XFencedAttemptV8(sub, s, b) == nil {
		t.Fatal("partial not held")
	}
	symlink := filepath.Join(sub, "alias")
	if os.Symlink(dir, symlink) != nil {
		t.Fatal("test symlink")
	}
	if VerifyBI2XFeeBotFencedAttemptV8(symlink, s, b) || claimBI2XFencedAttemptV8(symlink, s, b) == nil {
		t.Fatal("symlink parent")
	}
}
func TestBI2XFeeBotFencedPrivateOriginalV8(t *testing.T) {
	p, s, v, raw, now := bi2xFencedFixtureV8(t)
	for _, tc := range []string{"exact original", "unknown ACK", "redirect", "encoding", "oversize", "mutated original", "late ACK", "stage XID alias"} {
		t.Run(tc, func(t *testing.T) {
			calls := 0
			at := now
			b := bi2xFencedTestBindingV8(p.StageXID)
			if tc == "stage XID alias" {
				m, e := v.MatchNativeReturn(raw)
				if e != nil {
					t.Fatal(e)
				}
				b.StageTransactionID = m.Terminal.TransactionID
			}
			c := &BI2XFeeBotFencedOpenPrivateClientV8{proof: p, selector: s, binding: b, target: "https://127.0.0.1:443" + BI2XFeeBotFencedOpenPrivatePathV8, http: &http.Client{Transport: bi2xFencedRTV8(func(r *http.Request) (*http.Response, error) {
				calls++
				b, _ := io.ReadAll(r.Body)
				want, _ := json.Marshal(s)
				if r.Method != "POST" || r.GetBody != nil || r.URL.Path != BI2XFeeBotFencedOpenPrivatePathV8 || r.Header.Get("Authorization") != "" || !bytes.Equal(b, want) {
					t.Fatal("private selector ABI")
				}
				if tc == "unknown ACK" {
					return nil, errors.New("lost")
				}
				h := http.Header{"Content-Type": []string{"application/json"}}
				status := 200
				body := raw
				size := int64(len(raw))
				if tc == "redirect" {
					status = 307
					h.Set("Location", "https://127.0.0.1/other")
				}
				if tc == "encoding" {
					h.Set("Content-Encoding", "gzip")
				}
				if tc == "oversize" {
					size = BI2XFeeBotFencedOpenPrivateOriginalMaxV8 + 1
				}
				if tc == "mutated original" {
					body = bytes.Clone(raw)
					body[0] ^= 1
				}
				if tc == "late ACK" {
					at = s.ExpiresMillis
				}
				return &http.Response{StatusCode: status, Header: h, ContentLength: size, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
			}), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
			got, e := c.dispatchClaimedV8(context.Background(), s, v, func() time.Time { return time.UnixMilli(at) })
			if tc == "exact original" {
				if e != nil || !bi2xFencedTerminalMatchesV8(s, got) {
					t.Fatal(e)
				}
			} else if e == nil || len(got.TerminalOriginalBytes) > 0 {
				t.Fatal("exposed unconfirmed original", e)
			}
			if calls != 1 {
				t.Fatal("retry", calls)
			}
		})
	}
}

func TestBI2XFeeBotFencedPrivateHistoricalReaderIdentityV8(t *testing.T) {
	f := newBI2XBotPrivateFixtureV1(t)
	c, err := NewBI2XFeeBotHistoricalPrivateClientV1(f.config)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	a := c.review.Scope()
	s := BI2XFeeBotFencedOpenPrivateSelectorV8{
		ReleaseRef: a.ReleaseRef, ReleaseEpoch: a.ReleaseEpoch, Symbol: a.Symbol,
		PlanRef: a.PlanRef, OuterPlanSHA256: a.OuterPlanSHA256, NativeProofSHA256: a.NativeProofSHA256,
		RootAdmissionSHA256: a.RootSHA256, DurableChildClaimSHA256: a.DurableChildClaimSHA256,
		NativeArchiveSHA256: a.ArchiveSHA256, PromotionTransactionID: "4294967341",
	}
	b := bi2xFencedTestBindingV8("4294967340")
	b.HistoricalReader = BI2XFeeBotFencedTransportPinV8{
		f.config.TLS.WriterURI, f.config.ReaderCertificateSHA256, f.config.ReaderSPKISHA256,
	}
	if !c.MatchesFencedAttemptV8(s, b) {
		t.Fatal("fixed actual TLS historical client and independent original approval did not match")
	}
	for _, tc := range []struct {
		name string
		edit func(*BI2XFeeBotFencedOpenPrivateSelectorV8, *BI2XFeeBotFencedAttemptBindingV8)
	}{
		{"different actual reader URI", func(_ *BI2XFeeBotFencedOpenPrivateSelectorV8, b *BI2XFeeBotFencedAttemptBindingV8) {
			b.HistoricalReader.URI += "-other"
		}},
		{"different actual reader leaf", func(_ *BI2XFeeBotFencedOpenPrivateSelectorV8, b *BI2XFeeBotFencedAttemptBindingV8) {
			b.HistoricalReader.CertificateSHA256 = ownerModeDigestV3([]byte("other leaf"))
		}},
		{"different actual reader key", func(_ *BI2XFeeBotFencedOpenPrivateSelectorV8, b *BI2XFeeBotFencedAttemptBindingV8) {
			b.HistoricalReader.SPKISHA256 = ownerModeDigestV3([]byte("other SPKI"))
		}},
		{"configured dispatch is actual reader", func(_ *BI2XFeeBotFencedOpenPrivateSelectorV8, b *BI2XFeeBotFencedAttemptBindingV8) {
			b.Dispatch = b.HistoricalReader
		}},
		{"configured actor aliases reader SPKI", func(_ *BI2XFeeBotFencedOpenPrivateSelectorV8, b *BI2XFeeBotFencedAttemptBindingV8) {
			b.NativeActor.SPKISHA256 = b.HistoricalReader.SPKISHA256
		}},
		{"terminal is stage XID", func(_ *BI2XFeeBotFencedOpenPrivateSelectorV8, b *BI2XFeeBotFencedAttemptBindingV8) {
			b.StageTransactionID = a.TransactionID
		}},
		{"terminal is promotion XID", func(s *BI2XFeeBotFencedOpenPrivateSelectorV8, _ *BI2XFeeBotFencedAttemptBindingV8) {
			s.PromotionTransactionID = a.TransactionID
		}},
		{"alternate authorized plan", func(s *BI2XFeeBotFencedOpenPrivateSelectorV8, _ *BI2XFeeBotFencedAttemptBindingV8) {
			s.PlanRef += "-other"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x, y := s, b
			tc.edit(&x, &y)
			if c.MatchesFencedAttemptV8(x, y) {
				t.Fatal("mismatched restart scope")
			}
		})
	}
}
