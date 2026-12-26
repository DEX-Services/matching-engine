package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"
)

type stockFeeBotOriginalPrivateFixtureV5 struct {
	config StockFeeBotOriginalPrivateClientConfigV5
	raw    []byte
	server *x509.Certificate
}

// Only the separately signed current review/checkpoint horizons are made
// fresh in the synthetic world. Paid historical execution, old registry,
// enrollment, original economic/fee proofs and all retained digests still
// come from the previously verified canonical signed fixture. No network.
func newStockFeeBotOriginalPrivateFixtureV5(t *testing.T) stockFeeBotOriginalPrivateFixtureV5 {
	t.Helper()
	f := makeStockFeeBotOriginalProofMaterialV5(t)
	now := time.Now().UTC().Unix()
	var cp OwnerFeeCheckpointManifestV5
	if json.Unmarshal(f.R.CurrentCheckpointOriginal, &cp) != nil {
		t.Fatal("missing actual fixture current checkpoint")
	}
	cp.ObservedUnix, cp.ExpiresUnix = now-1, now+120
	f.R.CurrentCheckpointOriginal = feeRecoveryTestRawV5(t, cp)
	f.R.CurrentCheckpointSignature = ed25519.Sign(f.CPKey, append([]byte(OwnerFeeCheckpointDomainV5), f.R.CurrentCheckpointOriginal...))
	f.Pin.Approval.Current.CheckpointSHA256 = ownerModeDigestV3(f.R.CurrentCheckpointOriginal)
	f.Pin.Approval.Current.CheckpointSignatureSHA256 = ownerModeDigestV3(f.R.CurrentCheckpointSignature)
	f.Pin.Approval.ApprovedUntilUnix = now + 90
	f.A.Current = f.Pin.Approval.Current
	f.A.ObservedUnix, f.A.ExpiresUnix = now, now+90
	p, r, a, s := f.exact(t)
	v, e := VerifyStockFeeBotRetainedOriginalV5(p, r, a, s, now)
	if term, _, ok := v.Terminal(); e != nil || !ok || term.PaidFeeRaw != "67500" || len(term.ChildLots) != 1 {
		t.Fatal("fresh synthetic current review of paid retained original", e)
	}
	h := p.Approval.Current.Head
	cfg, reader := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/stock/v5-bot-original-reader", 93, h.WriterID, h.Symbol)
	serverCfg, server := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/stock/v5-bot-original-server", 94, h.WriterID, h.Symbol)
	_, writer := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/stock/v5-native-writer", 95, h.WriterID, h.Symbol)
	_, actor := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/stock/v5-native-bot-actor", 96, h.WriterID, h.Symbol)
	cfg.WalletURI = server.URI
	cert, e := tls.X509KeyPair(serverCfg.WriterCertPEM, serverCfg.WriterKeyPEM)
	if e != nil || cert.Leaf == nil {
		t.Fatal("synthetic server leaf", e)
	}
	id := func(v StockActorNativeTLSIdentityV1) StockFeeBotOriginalTLSIdentityV5 {
		return StockFeeBotOriginalTLSIdentityV5{v.URI, v.CertificateSHA256, v.SPKISHA256}
	}
	return stockFeeBotOriginalPrivateFixtureV5{StockFeeBotOriginalPrivateClientConfigV5{TLS: cfg, Pins: p, ApprovalOriginal: a, ApprovalSignature: s,
		ServerCertificateSHA256: server.CertificateSHA256, ServerSPKISHA256: server.SPKISHA256, ReaderCertificateSHA256: reader.CertificateSHA256, ReaderSPKISHA256: reader.SPKISHA256,
		NativeWriter: id(writer), NativeActor: id(actor)}, r, cert.Leaf}
}
func stockFeeBotOriginalPrivateResponseV5(raw []byte) *http.Response {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}, "Cache-Control": []string{"private, no-store"}}, Body: io.NopCloser(bytes.NewReader(raw)), ContentLength: int64(len(raw))}
}

func TestStockFeeBotOriginalPrivateExactTwoPaidHistoricalReadsV5(t *testing.T) {
	f := newStockFeeBotOriginalPrivateFixtureV5(t)
	c, e := NewStockFeeBotOriginalPrivateClientV5(f.config)
	if e != nil {
		t.Fatal("exact constructor", e)
	}
	defer c.Close()
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 || tr.Proxy != nil || !tr.DisableCompression || c.http.CheckRedirect == nil {
		t.Fatal("transport safeguards")
	}
	state := tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{f.server}, VerifiedChains: [][]*x509.Certificate{{f.server}}}
	if e = tr.TLSClientConfig.VerifyConnection(state); e != nil {
		t.Fatal("exact synthetic server", e)
	}
	state.Version = tls.VersionTLS12
	if tr.TLSClientConfig.VerifyConnection(state) == nil {
		t.Fatal("TLS downgrade")
	}
	state.Version = tls.VersionTLS13
	state.VerifiedChains = nil
	if tr.TLSClientConfig.VerifyConnection(state) == nil {
		t.Fatal("unverified chain")
	}
	state.VerifiedChains = [][]*x509.Certificate{{f.server}}
	wrong, e := tls.X509KeyPair(f.config.TLS.WriterCertPEM, f.config.TLS.WriterKeyPEM)
	if e != nil {
		t.Fatal(e)
	}
	state.PeerCertificates = []*x509.Certificate{wrong.Leaf}
	if tr.TLSClientConfig.VerifyConnection(state) == nil {
		t.Fatal("wrong peer")
	}
	if !errors.Is(c.http.CheckRedirect(&http.Request{}, nil), http.ErrUseLastResponse) {
		t.Fatal("redirect was not held")
	}
	expected := feeRecoveryTestRawV5(t, StockFeeBotOriginalPrivateRequestV5{c.approval.Current.Head.Symbol, c.approval.PlanRef, c.pins.Approval.ApprovalSHA256})
	// Mutate external config after construction: every original signer pin,
	// approval and transport body has been snapshotted, not borrowed.
	f.config.ApprovalOriginal[0] ^= 1
	f.config.ApprovalSignature[0] ^= 1
	f.config.Pins.Approval.Reviewer.Key[0] ^= 1
	f.config.Pins.Approval.CurrentCheckpoint.Key[0] ^= 1
	f.config.Pins.Enrollment.Policy.Key[0] ^= 1
	f.config.Pins.Enrollment.Grant.Key[0] ^= 1
	f.config.Pins.Binding.Binding.Key[0] ^= 1
	f.config.Pins.Registry.Claim.Key[0] ^= 1
	for id, k := range f.config.Pins.NativeOwners {
		k.Key[0] ^= 1
		delete(f.config.Pins.NativeOwners, id)
	}
	f.config.TLS.WriterCertPEM[0] ^= 1
	f.config.TLS.WriterKeyPEM[0] ^= 1
	f.config.TLS.ServerCAPEM[0] ^= 1
	calls := 0
	c.http.Transport = atomicV3TestRoundTripper(func(q *http.Request) (*http.Response, error) {
		calls++
		raw, e := io.ReadAll(q.Body)
		if e != nil || q.Method != http.MethodPost || q.URL.String() != "https://127.0.0.1:1"+StockFeeBotOriginalPrivatePathV5 || q.GetBody != nil || !bytes.Equal(raw, expected) || q.Header.Get("Content-Type") != "application/json" || len(q.Header) != 1 || q.ContentLength != int64(len(expected)) || len(q.TransferEncoding) != 0 {
			t.Fatal("wrong fixed selector / ambient authority", e)
		}
		return stockFeeBotOriginalPrivateResponseV5(f.raw), nil
	})
	v, e := c.ReadAndVerifyHistoricalOriginal(context.Background())
	term, sha, ok := v.Terminal()
	if e != nil || !ok || calls != 2 || sha != ownerModeDigestV3(f.raw) || term.FilledRaw != 100000000 || term.CanceledRaw != 200000000 || term.PaidFeeRaw != "67500" || term.ChildPaidFeeRaw != "45000" || len(term.ChildLots) != 1 {
		t.Fatal("exact retained paid read", e, calls)
	}
	initial := term.ChildLots[0].RiskRaw
	term.ChildLots[0].RiskRaw++
	term, _, _ = v.Terminal()
	if term.ChildLots[0].RiskRaw != initial {
		t.Fatal("mutated terminal readback")
	}
	c.Close()
	if _, e = c.ReadAndVerifyHistoricalOriginal(context.Background()); e == nil || calls != 2 {
		t.Fatal("closed client attempted request")
	}
}

func TestStockFeeBotOriginalPrivateIdentityApprovalRefusalV5(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func(*testing.T, *StockFeeBotOriginalPrivateClientConfigV5)
	}{
		{"writer-reader-URI", func(t *testing.T, c *StockFeeBotOriginalPrivateClientConfigV5) { c.NativeWriter.URI = c.TLS.WriterURI }},
		{"actor-server-SPKI", func(t *testing.T, c *StockFeeBotOriginalPrivateClientConfigV5) {
			c.NativeActor.SPKISHA256 = c.ServerSPKISHA256
		}},
		{"writer-actor-leaf", func(t *testing.T, c *StockFeeBotOriginalPrivateClientConfigV5) {
			c.NativeWriter.CertificateSHA256 = c.NativeActor.CertificateSHA256
		}},
		{"missing-actual-excluded-role", func(t *testing.T, c *StockFeeBotOriginalPrivateClientConfigV5) {
			c.NativeActor = StockFeeBotOriginalTLSIdentityV5{}
		}},
		{"reviewer-key-genuine-reissued-TLS-client", func(t *testing.T, c *StockFeeBotOriginalPrivateClientConfigV5) {
			cfg, id := actorNativeTLSFixtureV1(t, c.TLS.WriterURI, 240, c.TLS.Writer, c.TLS.Symbol)
			c.TLS.WriterCertPEM, c.TLS.WriterKeyPEM = cfg.WriterCertPEM, cfg.WriterKeyPEM
			c.ReaderSPKISHA256, c.ReaderCertificateSHA256 = id.SPKISHA256, id.CertificateSHA256
		}},
		{"registry-key-server", func(t *testing.T, c *StockFeeBotOriginalPrivateClientConfigV5) {
			d, _ := x509.MarshalPKIXPublicKey(c.Pins.Registry.Claim.Key)
			c.ServerSPKISHA256 = ownerModeDigestV3(d)
		}},
		{"maker-key-native-writer", func(t *testing.T, c *StockFeeBotOriginalPrivateClientConfigV5) {
			for id, k := range c.Pins.NativeOwners {
				if id != c.Pins.Binding.Scope.Root.OwnerID {
					d, _ := x509.MarshalPKIXPublicKey(k.Key)
					c.NativeWriter.SPKISHA256 = ownerModeDigestV3(d)
					break
				}
			}
		}},
		{"current-CP-as-actor", func(t *testing.T, c *StockFeeBotOriginalPrivateClientConfigV5) {
			d, _ := x509.MarshalPKIXPublicKey(c.Pins.Approval.CurrentCheckpoint.Key)
			c.NativeActor.SPKISHA256 = ownerModeDigestV3(d)
		}},
		{"independent-proof-alias", func(t *testing.T, c *StockFeeBotOriginalPrivateClientConfigV5) {
			c.Pins.Registry.Child = c.Pins.Registry.Physical
		}},
		{"binding-pin-ref-not-same", func(t *testing.T, c *StockFeeBotOriginalPrivateClientConfigV5) {
			c.Pins.Binding.Grant.Ref = "different-grant-ref"
		}},
		{"current-CP-repeated-ref-different-key", func(t *testing.T, c *StockFeeBotOriginalPrivateClientConfigV5) {
			c.Pins.Approval.CurrentCheckpoint.Ref = c.Pins.Enrollment.Checkpoint.Ref
		}},
		{"client-leaf-pin-mismatch", func(t *testing.T, c *StockFeeBotOriginalPrivateClientConfigV5) {
			c.ReaderCertificateSHA256 = ownerModeDigestV3([]byte("other-leaf"))
		}},
		{"public-origin", func(t *testing.T, c *StockFeeBotOriginalPrivateClientConfigV5) {
			c.TLS.Origin = "https://8.8.8.8:443"
			c.TLS.ServerName = "8.8.8.8"
		}},
		{"query-origin", func(t *testing.T, c *StockFeeBotOriginalPrivateClientConfigV5) { c.TLS.Origin += "?other=1" }},
		{"wrong-symbol", func(t *testing.T, c *StockFeeBotOriginalPrivateClientConfigV5) { c.TLS.Symbol = "BI2X-BI2XUSD" }},
		{"wrong-writer", func(t *testing.T, c *StockFeeBotOriginalPrivateClientConfigV5) { c.TLS.Writer = "different-writer" }},
		{"wrong-signed-role", func(t *testing.T, c *StockFeeBotOriginalPrivateClientConfigV5) {
			var a StockFeeBotOriginalApprovalV5
			_ = json.Unmarshal(c.ApprovalOriginal, &a)
			a.ReaderRole = StockFeeBotNativeExecutorRoleV5
			c.ApprovalOriginal = feeRecoveryTestRawV5(t, a)
			k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{240}, 32))
			c.ApprovalSignature = ed25519.Sign(k, append([]byte(StockFeeBotOriginalReviewDomainV5), c.ApprovalOriginal...))
			c.Pins.Approval.ApprovalSHA256 = ownerModeDigestV3(c.ApprovalOriginal)
		}},
		{"wrong-approval-signature", func(t *testing.T, c *StockFeeBotOriginalPrivateClientConfigV5) { c.ApprovalSignature[0] ^= 1 }},
		{"expired-config", func(t *testing.T, c *StockFeeBotOriginalPrivateClientConfigV5) {
			c.Pins.Approval.ApprovedUntilUnix = time.Now().UTC().Unix()
		}},
		{"genuine-historical-signed-approval-expired", func(t *testing.T, c *StockFeeBotOriginalPrivateClientConfigV5) {
			p, _, a, s := makeStockFeeBotOriginalProofMaterialV5(t).exact(t)
			c.Pins, c.ApprovalOriginal, c.ApprovalSignature = p, a, s
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newStockFeeBotOriginalPrivateFixtureV5(t)
			tt.edit(t, &f.config)
			if c, e := NewStockFeeBotOriginalPrivateClientV5(f.config); e == nil || c != nil {
				t.Fatal("invalid historical authority constructor accepted")
			}
		})
	}
}

func TestStockFeeBotOriginalPrivateReadRefusalV5(t *testing.T) {
	for _, tt := range []struct {
		name     string
		calls    int
		response func(int, []byte) (*http.Response, error)
	}{
		{"rejected-no-retry", 1, func(_ int, b []byte) (*http.Response, error) {
			r := stockFeeBotOriginalPrivateResponseV5(b)
			r.StatusCode = 403
			return r, nil
		}},
		{"redirect-no-fallback", 1, func(_ int, b []byte) (*http.Response, error) {
			r := stockFeeBotOriginalPrivateResponseV5(b)
			r.StatusCode = 302
			r.Header.Set("Location", "https://127.0.0.1:1/internal/v5/owner")
			return r, nil
		}},
		{"unknown-first-read-no-retry", 1, func(_ int, _ []byte) (*http.Response, error) { return nil, errors.New("synthetic read lost") }},
		{"wrong-media-type", 1, func(_ int, b []byte) (*http.Response, error) {
			r := stockFeeBotOriginalPrivateResponseV5(b)
			r.Header.Set("Content-Type", "application/json; charset=utf-8")
			return r, nil
		}},
		{"missing-no-store", 1, func(_ int, b []byte) (*http.Response, error) {
			r := stockFeeBotOriginalPrivateResponseV5(b)
			r.Header.Del("Cache-Control")
			return r, nil
		}},
		{"compressed", 1, func(_ int, b []byte) (*http.Response, error) {
			r := stockFeeBotOriginalPrivateResponseV5(b)
			r.Header.Set("Content-Encoding", "gzip")
			return r, nil
		}},
		{"set-cookie", 1, func(_ int, b []byte) (*http.Response, error) {
			r := stockFeeBotOriginalPrivateResponseV5(b)
			r.Header.Set("Set-Cookie", "synthetic=none")
			return r, nil
		}},
		{"oversized-header", 1, func(_ int, b []byte) (*http.Response, error) {
			r := stockFeeBotOriginalPrivateResponseV5(b)
			r.ContentLength = StockFeeBotOriginalPrivateMaxOriginalV5 + 1
			return r, nil
		}},
		{"wrong-original-actor-role", 1, func(_ int, b []byte) (*http.Response, error) {
			var r StockFeeBotOriginalReadV5
			_ = json.Unmarshal(b, &r)
			r.ReaderRole = StockFeeBotNativeExecutorRoleV5
			raw, _ := json.Marshal(r)
			return stockFeeBotOriginalPrivateResponseV5(raw), nil
		}},
		{"wrong-event-original-byte", 1, func(_ int, b []byte) (*http.Response, error) {
			var r StockFeeBotOriginalReadV5
			_ = json.Unmarshal(b, &r)
			r.EventOriginal[0] ^= 1
			raw, _ := json.Marshal(r)
			return stockFeeBotOriginalPrivateResponseV5(raw), nil
		}},
		{"second-byte-different-even-semantically-same", 2, func(n int, b []byte) (*http.Response, error) {
			if n == 2 {
				b = append(bytes.Clone(b), ' ')
			}
			return stockFeeBotOriginalPrivateResponseV5(b), nil
		}},
		{"unknown-second-read", 2, func(n int, b []byte) (*http.Response, error) {
			if n == 2 {
				return nil, errors.New("synthetic second read failed")
			}
			return stockFeeBotOriginalPrivateResponseV5(b), nil
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newStockFeeBotOriginalPrivateFixtureV5(t)
			c, e := NewStockFeeBotOriginalPrivateClientV5(f.config)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			calls := 0
			c.http.Transport = atomicV3TestRoundTripper(func(*http.Request) (*http.Response, error) { calls++; return tt.response(calls, f.raw) })
			v, e := c.ReadAndVerifyHistoricalOriginal(context.Background())
			if _, _, ok := v.Terminal(); e == nil || ok || calls != tt.calls {
				t.Fatal("invalid native read yielded result or retry", e, calls)
			}
		})
	}
	f := newStockFeeBotOriginalPrivateFixtureV5(t)
	c, e := NewStockFeeBotOriginalPrivateClientV5(f.config)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	calls := 0
	c.http.Transport = atomicV3TestRoundTripper(func(*http.Request) (*http.Response, error) {
		calls++
		return stockFeeBotOriginalPrivateResponseV5(f.raw), nil
	})
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if _, e = c.ReadAndVerifyHistoricalOriginal(ctx); e == nil || calls != 0 {
		t.Fatal("canceled ctx sent a read")
	}
	c.approval.ExpiresUnix = time.Now().UTC().Unix()
	if _, e = c.ReadAndVerifyHistoricalOriginal(context.Background()); e == nil || calls != 0 {
		t.Fatal("expired approval sent a read")
	}
}
