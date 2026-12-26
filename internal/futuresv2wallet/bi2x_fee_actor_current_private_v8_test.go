package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"
)

type bi2xFeeActorCurrentPrivateFixtureV8 struct {
	config BI2XFeeActorCurrentPrivateClientConfigV8
	raw    []byte
	server *x509.Certificate
}

// Existing exact public current Source/Book and actor prefix. Only test
// CP and independent observer signature are freshly made at actual clock
// so we can exercise the real constructor/read deadlines. No actual
// protected endpoint, reader role, credential, socket, DB or actor exists.
func newBI2XFeeActorCurrentPrivateFixtureV8(t *testing.T) bi2xFeeActorCurrentPrivateFixtureV8 {
	t.Helper()
	f := newBI2XFeeActorCurrentFixtureV8(t)
	now := time.Now().UTC().Unix()
	var cp BI2XFeeCheckpointV8
	if json.Unmarshal(f.read.CheckpointManifestOriginal, &cp) != nil {
		t.Fatal("actual paired current CP missing")
	}
	old := f.pins.Checkpoint
	f.pins.OtherAuthorities = append(f.pins.OtherAuthorities, old)
	cpPin, cpKey := v8FixtureSigner(251, "synthetic-current-private-CP")
	f.pins.Checkpoint = cpPin
	cp.ObservedUnix, cp.ExpiresUnix = now-1, now+120
	f.read.CheckpointManifestOriginal = feeRecoveryTestRawV5(t, cp)
	f.read.CheckpointSignature = v8FixtureSign(cpKey, BI2XFeeCheckpointDomainV8, f.read.CheckpointManifestOriginal)
	f.approval.CheckpointManifestSHA256 = ownerModeDigestV3(f.read.CheckpointManifestOriginal)
	f.approval.CheckpointSignatureSHA256 = ownerModeDigestV3(f.read.CheckpointSignature)
	f.approval.CheckpointSignerRef, f.approval.CheckpointSignerKeySHA256 = cpPin.Ref, ownerModeDigestV3(cpPin.Key)
	f.approval.ObservedUnix, f.approval.ExpiresUnix, f.pins.ApprovedUntilUnix = now, now+90, now+90
	f.read.ObservedUnix, f.read.ExpiresUnix = now, now+90
	f.now = now
	p, a, s, r := f.exact(t)
	if _, e := VerifyBI2XFeeActorCurrentOriginalV8(p, a, s, r); e != nil {
		t.Fatal("fresh test-only signed original refused", e)
	}
	cfg, reader := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/bi2x/actor-current-reader", 93, p.WriterID, p.Symbol)
	serverCfg, server := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/bi2x/actor-current-server", 94, p.WriterID, p.Symbol)
	_, writer := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/bi2x/writer", 95, p.WriterID, p.Symbol)
	_, actor := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/bi2x/native-actor", 96, p.WriterID, p.Symbol)
	_, history := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/bi2x/historical-reader", 97, p.WriterID, p.Symbol)
	cfg.WalletURI = server.URI
	cert, e := tls.X509KeyPair(serverCfg.WriterCertPEM, serverCfg.WriterKeyPEM)
	if e != nil || cert.Leaf == nil {
		t.Fatal("synthetic server cert", e)
	}
	id := func(v StockActorNativeTLSIdentityV1) BI2XFeeActorCurrentTLSIdentityV8 {
		return BI2XFeeActorCurrentTLSIdentityV8{v.URI, v.CertificateSHA256, v.SPKISHA256}
	}
	return bi2xFeeActorCurrentPrivateFixtureV8{BI2XFeeActorCurrentPrivateClientConfigV8{TLS: cfg, Pins: p, ApprovalOriginal: a, ApprovalSignature: s, ServerCertificateSHA256: server.CertificateSHA256, ServerSPKISHA256: server.SPKISHA256, ReaderCertificateSHA256: reader.CertificateSHA256, ReaderSPKISHA256: reader.SPKISHA256, NativeWriter: id(writer), NativeActor: id(actor), HistoricalReader: id(history)}, r, cert.Leaf}
}
func bi2xFeeActorCurrentPrivateResponseV8(raw []byte) *http.Response {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}, "Cache-Control": []string{"private, no-store"}}, Body: io.NopCloser(bytes.NewReader(raw)), ContentLength: int64(len(raw))}
}

func TestBI2XFeeActorCurrentPrivateExactTwoReadOnlyRequestsV8(t *testing.T) {
	f := newBI2XFeeActorCurrentPrivateFixtureV8(t)
	c, e := NewBI2XFeeActorCurrentPrivateClientV8(f.config)
	if e != nil {
		t.Fatal("exact private current reader constructor", e)
	}
	defer c.Close()
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 || tr.Proxy != nil || !tr.DisableCompression || c.http.CheckRedirect == nil {
		t.Fatal("private role transport safeguards")
	}
	state := tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{f.server}, VerifiedChains: [][]*x509.Certificate{{f.server}}}
	if e = tr.TLSClientConfig.VerifyConnection(state); e != nil {
		t.Fatal("synthetic exact TLS server pin", e)
	}
	state.Version = tls.VersionTLS12
	if tr.TLSClientConfig.VerifyConnection(state) == nil {
		t.Fatal("downgraded TLS accepted")
	}
	state.Version = tls.VersionTLS13
	wrong, e := tls.X509KeyPair(f.config.TLS.WriterCertPEM, f.config.TLS.WriterKeyPEM)
	if e != nil {
		t.Fatal(e)
	}
	state.PeerCertificates = []*x509.Certificate{wrong.Leaf}
	if tr.TLSClientConfig.VerifyConnection(state) == nil {
		t.Fatal("client leaf substituted as server")
	}
	if e := c.http.CheckRedirect(&http.Request{}, nil); !errors.Is(e, http.ErrUseLastResponse) {
		t.Fatal("redirect was not held", e)
	}
	// Actual constructor retains one owned approval and role/PEM snapshot.
	f.config.ApprovalOriginal[0] ^= 1
	f.config.ApprovalSignature[0] ^= 1
	f.config.Pins.Checkpoint.Key[0] ^= 1
	f.config.Pins.Observer.Key[0] ^= 1
	f.config.Pins.OtherAuthorities[0].Key[0] ^= 1
	f.config.TLS.WriterCertPEM[0] ^= 1
	f.config.TLS.WriterKeyPEM[0] ^= 1
	f.config.TLS.ServerCAPEM[0] ^= 1
	expected := feeRecoveryTestRawV5(t, BI2XFeeActorCurrentPrivateRequestV8{ApprovalRef: c.approval.ApprovalRef, ApprovalSHA256: c.pins.ApprovalSHA256, ApprovalSignatureSHA256: ownerModeDigestV3(c.approvalSig)})
	calls := 0
	c.http.Transport = atomicV3TestRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		b, e := io.ReadAll(r.Body)
		if e != nil || r.Method != http.MethodPost || r.URL.String() != "https://127.0.0.1:1"+BI2XFeeActorCurrentPrivatePathV8 || r.GetBody != nil || !bytes.Equal(b, expected) || r.Header.Get("Content-Type") != "application/json" || len(r.Header) != 1 {
			t.Fatal("unexpected selector or ambient authority", e)
		}
		return bi2xFeeActorCurrentPrivateResponseV8(f.raw), nil
	})
	v, e := c.ReadAndVerifyCurrent(context.Background())
	a, s, r, _, ok := v.Originals()
	if e != nil || !ok || calls != 2 || !bytes.Equal(a, c.approvalRaw) || !bytes.Equal(s, c.approvalSig) || !bytes.Equal(r, f.raw) {
		t.Fatal("exact two factual current reads refused", e, calls)
	}
	c.Close()
	if _, e = c.ReadAndVerifyCurrent(context.Background()); e == nil || calls != 2 {
		t.Fatal("closed reader allowed source access")
	}
}

func TestBI2XFeeActorCurrentPrivateIdentityAndApprovalRefusalV8(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func(*testing.T, *BI2XFeeActorCurrentPrivateClientConfigV8)
	}{
		{"writer-reader-same-role", func(t *testing.T, c *BI2XFeeActorCurrentPrivateClientConfigV8) { c.NativeWriter.URI = c.TLS.WriterURI }},
		{"actor-history-same-key", func(t *testing.T, c *BI2XFeeActorCurrentPrivateClientConfigV8) {
			c.NativeActor.SPKISHA256 = c.HistoricalReader.SPKISHA256
		}},
		{"history-server-same-leaf", func(t *testing.T, c *BI2XFeeActorCurrentPrivateClientConfigV8) {
			c.HistoricalReader.CertificateSHA256 = c.ServerCertificateSHA256
		}},
		{"writer-actor-same-role", func(t *testing.T, c *BI2XFeeActorCurrentPrivateClientConfigV8) { c.NativeWriter = c.NativeActor }},
		{"missing-native-actor-pin", func(t *testing.T, c *BI2XFeeActorCurrentPrivateClientConfigV8) {
			c.NativeActor = BI2XFeeActorCurrentTLSIdentityV8{}
		}},
		{"other-authority-SPKI-as-server", func(t *testing.T, c *BI2XFeeActorCurrentPrivateClientConfigV8) {
			d, _ := x509.MarshalPKIXPublicKey(c.Pins.OtherAuthorities[0].Key)
			c.ServerSPKISHA256 = ownerModeDigestV3(d)
		}},
		{"checkpoint-SPKI-as-history", func(t *testing.T, c *BI2XFeeActorCurrentPrivateClientConfigV8) {
			d, _ := x509.MarshalPKIXPublicKey(c.Pins.Checkpoint.Key)
			c.HistoricalReader.SPKISHA256 = ownerModeDigestV3(d)
		}},
		{"genuine-reader-leaf-shared-observer-key", func(t *testing.T, c *BI2XFeeActorCurrentPrivateClientConfigV8) {
			cfg, id := actorNativeTLSFixtureV1(t, c.TLS.WriterURI, 250, c.TLS.Writer, c.TLS.Symbol)
			c.TLS.WriterCertPEM, c.TLS.WriterKeyPEM = cfg.WriterCertPEM, cfg.WriterKeyPEM
			c.ReaderCertificateSHA256, c.ReaderSPKISHA256 = id.CertificateSHA256, id.SPKISHA256
		}},
		{"actual-leaf-pin-mismatch", func(t *testing.T, c *BI2XFeeActorCurrentPrivateClientConfigV8) {
			c.ReaderSPKISHA256 = ownerModeDigestV3([]byte("other-key"))
		}},
		{"public-origin", func(t *testing.T, c *BI2XFeeActorCurrentPrivateClientConfigV8) {
			c.TLS.Origin = "https://8.8.8.8:443"
			c.TLS.ServerName = "8.8.8.8"
		}},
		{"query-origin", func(t *testing.T, c *BI2XFeeActorCurrentPrivateClientConfigV8) { c.TLS.Origin += "?next=1" }},
		{"historical-role-as-current-signed", func(t *testing.T, c *BI2XFeeActorCurrentPrivateClientConfigV8) {
			var a BI2XFeeActorCurrentApprovalV8
			_ = json.Unmarshal(c.ApprovalOriginal, &a)
			a.ReaderRole = BI2XFeeBotNativeOriginalReadRoleV1
			c.ApprovalOriginal = feeRecoveryTestRawV5(t, a)
			_, k := v8FixtureSigner(250, c.Pins.Observer.Ref)
			c.ApprovalSignature = v8FixtureSign(k, BI2XFeeActorCurrentDomainV8, c.ApprovalOriginal)
			c.Pins.ApprovalSHA256 = ownerModeDigestV3(c.ApprovalOriginal)
		}},
		{"observer-signature-changed", func(t *testing.T, c *BI2XFeeActorCurrentPrivateClientConfigV8) { c.ApprovalSignature[0] ^= 1 }},
		{"expired-config", func(t *testing.T, c *BI2XFeeActorCurrentPrivateClientConfigV8) {
			c.Pins.ApprovedUntilUnix = time.Now().Unix()
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newBI2XFeeActorCurrentPrivateFixtureV8(t)
			tt.edit(t, &f.config)
			c, e := NewBI2XFeeActorCurrentPrivateClientV8(f.config)
			if e == nil || c != nil {
				t.Fatal("invalid private authority constructor succeeded")
			}
		})
	}
}

func TestBI2XFeeActorCurrentPrivateRefusesUnstableOrRejectedReadsV8(t *testing.T) {
	for _, tt := range []struct {
		name     string
		calls    int
		response func(int, []byte) (*http.Response, error)
	}{
		{"read-rejected-no-retry", 1, func(_ int, b []byte) (*http.Response, error) {
			r := bi2xFeeActorCurrentPrivateResponseV8(b)
			r.StatusCode = 403
			return r, nil
		}},
		{"redirect-no-fallback", 1, func(_ int, b []byte) (*http.Response, error) {
			r := bi2xFeeActorCurrentPrivateResponseV8(b)
			r.StatusCode = 302
			r.Header.Set("Location", "https://127.0.0.1:1/internal/v8/futures/bi2x/fee/bot/original")
			return r, nil
		}},
		{"unknown-first-read-no-retry", 1, func(_ int, _ []byte) (*http.Response, error) { return nil, errors.New("synthetic lost read") }},
		{"wrong-media-type", 1, func(_ int, b []byte) (*http.Response, error) {
			r := bi2xFeeActorCurrentPrivateResponseV8(b)
			r.Header.Set("Content-Type", "application/json; charset=utf-8")
			return r, nil
		}},
		{"missing-no-store", 1, func(_ int, b []byte) (*http.Response, error) {
			r := bi2xFeeActorCurrentPrivateResponseV8(b)
			r.Header.Del("Cache-Control")
			return r, nil
		}},
		{"compressed-response", 1, func(_ int, b []byte) (*http.Response, error) {
			r := bi2xFeeActorCurrentPrivateResponseV8(b)
			r.Header.Set("Content-Encoding", "gzip")
			return r, nil
		}},
		{"session-cookie-response", 1, func(_ int, b []byte) (*http.Response, error) {
			r := bi2xFeeActorCurrentPrivateResponseV8(b)
			r.Header.Set("Set-Cookie", "session=not-a-real-cookie")
			return r, nil
		}},
		{"oversized-declared-body", 1, func(_ int, b []byte) (*http.Response, error) {
			r := bi2xFeeActorCurrentPrivateResponseV8(b)
			r.ContentLength = BI2XFeeActorCurrentPrivateMaxOriginalV8 + 1
			return r, nil
		}},
		{"invalid-first-native-proof", 1, func(_ int, b []byte) (*http.Response, error) {
			b = bytes.Clone(b)
			b[0] ^= 1
			return bi2xFeeActorCurrentPrivateResponseV8(b), nil
		}},
		{"second-byte-different-even-if-semantically-same", 2, func(n int, b []byte) (*http.Response, error) {
			if n == 2 {
				b = append(bytes.Clone(b), ' ')
			}
			return bi2xFeeActorCurrentPrivateResponseV8(b), nil
		}},
		{"second-read-unknown", 2, func(n int, b []byte) (*http.Response, error) {
			if n == 2 {
				return nil, errors.New("synthetic second read failure")
			}
			return bi2xFeeActorCurrentPrivateResponseV8(b), nil
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newBI2XFeeActorCurrentPrivateFixtureV8(t)
			c, e := NewBI2XFeeActorCurrentPrivateClientV8(f.config)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			calls := 0
			c.http.Transport = atomicV3TestRoundTripper(func(*http.Request) (*http.Response, error) { calls++; return tt.response(calls, f.raw) })
			v, e := c.ReadAndVerifyCurrent(context.Background())
			if _, ok := v.Approval(); e == nil || ok || calls != tt.calls {
				t.Fatal("invalid read yielded proof/retry", e, calls)
			}
		})
	}
	f := newBI2XFeeActorCurrentPrivateFixtureV8(t)
	c, e := NewBI2XFeeActorCurrentPrivateClientV8(f.config)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	calls := 0
	c.http.Transport = atomicV3TestRoundTripper(func(*http.Request) (*http.Response, error) {
		calls++
		return bi2xFeeActorCurrentPrivateResponseV8(f.raw), nil
	})
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if _, e = c.ReadAndVerifyCurrent(ctx); e == nil || calls != 0 {
		t.Fatal("canceled reader attempted request")
	}
}
