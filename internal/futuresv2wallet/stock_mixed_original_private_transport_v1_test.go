package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type mixedPrivateClientFixtureV1 struct {
	cfg        StockMixedOriginalClientConfigV1
	f          mixedOriginalFixtureV1
	raw        []byte
	serverLeaf *x509.Certificate
}

func newMixedPrivateClientFixtureV1(t *testing.T) mixedPrivateClientFixtureV1 {
	t.Helper()
	f := newMixedOriginalFixtureV1(t)
	// The original actual synthetic decision remains historical (110).
	// Only the separately signed CURRENT post-head is refreshed for this
	// read-only synthetic protocol fixture.
	now := time.Now().UTC().Unix()
	p := &f.p.Current
	p.ExpiresUnix = now + 120
	cpKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{10}, 32))
	cp := mixedReviewJSONV1(t, NativePlanCheckpointV1{Version: 3, CheckpointRef: p.CheckpointRef, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: p.SourceSequence, BookSequence: p.BookSequence, SourceSHA256: p.SourceSHA256, BookSHA256: p.BookSHA256, ObservedUnix: now - 1, ExpiresUnix: now + 90})
	f.r.CurrentCheckpoint = mixedReviewSignedDocV1(t, OwnerFeeSignerPinV1{p.CheckpointSignerRef, p.CheckpointSigner}, StockMixedSignedRawV1{cp, ed25519.Sign(cpKey, append([]byte(nativeStockCheckpointDomainV1), cp...))})
	f.a.ApprovedUntilUnix = now + 60
	raw := f.seal(t)
	approval, _ := base64.StdEncoding.DecodeString(f.r.ReviewBytes)
	sig, _ := base64.StdEncoding.DecodeString(f.r.ReviewSignature)
	cfg, reader := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/mixed/independent-reader", 93, p.WriterID, p.Symbol)
	_, writer := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/mixed/native-writer", 94, p.WriterID, p.Symbol)
	serverCfg, server := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/mixed/native-read-server", 95, p.WriterID, p.Symbol)
	cfg.WalletURI = server.URI
	leaf, e := tls.X509KeyPair(serverCfg.WriterCertPEM, serverCfg.WriterKeyPEM)
	if e != nil || leaf.Leaf == nil {
		t.Fatal("bad synthetic server cert", e)
	}
	c := StockMixedOriginalClientConfigV1{TLS: cfg, Review: f.p, ApprovalOriginal: approval, ApprovalSignature: sig, RetainedOriginals: f.originals, ServerSPKISHA256: server.SPKISHA256, ReaderCertificateSHA256: reader.CertificateSHA256, ReaderSPKISHA256: reader.SPKISHA256, NativeWriterURI: writer.URI, NativeWriterCertificateSHA256: writer.CertificateSHA256, NativeWriterSPKISHA256: writer.SPKISHA256}
	return mixedPrivateClientFixtureV1{c, f, raw, leaf.Leaf}
}
func syntheticMixedHTTPReplyV1(raw []byte) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw)), ContentLength: int64(len(raw))}
}
func TestStockMixedPrivateOriginalExactTwoReadsV1(t *testing.T) {
	f := newMixedPrivateClientFixtureV1(t)
	c, e := NewStockMixedOriginalClientV1(f.cfg)
	if e != nil {
		t.Fatal("actual concrete mTLS constructor", e)
	}
	defer c.Close()
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 || !tr.DisableCompression || tr.Proxy != nil || c.http.CheckRedirect == nil {
		t.Fatal("missing exact private TLS safeguards")
	}
	state := tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{f.serverLeaf}, VerifiedChains: [][]*x509.Certificate{{f.serverLeaf}}}
	if e = tr.TLSClientConfig.VerifyConnection(state); e != nil {
		t.Fatal("synthetic exact server identity failed", e)
	}
	state.Version = tls.VersionTLS12
	if e = tr.TLSClientConfig.VerifyConnection(state); e == nil {
		t.Fatal("TLS 1.2 accepted")
	}
	state.Version = tls.VersionTLS13
	readLeaf, e := tls.X509KeyPair(f.cfg.TLS.WriterCertPEM, f.cfg.TLS.WriterKeyPEM)
	if e != nil {
		t.Fatal(e)
	}
	state.PeerCertificates = []*x509.Certificate{readLeaf.Leaf}
	if e = tr.TLSClientConfig.VerifyConnection(state); e == nil {
		t.Fatal("reader cert as server accepted")
	}
	// Own all exact external source and approval bytes, not caller aliases.
	f.cfg.ApprovalOriginal[0] = 'X'
	f.cfg.TLS.WriterCertPEM[0] ^= 1
	f.cfg.TLS.WriterKeyPEM[0] ^= 1
	f.cfg.TLS.ServerCAPEM[0] ^= 1

	f.cfg.ApprovalSignature[0] ^= 1
	f.cfg.RetainedOriginals[0].ReaderOriginal[0] = 'X'
	f.cfg.Review.Current.CheckpointSigner[0] ^= 1
	expected := mixedReviewJSONV1(t, StockMixedOriginalPrivateReadRequestV1{c.approval.CurrentHead.Symbol, c.approval.ActionRef, c.pins.ApprovalSHA256})
	calls := 0
	// Test-only in-memory HTTP response seam after the actual concrete
	// constructor independently parsed its synthetic keys. No socket/TLS
	// handshake, native SQL, credentials or runtime listener.
	c.http.Transport = atomicV3TestRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		body, e := io.ReadAll(r.Body)
		if e != nil || r.Method != http.MethodPost || r.URL.String() != "https://127.0.0.1:1"+StockMixedOriginalPrivatePathV1 || r.URL.RawQuery != "" || r.URL.ForceQuery ||
			r.GetBody != nil || !bytes.Equal(body, expected) || r.Header.Get("Content-Type") != "application/json" || len(r.Header) != 1 {
			t.Fatal("not the exact actual private selector", e)
		}
		return syntheticMixedHTTPReplyV1(f.raw), nil
	})
	out, e := c.ReadAndVerifyOriginal(t.Context())
	if e != nil || calls != 2 {
		t.Fatal("actual client paired two exact original reads", e, calls)
	}
	original, ok := out.OriginalReceipt(time.Now().UTC().Unix())
	want, _ := base64.StdEncoding.DecodeString(f.f.r.ReceiptBytes)
	if !ok || !bytes.Equal(original, want) {
		t.Fatal("actual full decoder missing exact immutable original")
	}
	c.Close()
	if _, e = c.ReadAndVerifyOriginal(t.Context()); e == nil || calls != 2 {
		t.Fatal("closed reader issued another request")
	}
}
func TestStockMixedPrivateOriginalRejectsIdentityAndExternalPinAliasesV1(t *testing.T) {
	for _, name := range []string{"same writer URI", "same writer SPKI", "different issued writer cert same key", "same writer cert", "server reader alias", "reader cert mismatched", "review proof as server", "writer proof alias", "reader proof actual leaf alias", "wrong source head", "wrong approval SHA", "wrong approval signature", "missing historical reader", "wrong original cp key", "BI2X symbol", "public endpoint", "ambiguous query"} {
		t.Run(name, func(t *testing.T) {
			f := newMixedPrivateClientFixtureV1(t)
			cfg := f.cfg
			keyDigest := func(k ed25519.PublicKey) string {
				b, e := x509.MarshalPKIXPublicKey(k)
				if e != nil {
					t.Fatal(e)
				}
				return ownerModeDigestV3(b)
			}
			switch name {
			case "same writer URI":
				cfg.NativeWriterURI = cfg.TLS.WriterURI
			case "same writer SPKI":
				cfg.NativeWriterSPKISHA256 = cfg.ReaderSPKISHA256
			case "different issued writer cert same key":
				_, same := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/mixed/another-native-writer", 93, cfg.Review.Current.WriterID, cfg.Review.Current.Symbol)
				if same.CertificateSHA256 == cfg.ReaderCertificateSHA256 || same.SPKISHA256 != cfg.ReaderSPKISHA256 {
					t.Fatal("fixture failed exact same key, different certificate")
				}
				cfg.NativeWriterURI, cfg.NativeWriterCertificateSHA256, cfg.NativeWriterSPKISHA256 = same.URI, same.CertificateSHA256, same.SPKISHA256

			case "same writer cert":
				cfg.NativeWriterCertificateSHA256 = cfg.ReaderCertificateSHA256
			case "server reader alias":
				cfg.ServerSPKISHA256 = cfg.ReaderSPKISHA256
			case "reader cert mismatched":
				cfg.ReaderCertificateSHA256 = rnTestHash("wrong reader certificate")
			case "review proof as server":
				cfg.ServerSPKISHA256 = keyDigest(cfg.Review.Reviewer.Key)
			case "writer proof alias":
				cfg.NativeWriterSPKISHA256 = keyDigest(cfg.Review.Intake.Maker.Key)
			case "reader proof actual leaf alias":
				actual, id := actorNativeTLSFixtureV1(t, cfg.TLS.WriterURI, 9, cfg.Review.Current.WriterID, cfg.Review.Current.Symbol)
				actual.WalletURI = cfg.TLS.WalletURI
				cfg.TLS = actual
				cfg.ReaderCertificateSHA256, cfg.ReaderSPKISHA256 = id.CertificateSHA256, id.SPKISHA256
			case "wrong source head":
				cfg.Review.Current.SourceSHA256 = rnTestHash("different current")
			case "wrong approval SHA":
				cfg.Review.ApprovalSHA256 = rnTestHash("different review approval")
			case "wrong approval signature":
				cfg.ApprovalSignature[0] ^= 1
			case "missing historical reader":
				cfg.RetainedOriginals[0].ReaderOriginal = nil
			case "wrong original cp key":
				cfg.Review.Intake.ScopeCheckpoints[0].CheckpointSigner = cfg.Review.Reviewer.Key
			case "BI2X symbol":
				cfg.TLS.Symbol = "BI2X-BI2XUSD"
			case "public endpoint":
				cfg.TLS.Origin = "https://8.8.8.8:443"
				cfg.TLS.ServerName = "8.8.8.8"
			case "ambiguous query":
				cfg.TLS.Origin += "?original=other"
			}
			if c, e := NewStockMixedOriginalClientV1(cfg); e == nil {
				c.Close()
				t.Fatal("unsafe independent TLS/original role accepted")
			}
		})
	}
}
func TestStockMixedPrivateOriginalHoldsUnstableOrUnavailableReadV1(t *testing.T) {
	for _, name := range []string{"changed second", "first unavailable", "second unavailable", "wrong media", "duplicate media", "compressed", "redirect", "oversize", "unexpected ack", "missing proof", "canceled context"} {
		t.Run(name, func(t *testing.T) {
			f := newMixedPrivateClientFixtureV1(t)
			c, e := NewStockMixedOriginalClientV1(f.cfg)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			calls := 0
			c.http.Transport = atomicV3TestRoundTripper(func(r *http.Request) (*http.Response, error) {
				calls++
				if name == "first unavailable" || name == "second unavailable" && calls == 2 {
					return nil, errors.New("synthetic protected peer unavailable")
				}
				b := bytes.Clone(f.raw)
				if name == "changed second" && calls == 2 {
					b = append(b, ' ')
				}
				if name == "unexpected ack" || name == "missing proof" {
					var row map[string]json.RawMessage
					if json.Unmarshal(b, &row) != nil {
						t.Fatal("bad fixture")
					}
					if name == "unexpected ack" {
						row["acknowledged"] = json.RawMessage("true")
					} else {
						delete(row, "currentCheckpoint")
					}
					b = mixedReviewJSONV1(t, row)
				}
				x := syntheticMixedHTTPReplyV1(b)
				if name == "wrong media" {
					x.Header.Set("Content-Type", "application/json; charset=utf-8")
				}
				if name == "duplicate media" {
					x.Header.Add("Content-Type", "application/json")
				}

				if name == "compressed" {
					x.Header.Set("Content-Encoding", "gzip")
				}
				if name == "redirect" {
					x.StatusCode = http.StatusFound
					x.Header.Set("Location", "https://127.0.0.1:1"+strings.Repeat("X", 10))
				}
				if name == "oversize" {
					x.ContentLength = StockMixedOriginalPrivateMaxResponseV1 + 1
				}
				return x, nil
			})
			ctx := context.Context(t.Context())
			if name == "canceled context" {
				x, cancel := context.WithCancel(ctx)
				cancel()
				ctx = x
			}
			out, e := c.ReadAndVerifyOriginal(ctx)
			if e == nil {
				t.Fatal("unavailable/unstable original passed")
			}
			if _, ok := out.OriginalReceipt(time.Now().UTC().Unix()); ok {
				t.Fatal("unknown was promoted to receipt")
			}
			want := 1
			if name == "changed second" || name == "second unavailable" {
				want = 2
			}
			if name == "canceled context" {
				want = 0
			}
			if calls != want {
				t.Fatal("unexpected read count", calls, want)
			}
		})
	}
}
