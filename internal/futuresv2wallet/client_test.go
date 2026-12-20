package futuresv2wallet

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	walletFixtureURI = "spiffe://fixture.local/wallet"
	writerFixtureURI = "spiffe://fixture.local/matcher/btc"
	ordinarySymbol   = "BTC-BI2XUSD"
	fixtureWriter    = "matcher-btc"
)

func mtlsFixture(t *testing.T, writerURI string, handler http.HandlerFunc) (*httptest.Server, Config) {
	t.Helper()
	now := time.Now()
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Disposable Wallet CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caRoots := x509.NewCertPool()
	if !caRoots.AppendCertsFromPEM(caPEM) {
		t.Fatal("CA unavailable")
	}
	leaf := func(purpose x509.ExtKeyUsage, serial int64, uri string) ([]byte, []byte) {
		t.Helper()
		u, err := url.Parse(uri)
		if err != nil {
			t.Fatal(err)
		}
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		spec := &x509.Certificate{
			SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{purpose},
			IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, URIs: []*url.URL{u},
		}
		der, err := x509.CreateCertificate(rand.Reader, spec, ca, pub, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	}
	sc, sk := leaf(x509.ExtKeyUsageServerAuth, 2, walletFixtureURI)
	wc, wk := leaf(x509.ExtKeyUsageClientAuth, 3, writerURI)
	serverKey, err := tls.X509KeyPair(sc, sk)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(handler)
	s.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverKey}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: caRoots,
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s, Config{Origin: s.URL, ServerName: "127.0.0.1", WalletURI: walletFixtureURI, WriterURI: writerURI,
		Symbol: ordinarySymbol, Writer: fixtureWriter, ServerCAPEM: caPEM, WriterCertPEM: wc, WriterKeyPEM: wk}
}

func fixtureLease(t *testing.T, epoch int64) Lease {
	t.Helper()
	l, err := NewLease(ordinarySymbol, fixtureWriter, epoch, strings.Repeat("aB_-", 10))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func ordinaryFixtureCommand() Command {
	return Command{Version: 2, Kind: "execute", EffectID: "fixture:match", Symbol: ordinarySymbol, EvidenceID: "fill-proof"}
}

func fixtureReceipt(raw []byte, epoch int64, replay bool) Receipt {
	var c Command
	_ = json.Unmarshal(raw, &c)
	d := sha256.Sum256(raw)
	return Receipt{EffectID: c.EffectID, Kind: c.Kind, Symbol: c.Symbol, EvidenceID: c.EvidenceID, IncidentID: c.IncidentID, WindowID: c.WindowID,
		Version: 1, Status: "applied", Replayed: replay, CommandDigest: hex.EncodeToString(d[:]), WriterEpoch: epoch}
}

func writeFixtureReceipt(w http.ResponseWriter, receipt Receipt) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(receipt)
}

func TestWalletClientTLSLostACKAndExactReplay(t *testing.T) {
	var attempts atomic.Int64
	capture := make(chan []byte, 2)
	_, cfg := mtlsFixture(t, writerFixtureURI, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != SettlementPath || r.Header.Get("Idempotency-Key") != "fixture:match" ||
			r.Header.Get(WriterOwnerHeader) != fixtureWriter || r.Header.Get(WriterEpochHeader) != "6" ||
			r.Header.Get(WriterTokenHeader) != strings.Repeat("aB_-", 10) || r.Header.Get("X-Engine-Secret") != "" ||
			r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || !exactIdentity(r.TLS.PeerCertificates[0], writerFixtureURI) {
			w.WriteHeader(403)
			return
		}
		b, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		capture <- b
		if attempts.Add(1) == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		writeFixtureReceipt(w, fixtureReceipt(b, 6, true))
	})
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	got, err := c.Execute(context.Background(), fixtureLease(t, 6), ordinaryFixtureCommand())
	if err != nil || !got.Replayed || got.WriterEpoch != 6 || attempts.Load() != 2 {
		t.Fatalf("unexpected replay %+v %v (%d)", got, err, attempts.Load())
	}
	const expected = `{"version":2,"kind":"execute","effectId":"fixture:match","symbol":"BTC-BI2XUSD","evidenceId":"fill-proof"}`
	if string(<-capture) != expected || string(<-capture) != expected {
		t.Fatal("retry writer did not send the exact canonical bytes")
	}
}

func TestWalletClientScopeIdentityAndNoRedirect(t *testing.T) {
	var target, commits atomic.Int64
	redirect, _ := mtlsFixture(t, writerFixtureURI, func(w http.ResponseWriter, _ *http.Request) { target.Add(1); w.WriteHeader(200) })
	_, cfg := mtlsFixture(t, writerFixtureURI, func(w http.ResponseWriter, _ *http.Request) {
		commits.Add(1)
		w.Header().Set("Location", redirect.URL+SettlementPath)
		w.WriteHeader(http.StatusTemporaryRedirect)
	})
	cfgBad := cfg
	cfgBad.WriterURI = "spiffe://fixture.local/wrong-writer"
	if c, err := NewClient(cfgBad); c != nil || !errors.Is(err, ErrAuthority) {
		t.Fatal("wrong client identity accepted")
	}
	cfgBad = cfg
	cfgBad.Origin = strings.Replace(cfg.Origin, "https:", "http:", 1)
	if c, err := NewClient(cfgBad); c != nil || !errors.Is(err, ErrAuthority) {
		t.Fatal("plaintext accepted")
	}
	cfgBad = cfg
	cfgBad.Symbol = "BI2X-BI2XUSD"
	if c, err := NewClient(cfgBad); c != nil || !errors.Is(err, ErrAuthority) {
		t.Fatal("BI2X client accepted")
	}
	cfgBad = cfg
	cfgBad.WalletURI = "spiffe://fixture.local/wrong-wallet"
	wrongWallet, err := NewClient(cfgBad)
	if err != nil {
		t.Fatal("valid shape should require the real handshake", err)
	}
	_, err = wrongWallet.Execute(context.Background(), fixtureLease(t, 6), ordinaryFixtureCommand())
	wrongWallet.Close()
	if !errors.Is(err, ErrUnknown) || commits.Load() != 0 {
		t.Fatal("wrong TLS server URI reached application")
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	command := ordinaryFixtureCommand()
	command.Symbol = "ETH-BI2XUSD"
	_, err = c.Execute(context.Background(), fixtureLease(t, 6), command)
	if !errors.Is(err, ErrAuthority) || commits.Load() != 0 {
		t.Fatal("wrong contract reached application")
	}
	command = ordinaryFixtureCommand()
	command.IncidentID = "gap-liquidation"
	_, err = c.Execute(context.Background(), fixtureLease(t, 6), command)
	if !errors.Is(err, ErrInvalid) || commits.Load() != 0 {
		t.Fatal("nonordinary proof reached initial standard endpoint")
	}
	_, err = c.Execute(context.Background(), fixtureLease(t, 6), ordinaryFixtureCommand())
	if !errors.Is(err, ErrUnknown) || commits.Load() != 1 || target.Load() != 0 {
		t.Fatal("redirect was followed or retried")
	}
}

func TestWalletClientReceiptValidationAndAmbiguity(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		first, second        int
		change               func(Receipt) string
		wantOK, wantRejected bool
		wantAttempts         int64
	}{
		{name: "old epoch exact replay", first: 200, change: func(r Receipt) string {
			r.WriterEpoch = 5
			r.Replayed = true
			b, _ := json.Marshal(r)
			return string(b)
		}, wantOK: true, wantAttempts: 1},
		{name: "new receipt old epoch", first: 200, second: 200, change: func(r Receipt) string { r.WriterEpoch = 5; b, _ := json.Marshal(r); return string(b) }, wantAttempts: 2},
		{name: "wrong contract receipt", first: 200, second: 200, change: func(r Receipt) string { r.Symbol = "ETH-BI2XUSD"; b, _ := json.Marshal(r); return string(b) }, wantAttempts: 2},
		{name: "recovery cash injection", first: 200, second: 200, change: func(r Receipt) string { r.TreasuryRaw = 1; b, _ := json.Marshal(r); return string(b) }, wantAttempts: 2},
		{name: "wrong hash receipt", first: 200, second: 200, change: func(r Receipt) string {
			r.CommandDigest = strings.Repeat("1", 64)
			b, _ := json.Marshal(r)
			return string(b)
		}, wantAttempts: 2},
		{name: "duplicate field", first: 200, second: 200, change: func(r Receipt) string {
			b, _ := json.Marshal(r)
			return strings.TrimSuffix(string(b), "}") + `,"replayed":false}`
		}, wantAttempts: 2},
		{name: "null field", first: 200, second: 200, change: func(r Receipt) string {
			b, _ := json.Marshal(r)
			return strings.Replace(string(b), `"treasuryRaw":0`, `"treasuryRaw":null`, 1)
		}, wantAttempts: 2},
		{name: "oversized receipt", first: 200, second: 200, change: func(r Receipt) string { return strings.Repeat(" ", maxResponse+1) }, wantAttempts: 2},
		{name: "definitive conflict", first: 409, wantRejected: true, wantAttempts: 1},
		{name: "ambiguity then conflict", first: 503, second: 409, wantAttempts: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var count atomic.Int64
			_, cfg := mtlsFixture(t, writerFixtureURI, func(w http.ResponseWriter, r *http.Request) {
				status := tc.first
				if count.Add(1) > 1 {
					status = tc.second
				}
				if status != 200 {
					w.WriteHeader(status)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				raw, _ := io.ReadAll(r.Body)
				_, _ = io.WriteString(w, tc.change(fixtureReceipt(raw, 6, false)))
			})
			c, err := NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			got, err := c.Execute(context.Background(), fixtureLease(t, 6), ordinaryFixtureCommand())
			var rejection *Rejected
			if count.Load() != tc.wantAttempts || (err == nil) != tc.wantOK ||
				errors.As(err, &rejection) != tc.wantRejected || (err != nil && !tc.wantRejected && !errors.Is(err, ErrUnknown)) {
				t.Fatalf("wrong outcome %+v %v attempts=%d", got, err, count.Load())
			}
		})
	}
}

func TestWalletClientOrdinaryReserveCancelCanonicalAndDeadline(t *testing.T) {
	var count atomic.Int64
	var block atomic.Bool
	seen := make(chan string, 2)
	_, cfg := mtlsFixture(t, writerFixtureURI, func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		raw, _ := io.ReadAll(r.Body)
		if block.Load() {
			select {
			case <-r.Context().Done():
			case <-time.After(250 * time.Millisecond):
			}
			return
		}
		seen <- string(raw)
		writeFixtureReceipt(w, fixtureReceipt(raw, 6, false))
	})
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	lease := fixtureLease(t, 6)
	reserve := Command{
		Version: 2, Kind: "reserve", EffectID: "r", Symbol: ordinarySymbol, PolicyID: "isolated-limit",
		OrderID: "o", UserID: "u", RiskRaw: 10, FeeRaw: 2, OpeningRaw: 1,
		QtyRaw: 10, LimitPriceRaw: 100, MaxPriceRaw: 100, Leverage: 10, Side: "LONG", TimeInForce: "GTC",
	}
	cancel := Command{Version: 2, Kind: "cancel", EffectID: "c", Symbol: ordinarySymbol, OrderID: "o", UserID: "u", ExpectedVersion: 1}
	for _, tc := range []struct {
		cmd  Command
		want string
	}{
		{reserve, `{"version":2,"kind":"reserve","effectId":"r","symbol":"BTC-BI2XUSD","policyId":"isolated-limit","orderId":"o","userId":"u","riskRaw":10,"feeRaw":2,"openingRaw":1,"qtyRaw":10,"limitPriceRaw":100,"maxPriceRaw":100,"leverage":10,"side":"LONG","timeInForce":"GTC"}`},
		{cancel, `{"version":2,"kind":"cancel","effectId":"c","symbol":"BTC-BI2XUSD","orderId":"o","userId":"u","expectedVersion":1}`},
	} {
		if _, err := c.Execute(context.Background(), lease, tc.cmd); err != nil {
			t.Fatal(err)
		}
		if got := <-seen; got != tc.want {
			t.Fatalf("canonical input differed for %s: %q", tc.cmd.Kind, got)
		}
	}
	reserve.TimeInForce = "IOC"
	if _, err := c.Execute(context.Background(), lease, reserve); !errors.Is(err, ErrInvalid) || count.Load() != 2 {
		t.Fatal("IOC reached the standard endpoint")
	}
	cancel.WindowID, cancel.WindowVersion = "w", 1
	if _, err := c.Execute(context.Background(), lease, cancel); !errors.Is(err, ErrInvalid) || count.Load() != 2 {
		t.Fatal("restricted window cancel reached the ordinary endpoint")
	}
	block.Store(true)
	ctx, stop := context.WithTimeout(context.Background(), 75*time.Millisecond)
	defer stop()
	start := time.Now()
	_, err = c.Execute(ctx, lease, ordinaryFixtureCommand())
	if !errors.Is(err, ErrUnknown) || time.Since(start) > time.Second {
		t.Fatalf("caller deadline was lost: %v elapsed=%v", err, time.Since(start))
	}
}
