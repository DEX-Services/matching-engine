package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/models"
)

func privateHeldTestCertificate(t *testing.T) (*x509.Certificate, tls.Certificate, standardV2PrivateGatewayIdentity, tls.Certificate, standardV2PrivateGatewayIdentity) {
	t.Helper()
	cp, ck, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	rootDER, e := x509.CreateCertificate(rand.Reader, root, root, cp, ck)
	if e != nil {
		t.Fatal(e)
	}
	ca, e := x509.ParseCertificate(rootDER)
	if e != nil {
		t.Fatal(e)
	}
	lp, lk, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	uri, _ := url.Parse("spiffe://fixture.local/held-gateway")
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		NotBefore: root.NotBefore, NotAfter: root.NotAfter}
	raw, e := x509.CreateCertificate(rand.Reader, leaf, ca, lp, ck)
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := x509.ParseCertificate(raw)
	if e != nil {
		t.Fatal(e)
	}
	serverPub, serverKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	serverURI, _ := url.Parse("spiffe://fixture.local/held-matcher")
	serverLeaf := &x509.Certificate{SerialNumber: big.NewInt(3), URIs: []*url.URL{serverURI}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: root.NotBefore, NotAfter: root.NotAfter}
	serverDER, e := x509.CreateCertificate(rand.Reader, serverLeaf, ca, serverPub, ck)
	if e != nil {
		t.Fatal(e)
	}
	serverCert, e := x509.ParseCertificate(serverDER)
	if e != nil {
		t.Fatal(e)
	}
	return ca, tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: lk, Leaf: parsed},
		standardV2PrivateGatewayIdentity{uri.String(), standardV2PreflightDigest(parsed.RawSubjectPublicKeyInfo)},
		tls.Certificate{Certificate: [][]byte{serverDER}, PrivateKey: serverKey, Leaf: serverCert},
		standardV2PrivateGatewayIdentity{serverURI.String(), standardV2PreflightDigest(serverCert.RawSubjectPublicKeyInfo)}
}

func TestPrivateHeldOpeningTLSRejectsWrongScopeAndDoesNotOfferV1Fallback(t *testing.T) {
	d, e := recoverFuturesV2OrderDispatch(t.Context(), dispatchRegistry(t), nil)
	if e != nil {
		t.Fatal(e)
	}
	s := standardExecutionScope()
	// This test supplies only the placement callback. PostgreSQL and order
	// receipts are independently verified by the native owned interop probe.
	d.lanes = map[string]recoveredFuturesV2Lane{s.Symbol: {scope: s}}
	input := standardV2PrivateHeldOrder{Symbol: s.Symbol, Account: "fixture-purchaser", ClientID: "held-limit-1", ReleaseRef: s.Release, ReleaseEpoch: 11,
		Side: models.Buy, PriceRaw: 10_000_000_000, QtyRaw: 100_000_000, Leverage: 10}
	ticket := strings.Repeat("x", 43)
	var writes atomic.Int64
	l := map[string]standardV2PrivateHeldLane{s.Symbol: {Epoch: 11, Submit: func(_ context.Context, sc futuresV2Scope, r futuresV2Request, p string) (futuresV2Outcome, error) {
		if sc != s || r.Account != input.Account || r.ClientID != input.ClientID || p != ticket {
			return futuresV2Outcome{}, errV2LaneAuthority
		}
		writes.Add(1)
		return futuresV2Outcome{Scope: sc, Request: r, OrderID: standardV2OrderID(sc, r), Status: models.StatusOpen, Found: true, Quantity: r.Qty}, nil
	}}}
	ca, peer, pin, _, _ := privateHeldTestCertificate(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	makeServer := func(pin standardV2PrivateGatewayIdentity) *httptest.Server {
		a := httptest.NewUnstartedServer(standardV2PrivateHeldOrderHTTP(d, pin, l))
		a.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
		a.StartTLS()
		t.Cleanup(a.Close)
		return a
	}
	h := makeServer(pin)
	badPin := pin
	badPin.PublicKeyDigest = strings.Repeat("d", 64)
	alien := makeServer(badPin)
	send := func(h *httptest.Server, b standardV2PrivateHeldOrder, p string, want int) {
		t.Helper()
		raw, _ := json.Marshal(b)
		req, e := http.NewRequestWithContext(t.Context(), "POST", h.URL+standardV2PrivateHeldOrderPath, bytes.NewReader(raw))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(futuresV2GatewayProofHeader, p)
		tr := h.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
		tr.TLSClientConfig.Certificates = []tls.Certificate{peer}
		defer tr.CloseIdleConnections()
		res, e := (&http.Client{Transport: tr, Timeout: time.Second}).Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("status=%d want=%d", res.StatusCode, want)
		}
		if want == 200 {
			var out standardV2PrivateHeldOutcome
			if json.NewDecoder(res.Body).Decode(&out) != nil || out.OrderID == "" || out.Status != models.StatusOpen {
				t.Fatal("missing sealed order outcome")
			}
		}
	}
	send(alien, input, ticket, 403)
	bad := input
	bad.ReleaseEpoch++
	send(h, bad, ticket, 503)
	bad = input
	bad.Symbol = "ETH-BI2XUSD"
	send(h, bad, ticket, 503)
	bad = input
	bad.Account = "other-account"
	send(h, bad, ticket, 503)
	send(h, input, "", 400)
	send(h, input, strings.Repeat("y", 43), 503)
	if writes.Load() != 0 {
		t.Fatal("invalid request reached the exact callback")
	}
	send(h, input, ticket, 200)
	if writes.Load() != 1 {
		t.Fatal("valid private held action not called once")
	}
	d.closed.Store(true)
	send(h, input, ticket, 503)
	if _, e := (&standardV2PreparedStartup{dispatch: d}).privateHeldOrderHandler(pin); !errors.Is(e, errV2LaneAuthority) {
		t.Fatal("closed default-off route accepted")
	}
}
