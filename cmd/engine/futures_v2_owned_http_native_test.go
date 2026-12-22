//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fp "github.com/dex/matching-engine/internal/fixedpoint"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

type nativeHeldOrderCheckpoint struct {
	Pin                           wallet.RecoveryExpectation
	Snapshot, Manifest, Signature []byte
}

type nativeHeldHTTPWalletGate struct {
	*nativeHeldOrderLane
	proof     wallet.OwnedPreparation
	candidate wallet.OwnedOpeningCandidate
}

func (g *nativeHeldHTTPWalletGate) Settle(t *models.Trade) error {
	if g.proof.EffectID != "" {
		return errV2LaneAuthority // one explicitly supported canonical fill in this rehearsal
	}
	c, e := standardV2OwnedOpeningWire(g.scope, g.cfg.ReleaseEpoch, t)
	if e != nil || g.AssertCurrent(g.ctx, g.scope) != nil {
		return errV2LaneAuthority
	}
	p, e := g.authority.PrepareOpening(g.ctx, g.lease, c)
	if e != nil || p.Replayed {
		return errV2LaneAuthority
	}
	q, e := g.authority.PrepareOpening(g.ctx, g.lease, c)
	if e != nil || !q.Replayed || q.EffectID != p.EffectID || q.EvidenceID != p.EvidenceID || q.CandidateDigest != p.CandidateDigest {
		return errV2LaneAuthority
	}
	changed := c
	changed.TradeID += "-changed"
	if _, e = g.authority.PrepareOpening(g.ctx, g.lease, changed); !ownedProbeRejected(e) {
		return errV2LaneAuthority
	}
	// The separate fixture settlement service validates exactly this proof
	// and checks actual immutable wallet receipt/outbox before returning.
	command := wallet.Command{Version: wallet.Version, Kind: "execute", Symbol: g.scope.Symbol,
		EffectID: p.EffectID, EvidenceID: p.EvidenceID}
	r, e := g.executor.Execute(g.ctx, g.lease, command)
	if e != nil || r.EffectID != p.EffectID || r.EvidenceID != p.EvidenceID || r.WriterEpoch != g.scope.Epoch ||
		r.UnfundedRaw != 0 || g.AssertCurrent(g.ctx, g.scope) != nil {
		return wallet.ErrUnknown
	}
	g.proof, g.candidate = p, c
	return nil
}

// This limited disposable provider uses the actual standard dispatcher and
// native Book, real issuer-generated tickets and native custody. It is not
// a normal-startup production provider, Market/Cross or status/cancel rollout.
type nativeHeldOrderLane struct {
	mu        sync.Mutex
	ctx       context.Context
	cfg       ownedTransportProbePlan
	scope     futuresV2Scope
	authority *wallet.OwnedAuthorityClient
	executor  *wallet.Client
	lease     wallet.Lease
	fence     *http.Client
	book      *matching.Engine
	gate      *nativeHeldHTTPWalletGate
	blocked   bool
}

func (l *nativeHeldOrderLane) Recover(ctx context.Context, symbol string) (futuresV2Scope, error) {
	p := l.cfg.Initial
	if p == nil || symbol != l.scope.Symbol || l.book != nil || p.Pin.CheckpointRef != l.scope.Checkpoint ||
		p.Pin.ReleaseEpoch != l.cfg.ReleaseEpoch || l.AssertCurrent(ctx, l.scope) != nil {
		return futuresV2Scope{}, errV2LaneAuthority
	}
	got, e := wallet.VerifyRecoveryBundle(l.lease, p.Pin, p.Pin.Sequence, p.Snapshot, p.Manifest, p.Signature)
	if e != nil || len(got.Orders) != 0 || len(got.Positions) != 0 || len(got.Effects) != 0 || len(got.Outbox) != 0 {
		return futuresV2Scope{}, errV2LaneAuthority
	}
	if _, e := standardV2OwnedRecoveryProjection(l.scope, got); e != nil {
		return futuresV2Scope{}, e
	}
	l.gate = &nativeHeldHTTPWalletGate{nativeHeldOrderLane: l}
	l.book = matching.NewEngine(symbol, models.Futures, standardV2MirrorEvents{}, l.gate, nil, 0)
	if e = l.book.Restore(nil); e != nil {
		l.book.Stop()
		l.book = nil
		return futuresV2Scope{}, e
	}
	return l.scope, nil
}

func (l *nativeHeldOrderLane) AssertCurrent(ctx context.Context, scope futuresV2Scope) error {
	if l.scope != scope {
		return errV2LaneAuthority
	}
	r, e := http.NewRequestWithContext(ctx, http.MethodGet, l.cfg.Origin+"/internal/v2/futures/fixture-current-writer", nil)
	if e != nil {
		return errV2LaneAuthority
	}
	r.Header.Set(wallet.WriterOwnerHeader, l.cfg.Writer)
	r.Header.Set(wallet.WriterEpochHeader, strconv.FormatInt(scope.Epoch, 10))
	r.Header.Set(wallet.WriterTokenHeader, l.cfg.LeaseToken)
	response, e := l.fence.Do(r)
	if e != nil {
		return errV2LaneAuthority
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return errV2LaneAuthority
	}
	return nil
}

func (l *nativeHeldOrderLane) entry(s futuresV2Scope, r futuresV2Request) (ownedTransportProbeAdmission, bool) {
	var empty ownedTransportProbeAdmission
	if l.scope != s || !standardV2PlaceSupported(s, r) {
		return empty, false
	}
	for _, en := range []ownedTransportProbeAdmission{l.cfg.Maker, l.cfg.Taker} {
		w := en.Command
		side := models.Buy
		if w.Side == "SHORT" {
			side = models.Sell
		}
		if w.Symbol == r.Symbol && w.UserID == r.Account && en.ClientID == r.ClientID && side == r.Side &&
			w.QtyRaw == int64(r.Qty) && w.LimitPriceRaw == int64(r.Price) && w.Leverage == int64(r.Leverage) &&
			w.OrderID == standardV2OrderID(s, r) {
			return en, true
		}
	}
	return empty, false
}

func (l *nativeHeldOrderLane) AuthorizeGateway(_ context.Context, s futuresV2Scope, r futuresV2Request, got string) error {
	en, ok := l.entry(s, r)
	if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(en.Ticket)) != 1 {
		return errV2LaneAuthority
	}
	return nil
}

func (l *nativeHeldOrderLane) Dispatch(ctx context.Context, s futuresV2Scope, r futuresV2Request) (futuresV2Outcome, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := futuresV2Outcome{Scope: s, Request: r}
	en, eligible := l.entry(s, r)
	proof, bound := v2RequestGatewayProof(ctx, s, r)
	if !eligible || !bound || l.book == nil || l.blocked || l.AssertCurrent(ctx, s) != nil {
		return out, errV2LaneAuthority
	}
	ticket, e := wallet.NewOwnedGatewayTicket(proof)
	if e != nil {
		return out, e
	}
	if l.cfg.Phase == "private" || l.cfg.Phase == "private-cancel" {
		in := wallet.OwnedOrderResolveRequest{Symbol: s.Symbol, Account: r.Account, ClientID: r.ClientID,
			Side: en.Command.Side, LimitPriceRaw: int64(r.Price), QtyRaw: int64(r.Qty), Leverage: int64(r.Leverage)}
		resolved, e := l.authority.ResolveOpening(ctx, l.lease, ticket, in)
		if e != nil || resolved.ApprovalID != en.ApprovalID || resolved.Command != en.Command {
			return out, errV2LaneAuthority
		}
	}
	rec, e := l.authority.Admit(ctx, l.lease, ticket, en.ApprovalID, r.ClientID, en.Command)
	if e != nil || rec.Replayed || rec.Version != 1 || rec.WriterEpoch != s.Epoch {
		l.blocked = true
		return out, wallet.ErrUnknown
	}
	o := standardV2OwnedOrder{ID: en.Command.OrderID, Place: r, Version: 1, Status: models.StatusPending,
		HeldRaw: en.Command.RiskRaw + en.Command.FeeRaw + en.Command.OpeningRaw, CreatedNS: time.Now().UnixNano()}
	if !o.valid(s) {
		l.blocked = true
		return out, wallet.ErrUnknown
	}
	fills, after, e := l.book.SubmitSnapshot(o.mirror())
	if e != nil || after == nil || l.book.IsHalted() || len(fills) > 1 {
		l.blocked = true
		return out, wallet.ErrUnknown
	}
	sealed, e := l.authority.Seal(ctx, l.lease, r.Account, r.ClientID, rec.Version+int64(len(fills)))
	wantedSeal := "RESTING"
	if after.Status == models.StatusFilled {
		wantedSeal = "FILLED"
	}
	if e != nil || sealed.Outcome != wantedSeal || sealed.OrderID != o.ID || l.AssertCurrent(ctx, s) != nil {
		l.blocked = true
		return out, wallet.ErrUnknown
	}
	out.OrderID, out.Status, out.Found, out.Quantity, out.Filled = after.ID, after.Status, true, after.Quantity, after.Filled
	for _, f := range fills {
		out.TradeIDs = append(out.TradeIDs, f.ID)
	}
	return out, nil
}

func nativeHeldFenceClient(t *testing.T, dir string, cfg ownedTransportProbePlan) *http.Client {
	t.Helper()
	cred, e := tls.X509KeyPair(walletBookPrivateFile(t, dir, "writer-cert.pem"), walletBookPrivateFile(t, dir, "writer-key.pem"))
	roots := x509.NewCertPool()
	if e != nil || !roots.AppendCertsFromPEM(walletBookPrivateFile(t, dir, "wallet-ca.pem")) {
		t.Fatal("native exact writer credentials unavailable")
	}
	httpTr := &http.Transport{DisableCompression: true, TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, ServerName: "127.0.0.1", RootCAs: roots, Certificates: []tls.Certificate{cred},
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 || len(s.PeerCertificates[0].URIs) != 1 ||
				s.PeerCertificates[0].URIs[0].String() != cfg.WalletURI {
				return errV2LaneAuthority
			}
			return nil
		},
	}}
	t.Cleanup(httpTr.CloseIdleConnections)
	return &http.Client{Transport: httpTr, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func nativeOwnedViaAuthenticatedOrder(t *testing.T, ctx context.Context, dir string, cfg ownedTransportProbePlan, c *wallet.Client,
	a *wallet.OwnedAuthorityClient, lease wallet.Lease) {
	t.Helper()
	if cfg.ExpectLost || cfg.Initial == nil {
		t.Fatal("ordinary /order positive requires a verified initial head and unambiguous placement")
	}
	scope := futuresV2Scope{Symbol: cfg.Symbol, Release: cfg.Release, Writer: cfg.Writer, Epoch: cfg.Epoch, Checkpoint: cfg.Checkpoint}
	l := &nativeHeldOrderLane{ctx: ctx, cfg: cfg, scope: scope, authority: a, executor: c, lease: lease, fence: nativeHeldFenceClient(t, dir, cfg)}
	held, e := matching.NewHeldFuturesContracts([]string{scope.Symbol})
	if e != nil {
		t.Fatal(e)
	}
	r := matching.NewRegistryWithHeldFutures(standardV2MirrorEvents{}, nil, nil, nil, held)
	d, e := recoverFuturesV2OrderDispatch(ctx, r, map[string]futuresV2OrderLane{scope.Symbol: l})
	if e != nil || l.book == nil {
		t.Fatal("real held order router did not restore signed current empty Book", e)
	}
	defer l.book.Stop()
	const engineSecret = "disposable-only-engine-auth-00003"
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", engineSecret)
	var v1 atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/order", requireEngineServiceAuth(d.wrap(futuresV2Place, func(w http.ResponseWriter, _ *http.Request) {
		v1.Add(1)
		w.WriteHeader(http.StatusTeapot)
	})))
	s := httptest.NewServer(mux)
	defer s.Close()
	send := func(entry ownedTransportProbeAdmission, header, ticket, account string, want int) OrderResponse {
		t.Helper()
		sd := "BUY"
		if entry.Command.Side == "SHORT" {
			sd = "SELL"
		}
		q := url.Values{"symbol": {scope.Symbol}, "market": {"FUTURES"}, "account": {account},
			"clientOrderId": {entry.ClientID}, "type": {"LIMIT"}, "side": {sd}, "marginMode": {"isolated"},
			"price": {fp.Fixed(entry.Command.LimitPriceRaw).String()}, "qty": {fp.Fixed(entry.Command.QtyRaw).String()},
			"leverage": {strconv.FormatInt(entry.Command.Leverage, 10)}}
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, s.URL+"/order?"+q.Encode(), nil)
		if e != nil {
			t.Fatal(e)
		}
		if header != "" {
			req.Header.Set("X-Engine-Secret", header)
		}
		if ticket != "" {
			req.Header.Set(futuresV2GatewayProofHeader, ticket)
		}
		res, e := s.Client().Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			body, _ := io.ReadAll(io.LimitReader(res.Body, 1024))
			t.Fatalf("real held /order returned HTTP %d wanted %d: %s", res.StatusCode, want, body)
		}
		var result OrderResponse
		if want == 200 && json.NewDecoder(res.Body).Decode(&result) != nil {
			t.Fatal("invalid actual order response")
		}
		return result
	}
	if cfg.Phase != "private" && cfg.Phase != "private-cancel" {
		send(cfg.Maker, "", cfg.Maker.Ticket, cfg.Maker.Command.UserID, http.StatusForbidden)
		send(cfg.Maker, engineSecret, "", cfg.Maker.Command.UserID, http.StatusForbidden)
		send(cfg.Maker, engineSecret, cfg.Taker.Ticket, cfg.Maker.Command.UserID, http.StatusForbidden)
		send(cfg.Maker, engineSecret, cfg.Maker.Ticket, cfg.Taker.Command.UserID, http.StatusForbidden)
	}
	var maker, taker OrderResponse
	if cfg.Phase == "private" || cfg.Phase == "private-cancel" {
		maker, taker = nativePrivateHeldTLSRoundtrip(t, ctx, dir, cfg, d, l)
	} else {
		maker = send(cfg.Maker, engineSecret, cfg.Maker.Ticket, cfg.Maker.Command.UserID, http.StatusOK)
		taker = send(cfg.Taker, engineSecret, cfg.Taker.Ticket, cfg.Taker.Command.UserID, http.StatusOK)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	resting := l.book.AllOrders()
	expectedRemainder := len(resting) == 1 && resting[0].ID == maker.OrderID && resting[0].Filled == fp.Fixed(cfg.Taker.Command.QtyRaw)
	if cfg.Phase == "private-cancel" {
		expectedRemainder = len(resting) == 0
	}
	if v1.Load() != 0 || maker.OrderID != cfg.Maker.Command.OrderID || maker.Status != string(models.StatusOpen) ||
		taker.OrderID != cfg.Taker.Command.OrderID || taker.Status != string(models.StatusFilled) || len(taker.TradeIDs) != 1 ||
		taker.TradeIDs[0] != l.gate.candidate.TradeID || !expectedRemainder || l.gate.proof.EffectID == "" {
		t.Fatal("real authenticated held-route match did not settle once through the actual wallet")
	}
	raw, e := json.Marshal(l.gate.proof)
	if e != nil {
		t.Fatal(e)
	}
	f, e := os.OpenFile(filepath.Join(dir, "owned-preparation.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	_, e = f.Write(raw)
	if errors.Join(e, f.Close()) != nil {
		t.Fatal("could not preserve the actual authenticated order's canonical effect identity")
	}
	t.Log("actual loopback POST /order, engine service auth + issuer ticket, held market (no V1 fallback), one native Book fill, one canonical committed wallet/outbox and terminal placement seal")
}

func nativePrivateHeldTLSRoundtrip(t *testing.T, ctx context.Context, dir string, cfg ownedTransportProbePlan, d *futuresV2OrderDispatch, l *nativeHeldOrderLane) (OrderResponse, OrderResponse) {
	t.Helper()
	ca, peer, pin, serverCert, serverPin := privateHeldTestCertificate(t)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	observed := make(chan futuresV2Outcome, 4)
	mux := http.NewServeMux()
	mux.HandleFunc(standardV2PrivateHeldOrderPath, standardV2PrivateHeldOrderHTTP(d, pin, map[string]standardV2PrivateHeldLane{l.scope.Symbol: {
		Epoch: cfg.ReleaseEpoch, Submit: func(c context.Context, scope futuresV2Scope, r futuresV2Request, proof string) (futuresV2Outcome, error) {
			// Native-only adaptor: actual wallet resolver and SQL admission run
			// in Dispatch, where the fixture independently checks preknown terms.
			out, e := l.Dispatch(context.WithValue(c, futuresV2VerifiedGatewayKey{}, futuresV2VerifiedGateway{scope, r, proof}), scope, r)
			if e == nil {
				observed <- out
			}
			return out, e
		},
	}}))
	cancelObserved := make(chan wallet.OwnedCancelResult, 4)
	if cfg.Phase == "private-cancel" {
		mux.HandleFunc(standardV2PrivateHeldCancelStatePath, standardV2PrivateHeldCancelStateHTTP(d, pin, map[string]standardV2PrivateCancelStateLane{l.scope.Symbol: {
			Epoch: cfg.ReleaseEpoch,
			Read: func(c context.Context, scope futuresV2Scope, in wallet.OwnedCancelRequest) (standardV2OwnedCancelState, error) {
				l.mu.Lock()
				defer l.mu.Unlock()
				if l.blocked {
					return standardV2OwnedCancelState{}, errV2LaneAuthority
				}
				return readPrivateOwnedCancelState(c, scope, in, l.authority, l.lease, func() error { return l.AssertCurrent(c, scope) })
			},
		}}))
		mux.HandleFunc(standardV2PrivateHeldCancelPath, standardV2PrivateHeldCancelHTTP(d, pin, map[string]standardV2PrivateCancelLane{l.scope.Symbol: {
			Epoch: cfg.ReleaseEpoch, Cancel: func(c context.Context, scope futuresV2Scope, in wallet.OwnedCancelRequest) (wallet.OwnedCancelResult, error) {
				l.mu.Lock()
				defer l.mu.Unlock()
				if l.blocked {
					return wallet.OwnedCancelResult{}, errV2LaneAuthority
				}
				out, e := applyPrivateOwnedCancel(c, scope, in, l.book, l.authority, l.lease, func() error { return l.AssertCurrent(c, scope) }, func() error { l.blocked = true; return wallet.ErrUnknown })
				if e == nil {
					cancelObserved <- out
				}
				return out, e
			},
		}}))
	}
	s := httptest.NewUnstartedServer(mux)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	driver := os.Getenv("BITDX_HELD_BACKEND_PROBE")
	if driver != "" {
		s.TLS.Certificates = []tls.Certificate{serverCert}
	}
	s.StartTLS()
	defer s.Close()
	if driver != "" {
		runNativeBackendHeldDriver(t, ctx, driver, s.URL, ca, peer, pin, serverPin, cfg, cfg.Maker, string(models.StatusOpen), 0)
		runNativeBackendHeldDriver(t, ctx, driver, s.URL, ca, peer, pin, serverPin, cfg, cfg.Taker, string(models.StatusFilled), cfg.Taker.Command.QtyRaw)
		close(observed)
		a, aOK := <-observed
		b, bOK := <-observed
		if !aOK || !bOK || len(observed) != 0 {
			t.Fatal("backend HTTP did not produce exactly two matcher admissions")
		}
		if cfg.Phase == "private-cancel" {
			runNativeBackendHeldCancelRoundtrip(t, ctx, driver, dir, s.URL, ca, peer, pin, serverPin, cfg, cancelObserved, l.book)
		}
		t.Log("actual normal backend authenticated Trade HTTP and pinned outbound client reached private gateway mTLS identity and held path, canonical wallet resolver/admit, Book fill, audited wallet commit and terminal placement seal")
		return OrderResponse{OrderID: a.OrderID, Status: string(a.Status), TradeIDs: a.TradeIDs}, OrderResponse{OrderID: b.OrderID, Status: string(b.Status), TradeIDs: b.TradeIDs}
	}
	tr := s.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	tr.TLSClientConfig.Certificates = []tls.Certificate{peer}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	send := func(in ownedTransportProbeAdmission, proof string, want int) OrderResponse {
		side := models.Buy
		if in.Command.Side == "SHORT" {
			side = models.Sell
		}
		raw, _ := json.Marshal(standardV2PrivateHeldOrder{cfg.Symbol, in.Command.UserID, in.ClientID, cfg.Release, cfg.ReleaseEpoch, side, in.Command.LimitPriceRaw, in.Command.QtyRaw, int(in.Command.Leverage)})
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, s.URL+standardV2PrivateHeldOrderPath, bytes.NewReader(raw))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(futuresV2GatewayProofHeader, proof)
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			body, _ := io.ReadAll(io.LimitReader(res.Body, 1024))
			t.Fatalf("private mTLS held route got %d wanted %d: %s", res.StatusCode, want, body)
		}
		var out standardV2PrivateHeldOutcome
		if want == 200 && (json.NewDecoder(res.Body).Decode(&out) != nil || out.ReleaseRef != cfg.Release || out.ClientID != in.ClientID ||
			out.Account != in.Command.UserID || out.QuantityRaw != in.Command.QtyRaw) {
			t.Fatal("private exact held order result unavailable")
		}
		return OrderResponse{OrderID: out.OrderID, Status: string(out.Status), TradeIDs: out.TradeIDs}
	}
	send(cfg.Maker, cfg.Taker.Ticket, 503)
	m := send(cfg.Maker, cfg.Maker.Ticket, 200)
	n := send(cfg.Taker, cfg.Taker.Ticket, 200)
	t.Log("private gateway mTLS identity and held path, canonical wallet resolver/admit, Book fill, audited wallet commit and terminal placement seal passed")
	return m, n
}

func runNativeBackendHeldDriver(t *testing.T, ctx context.Context, driver, origin string, ca *x509.Certificate, peer tls.Certificate, gateway, server standardV2PrivateGatewayIdentity,
	cfg ownedTransportProbePlan, entry ownedTransportProbeAdmission, status string, filled int64) {
	t.Helper()
	st, e := os.Lstat(driver)
	if e != nil || !filepath.IsAbs(driver) || !strings.HasPrefix(filepath.Base(filepath.Dir(driver)), "bitdx-v2-book-probe-") ||
		filepath.Base(driver) != "backend-held-probe" || !st.Mode().IsRegular() || !walletBookOwned(st, 0700) {
		t.Fatal("not an owned native backend gateway driver")
	}
	dir, e := os.MkdirTemp("/tmp", "bitdx-v2-wallet-interop-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	write := func(n string, b []byte) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(dir, n), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write("marker", []byte("BITDX_STANDARD_HELD_BACKEND_INTEROP_V1\n"))
	write("matcher-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	write("gateway-cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peer.Certificate[0]}))
	key, e := x509.MarshalPKCS8PrivateKey(peer.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	write("gateway-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	wire, e := json.Marshal(entry.Command)
	if e != nil {
		t.Fatal(e)
	}
	p, e := json.Marshal(map[string]any{"origin": origin, "matcherURI": server.URI, "matcherServerName": "127.0.0.1",
		"matcherPin": server.PublicKeyDigest, "gatewayURI": gateway.URI, "gatewayPin": gateway.PublicKeyDigest,
		"releaseRef": cfg.Release, "releaseEpoch": cfg.ReleaseEpoch, "symbol": cfg.Symbol, "account": entry.Command.UserID, "clientId": entry.ClientID,
		"approvalId": entry.ApprovalID, "orderId": entry.Command.OrderID, "command": wire, "commandDigest": standardV2PreflightDigest(wire),
		"ticket": entry.Ticket, "expiresAt": entry.ExpiresAt, "issuerEpoch": entry.IssuerEpoch, "intentId": entry.IntentID, "consentDigest": entry.ConsentDigest,
		"expectedStatus": status, "expectedFilled": fp.Fixed(filled).String()})
	if e != nil {
		t.Fatal(e)
	}
	write("held-backend-probe.json", p)
	cmd := exec.CommandContext(ctx, driver, "-test.run", "^TestNativeStandardBackendToPrivateHeldMatcher$", "-test.v")
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH"), "BITDX_HELD_BACKEND_FIXTURE_DIR=" + dir}
	out, e := cmd.CombinedOutput()
	if e != nil || !strings.Contains(string(out), "--- PASS: TestNativeStandardBackendToPrivateHeldMatcher") {
		t.Fatalf("native normal Trade HTTP driver failed: %v\n%s", e, out)
	}
	t.Logf("native backend HTTP result: %s", out)
}

func waitNativeCancelFile(t *testing.T, ctx context.Context, dir, n string) []byte {
	t.Helper()
	path := filepath.Join(dir, n)
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, e := os.Lstat(path); e == nil {
			return walletBookPrivateFile(t, dir, n)
		} else if !errors.Is(e, os.ErrNotExist) {
			t.Fatal(e)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("native cancel synchronization did not receive %s: %v", n, ctx.Err())
		case <-tick.C:
		}
	}
}
func runNativeBackendHeldCancelRoundtrip(t *testing.T, ctx context.Context, driver, exchange, origin string, ca *x509.Certificate, peer tls.Certificate,
	gateway, server standardV2PrivateGatewayIdentity, cfg ownedTransportProbePlan, cancelObserved <-chan wallet.OwnedCancelResult, book *matching.Engine) {
	t.Helper()
	write := func(d, n string, b []byte) {
		t.Helper()
		p := filepath.Join(d, n)
		tmp := p + ".next"
		if e := os.WriteFile(tmp, b, 0600); e != nil {
			t.Fatal(e)
		}
		if e := os.Rename(tmp, p); e != nil {
			t.Fatal(e)
		}
	}
	before, ok := book.OrderByID(cfg.Maker.Command.OrderID)
	if !ok || before.Status != models.StatusPartiallyFilled || int64(before.Filled) != cfg.Taker.Command.QtyRaw {
		t.Fatal("cancel fixture lacks the actual partially filled remainder")
	}
	write(exchange, "cancel-after-fill", []byte(before.ID))
	var in wallet.OwnedCancelRequest
	raw := waitNativeCancelFile(t, ctx, exchange, "cancel-native-plan.json")
	if !strictNativeCancelPlan(raw, &in) || in.Command.OrderID != before.ID || in.Command.UserID != before.AccountID || in.Command.ExpectedVersion != 2 {
		t.Fatal("wrong canonical cancel handoff plan")
	}

	roots := x509.NewCertPool()
	roots.AddCert(ca)
	readTransport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots,
			ServerName: "127.0.0.1", Certificates: []tls.Certificate{peer}, VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
					return errV2LaneAuthority
				}
				cert := cs.PeerCertificates[0]
				if len(cert.URIs) != 1 || cert.URIs[0].String() != server.URI ||
					standardV2PreflightDigest(cert.RawSubjectPublicKeyInfo) != server.PublicKeyDigest {
					return errV2LaneAuthority
				}
				return nil
			}},
	}
	defer readTransport.CloseIdleConnections()
	readClient := &http.Client{Transport: readTransport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	inspect := func() standardV2OwnedCancelState {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+standardV2PrivateHeldCancelStatePath, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := readClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var out standardV2OwnedCancelState
		data, err := io.ReadAll(io.LimitReader(res.Body, 4097))
		if err != nil || len(data) > 4096 || res.StatusCode != 200 || standardV2PreflightDecode(data, &out) != nil ||
			!out.validFor(in, out.WriterGeneration) || out.FilledRaw != int64(before.Filled) ||
			bytes.Contains(data, []byte("walletTotal")) {
			t.Fatalf("native owned cancellation inquiry rejected: HTTP %d", res.StatusCode)
		}
		return out
	}
	pre := inspect()
	if pre.Status != models.StatusPartiallyFilled || pre.Version != 2 || pre.OpenHoldRaw != 22_000_000 ||
		pre.PositionHoldRaw != 22_000_000 || pre.EffectID != "" {
		t.Fatal("native owner inquiry did not prove exact filled state and remainder lock")
	}
	dir, e := os.MkdirTemp("/tmp", "bitdx-v2-wallet-interop-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	write(dir, "marker", []byte("BITDX_STANDARD_HELD_CANCEL_BACKEND_INTEROP_V1\n"))
	write(dir, "matcher-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	write(dir, "gateway-cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peer.Certificate[0]}))
	key, e := x509.MarshalPKCS8PrivateKey(peer.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	write(dir, "gateway-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	b, e := json.Marshal(map[string]any{"origin": origin, "matcherURI": server.URI, "matcherServerName": "127.0.0.1",
		"matcherPin": server.PublicKeyDigest, "gatewayURI": gateway.URI, "gatewayPin": gateway.PublicKeyDigest,
		"releaseRef": in.ReleaseRef, "releaseEpoch": in.ReleaseEpoch, "symbol": in.Command.Symbol, "account": in.Command.UserID, "orderId": in.Command.OrderID,
		"orderVersion": in.Command.ExpectedVersion, "intentId": in.IntentID, "consentDigest": in.ConsentDigest, "expectedFilled": before.Filled.String()})
	if e != nil {
		t.Fatal(e)
	}
	write(dir, "held-cancel-backend-probe.json", b)
	run := func() {
		cmd := exec.CommandContext(ctx, driver, "-test.run", "^TestNativeStandardBackendToPrivateHeldCancel$", "-test.v")
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH"), "BITDX_HELD_BACKEND_CANCEL_FIXTURE_DIR=" + dir}
		raw, e := cmd.CombinedOutput()
		if e != nil || !strings.Contains(string(raw), "--- PASS: TestNativeStandardBackendToPrivateHeldCancel") {
			t.Fatalf("native normal Cancel HTTP driver failed: %v\n%s", e, raw)
		}
		t.Logf("native backend Cancel HTTP: %s", raw)
	}
	read := func() wallet.OwnedCancelResult {
		select {
		case a := <-cancelObserved:
			return a
		case <-ctx.Done():
			t.Fatal("native gateway did not deliver a durable cancel receipt")
			return wallet.OwnedCancelResult{}
		}
	}
	run()
	first := read()
	if first.Receipt.Replayed || first.FilledAfterRaw != int64(before.Filled) || first.ReleasedRaw <= 0 {
		t.Fatal("wrong first terminal cancel for held partial order")
	}
	if _, ok := book.OrderByID(before.ID); ok {
		t.Fatal("confirmed canceled remainder stayed in the native Book")
	}
	post := inspect()
	if post.Status != models.StatusCancelled || post.Version != 3 || post.OpenHoldRaw != 0 ||
		post.PositionHoldRaw != pre.PositionHoldRaw || post.EffectID != first.Receipt.EffectID {
		t.Fatal("native owner inquiry did not preserve the position and prove the exact terminal effect")
	}
	write(exchange, "cancel-first-confirmed", []byte(first.Receipt.EffectID))
	waitNativeCancelFile(t, ctx, exchange, "cancel-ready-replay")
	run()
	next := read()
	if !next.Receipt.Replayed || !sameV2CancelReceipt(first, next) {
		t.Fatal("cold replay did not return same immutable cancel receipt")
	}
	if _, ok := book.OrderByID(before.ID); ok {
		t.Fatal("cold replay recreated a canceled Book order")
	}
	if cold := inspect(); cold != post {
		t.Fatal("cold native owner inquiry changed the terminal order state or receipt")
	}
	t.Log("actual private owner inquiry and normal backend cancel HTTP through pinned matcher and native wallet confirmed the same partial-order receipt after cold PostgreSQL restart")
}

func strictNativeCancelPlan(raw []byte, out *wallet.OwnedCancelRequest) bool {
	return standardV2PreflightDecode(raw, out) == nil && out.Valid()
}
