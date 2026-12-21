//go:build darwin || linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"

	fp "github.com/dex/matching-engine/internal/fixedpoint"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

const standardStartupLease = "isolated-standard-startup-opaque-capability-0123456789"

type startupAuthorityFixture struct {
	*ownedFixture
	ok         bool
	approval   string
	bookReads  int
	failureAt  int
	assertions int
}

func (a *startupAuthorityFixture) ReadBook(ctx context.Context, s futuresV2Scope) (standardV2OwnedSnapshot, error) {
	a.bookReads++
	if !a.ok {
		return standardV2OwnedSnapshot{}, errV2LaneAuthority
	}
	return a.ownedFixture.ReadBook(ctx, s)
}
func (a *startupAuthorityFixture) RecoverCutover(ctx context.Context, s futuresV2Scope) (standardV2CutoverCheckpoint, error) {
	c, e := a.ownedFixture.RecoverCutover(ctx, s)
	c.ApprovalRef = a.approval
	return c, e
}
func (a *startupAuthorityFixture) AssertCurrent(ctx context.Context, s futuresV2Scope) error {
	a.assertions++
	if a.failureAt > 0 && a.assertions >= a.failureAt {
		return errV2LaneAuthority
	}
	return a.ownedFixture.AssertCurrent(ctx, s)
}

type startupProviderFixture struct {
	t             *testing.T
	authorities   map[string]*startupAuthorityFixture
	mu            sync.Mutex
	opens, closes []string
	lastOpen      string
	fault         string
}

func (p *startupProviderFixture) OpenApprovedLane(_ context.Context, r standardV2ProviderRequest) (standardV2ProviderBinding, error) {
	s := r.Scope.Symbol
	p.mu.Lock()
	p.opens = append(p.opens, s)
	p.lastOpen = s
	p.mu.Unlock()
	a, found := p.authorities[s]
	if !found {
		return standardV2ProviderBinding{}, errV2LaneAuthority
	}
	client, lease := startupTestPrivateClient(p.t, r.Scope)
	if p.fault == "wrong wallet authority" {
		r.WalletAuthorityRef = "other-custodian"
	}
	if p.fault == "wrong lease" {
		lease, _ = wallet.NewLease(r.Scope.Symbol, r.Scope.Writer, r.Scope.Epoch, standardStartupLease+"-other")
	}
	if p.fault == "wrong outbox" {
		r.OutboxCursor++
	}
	return standardV2ProviderBinding{Attestation: r, Authority: a, Client: client, Lease: lease, Close: func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.closes = append(p.closes, s)
	}}, nil
}

func startupTestPrivateClient(t *testing.T, s futuresV2Scope) (*wallet.Client, wallet.Lease) {
	t.Helper()
	now := time.Now()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, e := x509.CreateCertificate(rand.Reader, root, root, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	writerURI, e := url.Parse("spiffe://fixture.local/startup-writer")
	if e != nil {
		t.Fatal(e)
	}
	p, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		URIs: []*url.URL{writerURI}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	certDER, e := x509.CreateCertificate(rand.Reader, cert, root, p, key)
	if e != nil {
		t.Fatal(e)
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		t.Fatal(e)
	}
	pemBytes := func(typ string, raw []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: raw}) }
	c, e := wallet.NewClient(wallet.Config{Origin: "https://127.0.0.1:1", ServerName: "127.0.0.1", WalletURI: "spiffe://fixture.local/unopened-wallet",
		WriterURI: writerURI.String(), Symbol: s.Symbol, Writer: s.Writer,
		ServerCAPEM: pemBytes("CERTIFICATE", rootDER), WriterCertPEM: pemBytes("CERTIFICATE", certDER), WriterKeyPEM: pemBytes("PRIVATE KEY", keyDER)})
	if e != nil {
		t.Fatal(e)
	}
	l, e := wallet.NewLease(s.Symbol, s.Writer, s.Epoch, standardStartupLease)
	if e != nil {
		t.Fatal(e)
	}
	// The startup phase may only recover through the fixture authority. A
	// write will go to an intentionally unopened loopback wallet and fail.
	return c, l
}

func startupFixture(t *testing.T, symbols []string) (*matching.Registry, standardV2CandidateConfig, *startupProviderFixture, time.Time) {
	t.Helper()
	return startupFixtureRelease(t, symbols, "dry-run-release")
}

func startupFixtureRelease(t *testing.T, symbols []string, release string) (*matching.Registry, standardV2CandidateConfig, *startupProviderFixture, time.Time) {
	t.Helper()
	held, e := matching.NewHeldFuturesContracts(symbols)
	if e != nil {
		t.Fatal(e)
	}
	reg := matching.NewRegistryWithHeldFutures(nil, nil, nil, nil, held)
	t.Cleanup(reg.StopAll)
	cfg := standardV2CandidateConfig{Mode: "prepare", HostRef: "single-fixture-matcher", Release: release}
	provider := &startupProviderFixture{t: t, authorities: map[string]*startupAuthorityFixture{}}
	holdApproval := "dry-run-operator-approval"
	cfg.HoldInventoryJSON, _ = json.Marshal(standardV2PreflightHolds{Version: 1, HostRef: cfg.HostRef, Release: cfg.Release,
		ApprovalRef: holdApproval, HeldSymbols: symbols})
	now := time.Now().Truncate(time.Second)
	for _, symbol := range symbols {
		f := preflightTestFixture(t)
		f.pins.DryRun.Symbol = symbol
		f.pins.DryRun.Release = cfg.Release
		f.pins.HostRef = cfg.HostRef
		f.pins.HoldsDigest = standardV2PreflightDigest(cfg.HoldInventoryJSON)
		tail := f.chain[1].State
		tail.Symbol = symbol
		tail.Release = release
		tail.ObservedUnix = now.Unix() - 7
		tail.ExpiresUnix = now.Unix() + 60
		tail.Locks.V2PendingLiabilityRaw = 0
		tail.Locks.V2UnresolvedEffects = 0
		tail.PublishedCursor = tail.OutboxCursor
		h := sha256.Sum256([]byte(standardStartupLease))
		tail.LeaseIdentityDigest = hex.EncodeToString(h[:])
		scope := futuresV2Scope{Symbol: symbol, Release: cfg.Release, Writer: tail.WriterID, Checkpoint: tail.WalletCheckpoint, Epoch: tail.WriterGeneration}
		path := filepath.Join(t.TempDir(), "authority-recovery-fixture.json")
		seed := newOwnedFixture(t, path, scope)
		p := futuresV2Request{Operation: futuresV2Place, Symbol: symbol, Account: "buyer", ClientID: "resting-owned", Side: models.Buy,
			Price: fp.FromInt64(100), Qty: fp.FromInt64(1), Leverage: 10}
		id := standardV2OrderID(scope, p)
		seed.Orders[id] = standardV2OwnedOrder{ID: id, Place: p, Version: 1, CreatedNS: now.UnixNano(), HeldRaw: 10_000_000, Status: models.StatusOpen}
		if e := seed.save(); e != nil {
			t.Fatal(e)
		}
		recovered := newOwnedFixture(t, path, scope)
		snap, e := recovered.ReadBook(t.Context(), scope)
		if e != nil {
			t.Fatal(e)
		}
		tail.OwnedBookDigest = standardV2Hash(snap.Orders)
		f.cash.Symbol = symbol
		f.cash.Release = cfg.Release
		f.cash.WalletCheckpoint = tail.WalletCheckpoint
		raw, e := json.Marshal(f.cash)
		if e != nil {
			t.Fatal(e)
		}
		tail.CustodyDigest = standardV2PreflightDigest(raw)
		base := f.chain[0].State
		base.Symbol = symbol
		base.Release = release
		base.ObservedUnix = now.Unix() - 8
		base.LeaseIdentityDigest = tail.LeaseIdentityDigest
		tail.PreviousDigest = standardV2DryRunDigest(base)
		f.pins.DryRun.HeadDigest = standardV2DryRunDigest(tail)
		f.pins.DryRun.HeadSequence = 2
		manifest, e := json.Marshal(f.pins)
		if e != nil {
			t.Fatal(e)
		}
		cfg.Contracts = append(cfg.Contracts, standardV2CandidateEvidence{ManifestJSON: manifest, ApprovedManifestSHA: standardV2PreflightDigest(manifest),
			Chain: []standardV2DryRunEnvelope{f.k.sign(base), f.k.sign(tail)}, CustodyJSON: raw})
		provider.authorities[symbol] = &startupAuthorityFixture{ownedFixture: recovered, ok: true, approval: holdApproval}
	}
	return reg, cfg, provider, now
}

func TestStandardV2StartupRehearsesSignedExactLanesAndCleanup(t *testing.T) {
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", dispatchService)
	reg, cfg, p, now := startupFixture(t, []string{"ETH-BI2XUSD", "BTC-BI2XUSD"})
	b, e := prepareStandardFuturesV2Startup(t.Context(), reg, cfg, p, now)
	if e != nil || len(b.dispatch.lanes) != 2 || len(reg.Engines()) != 0 {
		t.Fatalf("confirmed exact candidate failed: %v", e)
	}
	t.Cleanup(b.Close)
	legacy := 0
	status := func(symbol string, want int) {
		t.Helper()
		a := p.authorities[symbol]
		q := url.Values{"market": {"FUTURES"}, "symbol": {symbol}, "account": {"buyer"}, "id": {"old"}}
		if a != nil {
			for id := range a.Orders {
				q.Set("id", id)
			}
		}
		req := httptest.NewRequest(http.MethodGet, "/order/status?"+q.Encode(), nil)
		req.Header.Set("X-Engine-Secret", dispatchService)
		if a != nil {
			req.Header.Set(futuresV2GatewayProofHeader, "local-account:buyer")
		}
		r := httptest.NewRecorder()
		requireEngineServiceAuth(b.dispatch.wrap(futuresV2Status, func(w http.ResponseWriter, r *http.Request) {
			legacy++
			w.WriteHeader(204)
		}))(r, req)
		if r.Code != want {
			t.Fatalf("%s status %d want %d: %s", symbol, r.Code, want, r.Body)
		}
	}
	status("BTC-BI2XUSD", 200)
	status("ETH-BI2XUSD", 200)
	var lanes []*standardV2OwnedBook
	for _, lane := range b.dispatch.lanes {
		lanes = append(lanes, lane.authority.(*standardV2OwnedBook))
	}
	b.Close()
	b.Close()
	status("BTC-BI2XUSD", 503)
	status("ETH-BI2XUSD", 503)
	status("BI2X-BI2XUSD", 204)
	if legacy != 1 || len(p.opens) != 2 || p.opens[0] != "BTC-BI2XUSD" || len(p.closes) != 2 || p.closes[0] != "ETH-BI2XUSD" {
		t.Fatalf("unsafe legacy, uncertain opening order or duplicate cleanup: legacy=%d open=%v close=%v", legacy, p.opens, p.closes)
	}
	for _, lane := range lanes {
		if lane.ref != nil || !lane.blocked {
			t.Fatal("native Book leaked after candidate cleanup")
		}
	}
}

func TestStandardV2StartupFailureNeverExposesPartialLanes(t *testing.T) {
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", dispatchService)
	for _, name := range []string{"disabled held", "activation denied", "no production provider", "incomplete scope", "duplicate", "tampered manifest", "tampered head", "wallet authority", "wrong lease", "unknown outbox",
		"second book fails", "first fence lost at final barrier", "book digest changes", "cutover approval changes"} {
		t.Run(name, func(t *testing.T) {
			reg, cfg, p, now := startupFixture(t, []string{"BTC-BI2XUSD", "ETH-BI2XUSD"})
			var provider standardV2CandidateProvider = p
			wantOpened := 0
			switch name {
			case "disabled held":
				cfg = standardV2CandidateConfig{}
				provider = nil
			case "activation denied":
				cfg.Mode = "active"
			case "no production provider":
				provider = nil
			case "incomplete scope":
				cfg.Contracts = cfg.Contracts[:1]
			case "duplicate":
				cfg.Contracts[1] = cfg.Contracts[0]
			case "tampered manifest":
				cfg.Contracts[1].ManifestJSON = append(cfg.Contracts[1].ManifestJSON, ' ')
			case "tampered head":
				var pins standardV2PreflightPins
				if e := json.Unmarshal(cfg.Contracts[1].ManifestJSON, &pins); e != nil {
					t.Fatal(e)
				}
				pins.DryRun.HeadDigest = standardV2Hash("different")
				raw, e := json.Marshal(pins)
				if e != nil {
					t.Fatal(e)
				}
				cfg.Contracts[1].ManifestJSON, cfg.Contracts[1].ApprovedManifestSHA = raw, standardV2PreflightDigest(raw)
			case "wallet authority":
				wantOpened = 1
				p.fault = "wrong wallet authority"
			case "wrong lease":
				wantOpened = 1
				p.fault = "wrong lease"
			case "unknown outbox":
				wantOpened = 1
				p.fault = "wrong outbox"
			case "second book fails":
				wantOpened = 2
				p.authorities["ETH-BI2XUSD"].ok = false
			case "first fence lost at final barrier":
				wantOpened = 2
				p.authorities["BTC-BI2XUSD"].failureAt = 4
			case "book digest changes":
				wantOpened = 2
				for id := range p.authorities["ETH-BI2XUSD"].Orders {
					delete(p.authorities["ETH-BI2XUSD"].Orders, id)
				}
			case "cutover approval changes":
				wantOpened = 2
				p.authorities["ETH-BI2XUSD"].approval = "unreviewed"
			}
			out, e := prepareStandardFuturesV2Startup(t.Context(), reg, cfg, provider, now)
			if name == "disabled held" {
				if e != nil {
					t.Fatal(e)
				}
			} else if !errors.Is(e, errV2LaneAuthority) {
				t.Fatalf("unsafe startup accepted: %v", e)
			}
			if out == nil || len(out.dispatch.lanes) != 0 || len(reg.Engines()) != 0 || len(p.opens) != wantOpened || len(p.closes) != wantOpened {
				t.Fatalf("partial authority or resource leak: opened=%v closed=%v", p.opens, p.closes)
			}
			legacy := 0
			got := dispatchHTTP(out.dispatch, futuresV2Place, dispatchParams("buyer", "no-fallback").Encode(), true, &legacy)
			if got.Code != 503 || legacy != 0 {
				t.Fatal("refused held order fell back to V1")
			}
			out.Close()
		})
	}
}
