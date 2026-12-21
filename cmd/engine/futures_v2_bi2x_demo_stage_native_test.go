//go:build darwin || linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/futuresv2scope"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

const bi2xDemoProofPath = "/internal/v2/demo/bi2x/wallet-evidence"

type bi2xDemoStagePin struct {
	Origin, ServerURI, ServerSPKI, WriterURI                     string
	Release, Writer, Lease, Checkpoint, Approval, SnapshotSHA256 string
	EffectID, TradeID, PolicyDigest                              string
	Epoch, Generation, Sequence                                  int64
	Signer                                                       ed25519.PublicKey
	Phase                                                        string
}
type bi2xDemoStageRequest struct {
	CheckpointRef   string `json:"checkpointRef"`
	MinimumSequence int64  `json:"minimumSequence"`
	EffectID        string `json:"effectId,omitempty"`
}
type bi2xDemoStageManifest struct {
	Version               int       `json:"version"`
	Symbol                string    `json:"symbol"`
	Release               string    `json:"releaseRef"`
	Epoch                 int64     `json:"releaseEpoch"`
	Writer                string    `json:"writer"`
	Generation            int64     `json:"generation"`
	Checkpoint            string    `json:"checkpointRef"`
	Sequence              int64     `json:"sequence"`
	Approval              string    `json:"approvalRef"`
	Product               string    `json:"product"`
	Currency              string    `json:"currency"`
	IssuedAt              time.Time `json:"issuedAt"`
	ExpiresAt             time.Time `json:"expiresAt"`
	SnapshotSHA256        string    `json:"snapshotSHA256"`
	V1Drained             bool      `json:"v1Drained"`
	V1Orders              int64     `json:"v1Orders"`
	V1Positions           int64     `json:"v1Positions"`
	V1OrderLocks          int64     `json:"v1OrderLocks"`
	V1CashLocks           int64     `json:"v1CashLocks"`
	V1UnreconciledEffects int64     `json:"v1UnreconciledEffects"`
}
type bi2xDemoStageReceipt struct {
	EffectID            string `json:"effectId"`
	EvidenceID          string `json:"evidenceId"`
	TradeID             string `json:"tradeId"`
	CandidateDigest     string `json:"candidateDigest"`
	WalletCommandDigest string `json:"walletCommandDigest"`
	WriterGeneration    int64  `json:"writerGeneration"`
	ExecutedAt          string `json:"executedAt"`
}
type bi2xDemoStageEnvelope struct {
	DemoOnly bool `json:"demoOnly"`
	Recovery struct {
		Sequence  int64  `json:"sequence"`
		Snapshot  []byte `json:"snapshot"`
		Manifest  []byte `json:"manifest"`
		Signature []byte `json:"signature"`
	} `json:"recovery"`
	Receipt *bi2xDemoStageReceipt `json:"receipt,omitempty"`
}
type bi2xDemoInventory struct {
	Symbol, ReleaseRef string
	ReleaseEpoch       int64
	Orders             []wallet.RecoveryOrder
	Positions          []wallet.RecoveryPosition
	Effects            []wallet.RecoveryEffect
	Outbox             []wallet.RecoveryEvent
	CustodyReconciled  bool
	UnresolvedEffects  int64
}

func validateBI2XDemoStageProof(cfg bi2xDemoStagePin, e bi2xDemoStageEnvelope, now time.Time) (standardV2OwnedSnapshot, error) {
	var empty standardV2OwnedSnapshot
	r, signed := e.Receipt, e.Recovery
	if !e.DemoOnly || r == nil || now.IsZero() || !validOperatorPublicKey(cfg.Signer) || signed.Sequence != cfg.Sequence ||
		len(signed.Snapshot) == 0 || len(signed.Snapshot) > 1<<20 || len(signed.Manifest) == 0 || len(signed.Manifest) > 8192 ||
		len(signed.Signature) != ed25519.SignatureSize || !ed25519.Verify(cfg.Signer, signed.Manifest, signed.Signature) {
		return empty, errV2LaneAuthority
	}
	var m bi2xDemoStageManifest
	if standardV2PreflightDecode(signed.Manifest, &m) != nil {
		return empty, errV2LaneAuthority
	}
	normalized, _ := json.Marshal(m)
	if !bytes.Equal(normalized, signed.Manifest) || m.Version != 1 || m.Symbol != standardV2BI2XContract ||
		m.Release != cfg.Release || m.Epoch != cfg.Epoch || m.Writer != cfg.Writer || m.Generation != cfg.Generation ||
		m.Checkpoint != cfg.Checkpoint || m.Approval != cfg.Approval || m.Sequence != cfg.Sequence || m.SnapshotSHA256 != cfg.SnapshotSHA256 ||
		m.SnapshotSHA256 != standardV2PreflightDigest(signed.Snapshot) || m.Product != "LIMIT_GTC" || m.Currency != standardV2BI2XQuote ||
		m.IssuedAt.IsZero() || m.IssuedAt.After(now) || !m.ExpiresAt.After(now) || m.ExpiresAt.Sub(m.IssuedAt) > 2*time.Minute ||
		!m.V1Drained || m.V1Orders != 0 || m.V1Positions != 0 || m.V1OrderLocks != 0 || m.V1CashLocks != 0 || m.V1UnreconciledEffects != 0 {
		return empty, errV2LaneAuthority
	}
	var s bi2xDemoInventory
	if standardV2PreflightDecode(signed.Snapshot, &s) != nil || s.Symbol != m.Symbol || s.ReleaseRef != m.Release || s.ReleaseEpoch != m.Epoch ||
		!s.CustodyReconciled || s.UnresolvedEffects != 0 || len(s.Orders) != 2 || len(s.Positions) != 2 || len(s.Effects) != 4 || len(s.Outbox) != 1 {
		return empty, errV2LaneAuthority
	}
	nowExec, execErr := time.Parse(time.RFC3339Nano, r.ExecutedAt)
	if r.EffectID != cfg.EffectID || !strings.HasPrefix(r.EffectID, "book-") || !validStandardV2Digest(strings.TrimPrefix(r.EffectID, "book-")) ||
		r.EvidenceID != "own-fill-"+r.CandidateDigest || r.TradeID != cfg.TradeID || r.WriterGeneration != cfg.Generation ||
		!validStandardV2Digest(r.CandidateDigest) || !validStandardV2Digest(r.WalletCommandDigest) ||
		execErr != nil || nowExec.IsZero() || nowExec.After(now) || r.ExecutedAt != nowExec.UTC().Format(time.RFC3339Nano) ||
		s.Outbox[0] != (wallet.RecoveryEvent{EffectID: r.EffectID, TradeID: r.TradeID, CandidateDigest: r.CandidateDigest}) {
		return empty, errV2LaneAuthority
	}
	var n int
	seen := map[string]bool{}
	for _, f := range s.Effects {
		if seen[f.ID] || !validStandardV2Digest(f.Digest) {
			return empty, errV2LaneAuthority
		}
		seen[f.ID] = true
		switch f.Kind {
		case "reserve":
			n++
		case "opening":
			if f != (wallet.RecoveryEffect{ID: r.EffectID, Kind: "opening", Digest: r.WalletCommandDigest}) {
				return empty, errV2LaneAuthority
			}
		default:
			return empty, errV2LaneAuthority
		}
	}
	if n != 3 {
		return empty, errV2LaneAuthority
	}
	// Projection supplies no lease or publication provenance, and can
	// never be used to construct a live-authorized BI2X Book.
	v := wallet.RecoverySnapshot{Symbol: s.Symbol, ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, CheckpointRef: m.Checkpoint,
		Writer: m.Writer, WriterGeneration: m.Generation, Sequence: m.Sequence, SnapshotSHA256: m.SnapshotSHA256, Orders: s.Orders}
	return standardV2OwnedRecoveryProjection(futuresV2Scope{Symbol: m.Symbol, Release: m.Release, Writer: m.Writer,
		Checkpoint: m.Checkpoint, Epoch: m.Generation}, v)
}

func TestNativeBI2XDemoProofJoinsTenScopeRehearsalButNeverRelease(t *testing.T) {
	dir := os.Getenv("BITDX_BI2X_MATCHER_DEMO_BRIDGE")
	if dir == "" {
		t.Skip("explicit native demo-only test handoff")
	}
	info, e := os.Lstat(dir)
	if e != nil || !filepath.IsAbs(dir) || !strings.HasPrefix(filepath.Base(dir), "bitdx-v2-wallet-interop-") ||
		!info.IsDir() || !walletBookOwned(info, 0700) || string(walletBookPrivateFile(t, dir, "marker")) != "BITDX_BI2X_DEMO_WALLET_MATCHER_V1\n" {
		t.Fatal("not the disposable BI2X demo bridge")
	}
	var cfg bi2xDemoStagePin
	if standardV2PreflightDecode(walletBookPrivateFile(t, dir, "bi2x-demo-probe.json"), &cfg) != nil ||
		cfg.Release != "canonical-fixture-release" || cfg.Writer != "wallet-fixture-writer" || cfg.Approval != "fixture-independent-demo-checkpoint" ||
		cfg.Checkpoint != "bi2x-demo-valid-checkpoint" || cfg.Epoch != 11 || cfg.Generation != 14 || cfg.Sequence != 3 || cfg.TradeID != "owned-canonical-trade" ||
		cfg.WriterURI != "spiffe://fixture.local/bi2x-demo-verified-native" || cfg.ServerURI != "spiffe://fixture.local/settlement-wallet" ||
		!validStandardV2Digest(cfg.ServerSPKI) || !validStandardV2Digest(cfg.PolicyDigest) || (cfg.Phase != "warm" && cfg.Phase != "cold") {
		t.Fatal("demo-only pinned scope is not exact")
	}
	u, e := url.Parse(cfg.Origin)
	if e != nil || u == nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.User != nil || u.Path != "" ||
		u.RawQuery != "" || u.RawPath != "" || u.ForceQuery || u.Fragment != "" {
		t.Fatal("demo cannot leave disposable loopback")
	}
	if os.Getenv("BITDX_TEST_PLATFORM_TLS_REDIS") == "" {
		t.Fatal("native BI2X feed proof must accompany demo read")
	}
	feed := nativeBI2XPlatformProof(t)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(walletBookPrivateFile(t, dir, "wallet-ca.pem")) {
		t.Fatal("missing isolated wallet CA")
	}
	pair, e := tls.X509KeyPair(walletBookPrivateFile(t, dir, "writer-cert.pem"), walletBookPrivateFile(t, dir, "writer-key.pem"))
	if e != nil {
		t.Fatal(e)
	}
	transport := &http.Transport{DisableCompression: true, MaxResponseHeaderBytes: 4096,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "127.0.0.1", RootCAs: roots, Certificates: []tls.Certificate{pair},
			VerifyConnection: func(s tls.ConnectionState) error {
				if len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 || len(s.PeerCertificates[0].URIs) != 1 ||
					s.PeerCertificates[0].URIs[0].String() != cfg.ServerURI || standardV2PreflightDigest(s.PeerCertificates[0].RawSubjectPublicKeyInfo) != cfg.ServerSPKI {
					return errV2LaneAuthority
				}
				return nil
			}}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	read := func(gen int64, want int) bi2xDemoStageEnvelope {
		t.Helper()
		var v bi2xDemoStageEnvelope
		raw, _ := json.Marshal(bi2xDemoStageRequest{cfg.Checkpoint, cfg.Sequence, cfg.EffectID})
		q, e := http.NewRequestWithContext(t.Context(), http.MethodPost, cfg.Origin+bi2xDemoProofPath, bytes.NewReader(raw))
		if e != nil {
			t.Fatal(e)
		}
		q.GetBody = nil
		q.Header.Set("Content-Type", "application/json")
		q.Header.Set(wallet.WriterOwnerHeader, cfg.Writer)
		q.Header.Set(wallet.WriterEpochHeader, strconv.FormatInt(gen, 10))
		q.Header.Set(wallet.WriterTokenHeader, cfg.Lease)
		res, e := client.Do(q)
		if e != nil {
			t.Fatal("real isolated private mTLS demo read unavailable", e)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("HTTP %d, expected %d", res.StatusCode, want)
		}
		if want == 200 {
			mt, _, e := mime.ParseMediaType(res.Header.Get("Content-Type"))
			b, re := io.ReadAll(io.LimitReader(res.Body, (1<<21)+1))
			if e != nil || mt != "application/json" || re != nil || len(b) > 1<<21 || standardV2PreflightDecode(b, &v) != nil {
				t.Fatal("invalid dedicated demo response")
			}
		}
		return v
	}
	proof := read(cfg.Generation, 200)
	bi, e := validateBI2XDemoStageProof(cfg, proof, time.Now().UTC())
	if e != nil {
		t.Fatal("matcher refused exact signed demo inventory/receipt", e)
	}
	bad := proof
	bad.DemoOnly = false
	if _, e = validateBI2XDemoStageProof(cfg, bad, time.Now().UTC()); e == nil {
		t.Fatal("unscoped evidence accepted")
	}
	wrong := cfg
	wrong.SnapshotSHA256 = strings.Repeat("a", 64)
	if _, e = validateBI2XDemoStageProof(wrong, proof, time.Now().UTC()); e == nil {
		t.Fatal("unapproved checkpoint digest accepted")
	}
	wrong = cfg
	wrong.Signer, _ = stageTestKey(t)
	if _, e = validateBI2XDemoStageProof(wrong, proof, time.Now().UTC()); e == nil {
		t.Fatal("unapproved signature accepted")
	}
	read(cfg.Generation-1, 409)
	var orders []*models.Order
	var bid, ask fixedpoint.Fixed
	seen := map[string]bool{}
	for _, row := range bi.Orders {
		if seen[row.ID] || !restingFuturesV2(row.Status) {
			t.Fatal("duplicate or terminal mirror row")
		}
		seen[row.ID] = true
		o := row.mirror()
		if o.Side == models.Buy && o.Price > bid {
			bid = o.Price
		}
		if o.Side == models.Sell && (ask == 0 || o.Price < ask) {
			ask = o.Price
		}
		orders = append(orders, o)
	}
	if bid == 0 || (ask > 0 && bid >= ask) {
		t.Fatal("demo book crossed or missing native resting bids")
	}
	// Read-only actual Book mirror, not in any HTTP or legacy registry.
	book := matching.NewEngine(standardV2BI2XContract, models.Futures, standardV2MirrorEvents{}, bi2xDemoNoSettle{}, nil, 0)
	defer book.Stop()
	if e = book.Restore(orders); e != nil || len(book.AllOrders()) != 2 {
		t.Fatal("dedicated demo Book recovery did not restore both resting orders", e)
	}
	restored := book.AllOrders()
	wantIDs := []string{orders[0].ID, orders[1].ID}
	gotIDs := []string{restored[0].ID, restored[1].ID}
	sort.Strings(wantIDs)
	sort.Strings(gotIDs)
	if !slices.Equal(wantIDs, gotIDs) {
		t.Fatal("restored order identity changed")
	}
	if !feed.ObservedAt.Add(standardV2BI2XMarkAge).After(time.Now().UTC()) {
		t.Fatal("independent BI2X mark went stale during rehearsal")
	}
	var other []string
	for _, m := range currentMarkets {
		if m.market == models.Futures && futuresv2scope.EligibleContract(m.symbol) {
			other = append(other, m.symbol)
		}
	}
	sort.Strings(other)
	reg, c, provider, now := startupFixture(t, other)
	live, err := prepareStandardFuturesV2Startup(t.Context(), reg, c, provider, now)
	if err != nil || len(live.dispatch.lanes) != 9 {
		t.Fatal("nine standard isolated proofs failed", err)
	}
	defer live.Close()
	rows := standardV2StagingInventoryWithPlatform(reg, &standardV2CandidateService{startup: live}, "EXACT_NATIVE_FEED_OBSERVED")
	if len(rows) != 10 || standardV2AllFuturesStaged(rows) {
		t.Fatal("separate demo custody was credited as standard BI2X authority")
	}
	if _, exists := live.dispatch.lanes[standardV2BI2XContract]; exists {
		t.Fatal("demo wallet entered standard dispatch")
	}
	if _, e = wallet.NewLease(standardV2BI2XContract, cfg.Writer, cfg.Generation, cfg.Lease); e == nil {
		t.Fatal("demo scope obtained live wallet capability")
	}
	for _, s := range other {
		if _, e = reg.GetOrCreate(s, models.Futures); !errors.Is(e, matching.ErrFuturesBookHeld) {
			t.Fatal("candidate staging reopened V1", s, e)
		}
	}
	body, _ := json.Marshal(struct {
		SnapshotSHA256 string
		Receipt        *bi2xDemoStageReceipt
	}{cfg.SnapshotSHA256, proof.Receipt})
	if e = os.WriteFile(filepath.Join(dir, "matcher-demo-recovery-proof.json"), body, 0600); e != nil {
		t.Fatal(e)
	}
	t.Logf("native %s ten-contract isolated rehearsal: 9 standard staged proofs + separate BI2X mTLS wallet signed demo mirror (2 orders, 2 positions, 1 receipt) + exact native platform mark; all-ten standard barrier HOLD, no V2 mutation routes", cfg.Phase)
}

type bi2xDemoNoSettle struct{}

func (bi2xDemoNoSettle) Settle(*models.Trade) error { return errV2LaneAuthority }
