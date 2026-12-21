//go:build darwin || linux

package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/futuresv2scope"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

func TestNativeSharedHeldBI2XJoinsTenStagedAndNeverAdmits(t *testing.T) {
	bridge := os.Getenv("BITDX_BI2X_MATCHER_SHARED_BRIDGE")
	if bridge == "" {
		t.Skip("disposable shared-ledger mTLS fixture not configured")
	}
	info, e := os.Lstat(bridge)
	if e != nil || !strings.HasPrefix(filepath.Base(bridge), "bitdx-v2-wallet-interop-") ||
		(filepath.Dir(bridge) != "/tmp" && filepath.Dir(bridge) != "/private/tmp") || !info.IsDir() || !walletBookOwned(info, 0700) ||
		string(walletBookPrivateFile(t, bridge, "marker")) != "BITDX_BI2X_SHARED_LEDGER_MATCHER_V1\n" {
		t.Fatal("refusing a non-fixture BI2X bridge")
	}
	var w standardV2OperatorBI2XHeld
	if standardV2PreflightDecode(walletBookPrivateFile(t, bridge, "bi2x-held-wallet.json"), &w) != nil ||
		w.HostRef != "fixture-shared-held-host" || w.Release != "canonical-fixture-release" || w.Recovery.ReleaseEpoch != 11 ||
		w.Recovery.CheckpointRef != "fixture-bi2x-postfill-checkpoint" || w.Recovery.Sequence != 2 || w.WriterGeneration != 15 ||
		w.Recovery.ApprovalRef != "fixture-independent-checkpoint-issuer" || w.Writer != "fixture-independent-bi2x-writer" ||
		w.Wallet.ServerName != "127.0.0.1" || w.Wallet.AuthorityURI != "spiffe://fixture.local/settlement-wallet" ||
		w.Wallet.ClientURI != "spiffe://fixture.local/shared-held-bi2x-writer" {
		t.Fatal("fixture scope is not the isolated canonical shared ledger")
	}
	origin, e := url.Parse(w.Wallet.Origin)
	if e != nil || origin.Scheme != "https" || origin.Hostname() != "127.0.0.1" || origin.Port() == "" ||
		origin.Path != "" || origin.RawPath != "" || origin.User != nil || origin.ForceQuery || origin.RawQuery != "" || origin.Fragment != "" {
		t.Fatal("fixture may not leave local private mTLS")
	}
	w.Wallet.AuthorityCAPEM = walletBookPrivateFile(t, bridge, "wallet-ca.pem")
	w.Wallet.ClientCertPEM = walletBookPrivateFile(t, bridge, "writer-cert.pem")
	w.Wallet.ClientKeyPEM = walletBookPrivateFile(t, bridge, "writer-key.pem")
	h := standardV2OperatorHold{HostRef: w.HostRef, Release: w.Release}
	var other []string
	for _, m := range currentMarkets {
		if m.market == models.Futures && futuresv2scope.EligibleContract(m.symbol) {
			other = append(other, m.symbol)
		}
	}
	sort.Strings(other)
	reg9, c, p, now := startupFixtureRelease(t, other, w.Release)
	old, e := newStandardV2BI2XHeldStage(w, h)
	if e != nil {
		t.Fatal(e)
	}
	defer old.close()
	if _, e = old.prepare(t.Context(), reg9); e == nil {
		t.Fatal("unheld legacy BI2X accepted")
	}
	hold, e := matching.NewHeldFuturesContracts(other)
	if e != nil {
		t.Fatal(e)
	}
	reg := matching.NewRegistryWithHeldFutures(nil, nil, nil, nil, hold.WithBI2XReadOnlyHold())
	defer reg.StopAll()
	staged, e := prepareStandardFuturesV2Startup(t.Context(), reg, c, p, now)
	if e != nil || len(staged.dispatch.lanes) != 9 {
		t.Fatal("nine stock signed startup fixtures did not stage", e)
	}
	defer staged.Close()
	entry, e := old.prepare(t.Context(), reg)
	if e != nil {
		t.Fatal("exact shared-ledger signed recovery refused", e)
	}
	defer entry.book.Stop()
	s := entry.snapshot
	if len(s.Orders) != 1 || len(s.Positions) != 2 || len(s.Effects) != 3 || len(s.Outbox) != 1 ||
		s.Outbox[0].TradeID != "fixture-bi2x-one-fill" || len(entry.book.AllOrders()) != 1 ||
		entry.book.AllOrders()[0].ID != s.Orders[0].ID || s.Orders[0].FilledRaw <= 0 || s.Orders[0].HeldRaw <= 0 {
		t.Fatalf("live fixture lost the one partially filled BI2X order or original outbox evidence: %d/%d/%d/%d", len(s.Orders), len(s.Positions), len(s.Effects), len(s.Outbox))
	}
	for _, change := range []func(*standardV2OperatorBI2XHeld){
		func(x *standardV2OperatorBI2XHeld) { x.WriterGeneration-- },
		func(x *standardV2OperatorBI2XHeld) { x.Recovery.Sequence-- },
		func(x *standardV2OperatorBI2XHeld) { x.Recovery.CheckpointRef = "fixture-foreign-checkpoint" },
		func(x *standardV2OperatorBI2XHeld) { x.Recovery.SnapshotSHA256 = strings.Repeat("a", 64) },
		func(x *standardV2OperatorBI2XHeld) { x.ServerSPKI = strings.Repeat("c", 64) },
		func(x *standardV2OperatorBI2XHeld) { x.Recovery.Signer, _ = stageTestKey(t) },
	} {
		wrong := w
		change(&wrong)
		bad, e := newStandardV2BI2XHeldStage(wrong, h)
		if e == nil {
			if badMirror, err := bad.prepare(t.Context(), reg); err == nil {
				badMirror.book.Stop()
				t.Fatal("stale/foreign signer, generation, checkpoint, or server pin staged")
			}
			bad.close()
		}
	}
	if os.Getenv("BITDX_TEST_PLATFORM_TLS_REDIS") == "" {
		t.Fatal("native scoped TLS Redis fixture unavailable")
	}
	feed := nativeBI2XPlatformProof(t)
	if !feed.ObservedAt.Add(standardV2BI2XMarkAge).After(time.Now().UTC()) {
		t.Fatal("native platform proof went stale")
	}
	candidate := &standardV2CandidateService{startup: staged}
	foreignRelease := standardV2BI2XHeldRecovered{book: entry.book, snapshot: entry.snapshot}
	foreignRelease.snapshot.Release = "fixture-unrelated-release"
	if standardV2AllFuturesStaged(standardV2StagingInventoryWithBI2X(reg, candidate, "EXACT_NATIVE_FEED_OBSERVED", &foreignRelease)) {
		t.Fatal("mixed-release recovery completed all-ten stage")
	}
	rows := standardV2StagingInventoryWithBI2X(reg, candidate, "EXACT_NATIVE_FEED_OBSERVED", entry)
	if !standardV2AllFuturesStaged(rows) ||
		standardV2AllFuturesStaged(standardV2StagingInventoryWithBI2X(reg, candidate, "QUOTE_NOT_APPROVED", entry)) ||
		standardV2AllFuturesStaged(standardV2StagingInventoryWithBI2X(reg, candidate, "EXACT_NATIVE_FEED_OBSERVED", nil)) {
		t.Fatal("all-ten held stage failed or accepted missing evidence")
	}
	public, e := recoverFuturesV2OrderDispatch(t.Context(), reg, nil)
	if e != nil {
		t.Fatal(e)
	}
	for _, row := range rows {
		req := httptest.NewRequest(http.MethodPost, "/order?symbol="+row.Symbol+"&market=FUTURES", nil)
		resp := httptest.NewRecorder()
		public.wrap(futuresV2Place, func(http.ResponseWriter, *http.Request) { t.Fatal("public order fell back to V1") }).ServeHTTP(resp, req)
		if resp.Code != http.StatusServiceUnavailable {
			t.Fatal("public admission unexpectedly available", row.Symbol, resp.Code)
		}
		if _, e := reg.GetOrCreate(row.Symbol, models.Futures); !errors.Is(e, matching.ErrFuturesBookHeld) {
			t.Fatal("legacy book unexpectedly opened", row.Symbol, e)
		}
	}
	if _, yes := staged.dispatch.lanes[standardV2BI2XContract]; yes {
		t.Fatal("held reader acquired V2 dispatch capability")
	}
	if _, e = wallet.NewLease(standardV2BI2XContract, w.Writer, w.WriterGeneration, w.LeaseToken); e == nil {
		t.Fatal("held authority exported a standard mutation lease")
	}
	receipt, _ := json.Marshal(struct {
		Digest  string
		Outbox  []wallet.RecoveryEvent
		Effects []wallet.RecoveryEffect
	}{s.Digest, s.Outbox, s.Effects})
	if e = os.WriteFile(filepath.Join(bridge, "matcher-shared-recovered.json"), receipt, 0600); e != nil {
		t.Fatal(e)
	}
	t.Log("nine isolated stock startup proofs plus exact shared native BI2X signed recovery and valid scoped TLS Redis mark: all ten recovery-only staged, public admission and V1 fallback denied")
}
