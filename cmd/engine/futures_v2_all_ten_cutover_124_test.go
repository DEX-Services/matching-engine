//go:build darwin || linux

package main

import (
	"context"
	_ "embed"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/dex/matching-engine/internal/futuresv2scope"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

// Capture the exact unmodified normal main that is compiled beside this test.
//
//go:embed main.go
var exactNormalMain124 string

func TestIsolatedAllTenFuturesCutoverBarrier124(t *testing.T) {
	if os.Getenv("BITDX_ISOLATED_CUTOVER_124") != "dedicated-sydney-synthetic-only" {
		t.Skip("specifically authorized isolated no-PG barrier test only")
	}
	const release = "fixture-124-all-held-release"
	var nine, all, spots []string
	for _, m := range currentMarkets {
		if m.market == models.Spot {
			spots = append(spots, m.symbol)
		}
		if m.market != models.Futures {
			continue
		}
		all = append(all, m.symbol)
		if futuresv2scope.EligibleContract(m.symbol) {
			nine = append(nine, m.symbol)
		}
	}
	sort.Strings(nine)
	sort.Strings(all)
	if len(all) != 10 || len(nine) != 9 || len(spots) == 0 {
		t.Fatal("exact contract catalog changed")
	}
	_, cfg, provider, now := startupFixtureRelease(t, nine, release)
	holds, e := matching.NewHeldFuturesContracts(nine)
	if e != nil {
		t.Fatal(e)
	}
	newRegistry := func() *matching.Registry {
		r := matching.NewRegistryWithHeldFutures(nil, nil, nil, nil, holds.WithBI2XReadOnlyHold())
		t.Cleanup(r.StopAll)
		return r
	}
	reg := newRegistry()
	if got := reg.HeldFuturesSymbols(); len(got) != 10 {
		t.Fatal("exact independent hold failed")
	}
	staged, e := prepareStandardFuturesV2Startup(t.Context(), reg, cfg, provider, now)
	if e != nil || staged == nil || len(staged.dispatch.lanes) != 9 {
		t.Fatal("partial/missing exact stock recovery", e)
	}
	t.Cleanup(staged.Close)
	s := &standardV2CandidateService{startup: staged}
	for _, state := range []string{"EXACT_NATIVE_FEED_OBSERVED", "QUOTE_NOT_APPROVED", "NOT_CONFIGURED"} {
		rows := standardV2StagingInventoryWithBI2X(reg, s, state, nil)
		if standardV2AllFuturesStaged(rows) {
			t.Fatal("separate demo or quote-only read promoted to global recovery", state)
		}
	}
	// This is a synthetic read-projection fixture, not current production
	// wallet or feed evidence. Even its positive ten-row report must be read-only.
	project := func(r string) *standardV2BI2XHeldRecovered {
		t.Helper()
		scope := futuresV2Scope{Symbol: standardV2BI2XContract, Release: r, Writer: "fixture-124-bi2x-writer", Checkpoint: "fixture-124-bi2x-checkpoint", Epoch: 7}
		stage := &standardV2BI2XHeldStage{scope: scope, releaseEpoch: 11}
		x, e := stage.prepareExact(t.Context(), reg, func(context.Context) (wallet.BI2XHeldRecoverySnapshot, error) {
			return wallet.BI2XHeldRecoverySnapshot{Symbol: scope.Symbol, Release: scope.Release, Writer: scope.Writer, Checkpoint: scope.Checkpoint, Digest: strings.Repeat("8", 64),
				ReleaseEpoch: 11, WriterGeneration: scope.Epoch, Sequence: 1, Orders: []wallet.RecoveryOrder{}}, nil
		})
		if e != nil || x == nil {
			t.Fatal("exact read-only synthetic projection refused", e)
		}
		t.Cleanup(x.book.Stop)
		return x
	}
	foreign := project("fixture-124-sole-demo-release")
	if standardV2AllFuturesStaged(standardV2StagingInventoryWithBI2X(reg, s, "EXACT_NATIVE_FEED_OBSERVED", foreign)) {
		t.Fatal("mixed V2 release/demo evidence promoted")
	}
	same := project(release)
	rows := standardV2StagingInventoryWithBI2X(reg, s, "EXACT_NATIVE_FEED_OBSERVED", same)
	if !standardV2AllFuturesStaged(rows) {
		t.Fatal("positive ten-contract read-only coverage not reported")
	}
	if standardV2AllFuturesStaged(rows[:9]) {
		t.Fatal("missing tenth row accepted")
	}
	dup := append([]standardV2StageEntry(nil), rows...)
	dup[0] = dup[1]
	if standardV2AllFuturesStaged(dup) {
		t.Fatal("duplicate contract substituted for a missing market")
	}
	if standardV2AllFuturesStaged(standardV2StagingInventoryWithBI2X(reg, s, "STALE_OR_FUTURE", same)) {
		t.Fatal("stale platform evidence completed ten-contract coverage")
	}
	testClosed := func(r *matching.Registry) {
		t.Helper()
		public, e := registerStandardFuturesV2Runtime(t.Context(), r, standardV2CandidateConfig{}, nil, now)
		if e != nil || public == nil || public.dispatch == nil || len(public.dispatch.lanes) != 0 {
			t.Fatal("default main opened public V2 lanes", e)
		}
		defer public.Close()
		legacy := 0
		legacyHandler := func(w http.ResponseWriter, _ *http.Request) { legacy++; w.WriteHeader(http.StatusNoContent) }
		for _, sym := range all {
			q := url.Values{"market": {"FUTURES"}, "symbol": {sym}}.Encode()
			for _, op := range []struct {
				method, path string
				o            futuresV2Operation
				body         *strings.Reader
			}{
				{http.MethodPost, "/order", futuresV2Place, nil},
				{http.MethodPost, "/cancel", futuresV2Cancel, nil},
				{http.MethodGet, "/order/status", futuresV2Status, nil},
			} {
				w := httptest.NewRecorder()
				public.dispatch.wrap(op.o, legacyHandler).ServeHTTP(w, httptest.NewRequest(op.method, op.path+"?"+q, nil))
				if w.Code != 503 {
					t.Fatalf("held %s %s returned %d", sym, op.path, w.Code)
				}
			}
			if _, e = r.GetOrCreate(sym, models.Futures); !errors.Is(e, matching.ErrFuturesBookHeld) {
				t.Fatal("legacy book opened", sym, e)
			}
			// This is the same ownership predicate wired to legacy funding by main.
			if r.CheckLegacyBook(sym, models.Futures) == nil {
				t.Fatal("held Futures legacy funding permitted", sym)
			}
		}
		if legacy != 0 || len(r.Engines()) != 0 {
			t.Fatal("Futures fallback, reservation or book started")
		}
		for _, sym := range spots {
			q := url.Values{"market": {"SPOT"}, "symbol": {sym}}.Encode()
			w := httptest.NewRecorder()
			public.dispatch.wrap(futuresV2Place, legacyHandler).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/order?"+q, nil))
			if w.Code != http.StatusNoContent || r.CheckLegacyBook(sym, models.Spot) != nil {
				t.Fatal("held Futures changed Spot routing", sym)
			}
		}
		if legacy != len(spots) {
			t.Fatal("Spot route sent to V2")
		}
	}
	testClosed(reg)

	// Missing/superseded/cross-release authority must not publish a partial map.
	badReg := newRegistry()
	_, foreignCfg, _, _ := startupFixtureRelease(t, []string{nine[0]}, "fixture-124-foreign-signed-release")
	short := cfg
	short.Contracts = append([]standardV2CandidateEvidence(nil), cfg.Contracts[:8]...)
	mixed := cfg
	mixed.Contracts = append([]standardV2CandidateEvidence(nil), cfg.Contracts...)
	mixed.Contracts[0] = foreignCfg.Contracts[0]
	for name, x := range map[string]standardV2CandidateConfig{"missing_lane": short, "mixed_signed_release": mixed} {
		t.Run(name, func(t *testing.T) {
			y, err := prepareStandardFuturesV2Startup(t.Context(), badReg, x, provider, now)
			if err == nil || (y != nil && len(y.dispatch.lanes) != 0) {
				t.Fatal("partially signed or foreign candidate exposed runtime")
			}
			if y != nil {
				y.Close()
			}
			testClosed(badReg)
		})
	}

	pin, key, chain, when := dryRunTestChain(t)
	first := chain[0].State
	abort := first
	abort.Step = v2DryRunDrain
	abort.PreviousDigest = standardV2DryRunDigest(first)
	abort.PriorReceiptDigest = first.ReceiptDigest
	abort.Sequence++
	abort.ObservedUnix++
	pAbort := pin
	pAbort.HeadSequence = 2
	pAbort.HeadDigest = standardV2DryRunDigest(abort)
	zeroRun := []standardV2DryRunEnvelope{chain[0], key.sign(abort)}
	aborted, e := verifyStandardV2RolloutDryRun(pAbort, when, reg, zeroRun)
	if e != nil || !aborted.KeepV1Held || aborted.ReadyForHumanRollbackReview ||
		abort.Receipts != 0 || abort.OutboxCursor != 0 || abort.WriterEnabled || abort.NewExposure || abort.Locks != (standardV2DryRunLocks{}) {
		t.Fatal("pre-write abort manufactured rights, obligations or handback", e)
	}
	partial := pin
	partial.HeadSequence = 3
	partial.HeadDigest = standardV2DryRunDigest(chain[2].State)
	post := newRegistry()
	progress, e := verifyStandardV2RolloutDryRun(partial, when, post, chain[:3])
	if e != nil || !progress.KeepV1Held || progress.ReadyForHumanRollbackReview || chain[2].State.Receipts == 0 || chain[2].State.Locks.V2PendingLiabilityRaw == 0 {
		t.Fatal("post-write recovery must keep held, original receipt prefix and pending liability", e)
	}
	if out, e := verifyStandardV2RolloutDryRun(pin, when, post, chain[:3]); !errors.Is(e, errV2DryRunProof) || !out.KeepV1Held {
		t.Fatal("superseded signed head reused", e)
	}
	wrong := append([]standardV2DryRunEnvelope(nil), chain...)
	end := wrong[3].State
	end.FinalReconciliationRef = ""
	wrong[3] = key.sign(end)
	bad := pin
	bad.HeadDigest = standardV2DryRunDigest(end)
	if out, e := verifyStandardV2RolloutDryRun(bad, when, post, wrong); !errors.Is(e, errV2DryRunProof) || out.ReadyForHumanRollbackReview || !out.KeepV1Held {
		t.Fatal("rollback admitted without separate reconciliation", e)
	}
	if out, e := verifyStandardV2RolloutDryRun(pin, when, post, chain); e != nil || !out.ReadyForHumanRollbackReview || !out.KeepV1Held {
		t.Fatal("even full reconciliation may qualify for review only, never V1 handback", e)
	}
	testClosed(post)
	// Check the real normal main source compiled into this binary: exact full
	// coverage is used only as a logging value, never as a listener condition.
	f, err := parser.ParseFile(token.NewFileSet(), "main.go", exactNormalMain124, 0)
	if err != nil {
		t.Fatal(err)
	}
	checks, logged, privateCalls := 0, 0, 0
	for _, d := range f.Decls {
		m, ok := d.(*ast.FuncDecl)
		if !ok || m.Name.Name != "main" {
			continue
		}
		ast.Inspect(m.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch fn := call.Fun.(type) {
			case *ast.Ident:
				if fn.Name == "standardV2AllFuturesStaged" {
					checks++
				}
			case *ast.SelectorExpr:
				if fn.Sel.Name == "listen" || fn.Sel.Name == "ListenAndServeTLS" {
					privateCalls++
				}
				id, ok := fn.X.(*ast.Ident)
				if ok && id.Name == "slog" && fn.Sel.Name == "Info" {
					for _, arg := range call.Args {
						x, ok := arg.(*ast.CallExpr)
						if !ok {
							continue
						}
						id, ok := x.Fun.(*ast.Ident)
						if ok && id.Name == "standardV2AllFuturesStaged" {
							logged++
						}
					}
				}
			}
			return true
		})
	}
	if checks != 1 || logged != 1 || privateCalls != 0 {
		t.Fatal("normal main changed the held-only cutover barrier", checks, logged, privateCalls)
	}
	t.Log("ACTUAL_124_ALL_TEN_STAGE_ONLY_PRE_ABORT_POST_WRITE_HELD_PASS")
}
