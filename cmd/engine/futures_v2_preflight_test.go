//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type preflightTestInput struct {
	k     dryRunTestKeys
	pins  standardV2PreflightPins
	held  standardV2PreflightHolds
	cash  standardV2PreflightCustody
	chain []standardV2DryRunEnvelope
	now   time.Time
}

func preflightTestFixture(t *testing.T) preflightTestInput {
	t.Helper()
	p, k, chain, now := dryRunTestChain(t)
	pins := standardV2PreflightPins{Version: 1, Topology: "SINGLE_HOST_SINGLE_MATCHER", HostRef: "isolated-single-host", CustodyApprovalRef: "test-only-custody-approval", DryRun: p}
	held := standardV2PreflightHolds{Version: 1, HostRef: pins.HostRef, Release: p.Release, ApprovalRef: p.ApprovalRef, HeldSymbols: []string{p.Symbol}}
	cash := standardV2PreflightCustody{Version: 1, Symbol: p.Symbol, Release: p.Release, Asset: "BI2XUSD", WalletAuthorityRef: "fixture-wallet-authority",
		CustodyRef: "fixture-cash", CustodyApprovalRef: pins.CustodyApprovalRef, FundingReceiptRef: "fixture-ordinary-funding-receipt",
		WalletCheckpoint: chain[len(chain)-1].State.WalletCheckpoint, FundedRaw: 40_000_000, Reconciled: true,
		SeparatelyHeld: true, NoCustomerFunds: true, SeparateFromBankruptcy: true}
	return preflightTestInput{k, pins, held, cash, chain, now}
}
func (f preflightTestInput) write(t *testing.T, dir string) (args []string, paths map[string]string) {
	t.Helper()
	marshal := func(v any) []byte {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	write := func(name string, b []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
		return path
	}
	held, cash := marshal(f.held), marshal(f.cash)
	f.pins.HoldsDigest = standardV2PreflightDigest(held)
	last := len(f.chain) - 1
	f.chain[last].State.CustodyDigest = standardV2PreflightDigest(cash)
	// Re-sign all test fixtures, so that well-formed but unsafe scenarios
	// reach the policy checks rather than pass merely by invalid signatures.
	prev := f.pins.DryRun.AnchorDigest
	for i, r := range f.chain {
		s := r.State
		s.PreviousDigest = prev
		f.chain[i] = f.k.sign(s)
		prev = standardV2DryRunDigest(s)
	}
	f.pins.DryRun.HeadDigest = prev
	pins := marshal(f.pins)
	paths = map[string]string{"pins": write("approved-pins.json", pins), "evidence": write("durable-signed-chain.json", marshal(f.chain)),
		"holds": write("held-inventory.json", held), "custody": write("custody.json", cash)}
	args = []string{"--pins", paths["pins"], "--pins-sha256", standardV2PreflightDigest(pins), "--evidence", paths["evidence"],
		"--holds", paths["holds"], "--custody", paths["custody"], "--release", f.pins.DryRun.Release, "--symbol", f.pins.DryRun.Symbol}
	return args, paths
}
func preflightWantOutput(t *testing.T, raw []byte) {
	t.Helper()
	var out standardV2PreflightOutput
	if e := json.Unmarshal(raw, &out); e != nil || !out.ReadOnly || !out.ReadyForHumanRollbackReview ||
		!out.RequiresOperatorLiveVerification || out.DeploymentAuthorizedByPreflight || out.V2ActivationPerformed || out.V1HoldReleasePerformed ||
		out.Stage != v2DryRunRollbackReview || !validStandardV2Digest(out.VerifiedHead) {
		t.Fatalf("preflight gave a misleading verdict: %+v (%v) %s", out, e, raw)
	}
}

func TestStandardV2PreflightExactLocalEvidence(t *testing.T) {
	for _, name := range []string{"valid", "wrong release", "wrong head", "stale head", "tampered signature", "missing custody", "funding missing",
		"funding not separate", "fresh approved V1 lock", "tampered custody digest", "unapproved pins", "duplicate key", "duplicate flag",
		"symlink evidence", "shared writable pins", "not a local file", "BI2X excluded"} {
		t.Run(name, func(t *testing.T) {
			f := preflightTestFixture(t)
			s := len(f.chain) - 1
			switch name {
			case "stale head":
				for i := range f.chain {
					f.chain[i].State.ObservedUnix -= 600
					f.chain[i].State.ExpiresUnix -= 600
				}
			case "funding missing":
				f.cash.FundedRaw = 0
			case "funding not separate":
				f.cash.SeparateFromBankruptcy = false
			case "fresh approved V1 lock":
				f.chain[s].State.Locks.V1LockedRaw = 1
			}
			dir := t.TempDir()
			args, paths := f.write(t, dir)
			must := func(e error) {
				t.Helper()
				if e != nil {
					t.Fatal(e)
				}
			}
			switch name {
			case "wrong release":
				args[len(args)-3] = "wrong-release"
			case "wrong head":
				raw, e := os.ReadFile(paths["pins"])
				must(e)
				var p standardV2PreflightPins
				must(json.Unmarshal(raw, &p))
				p.DryRun.HeadDigest = strings.Repeat("0a", 32)
				raw, e = json.Marshal(p)
				must(e)
				must(os.WriteFile(paths["pins"], raw, 0600))
				args[3] = standardV2PreflightDigest(raw)
			case "tampered signature":
				f.chain[s].OperatorSig[0] ^= 1
				raw, e := json.Marshal(f.chain)
				must(e)
				must(os.WriteFile(paths["evidence"], raw, 0600))
			case "missing custody":
				must(os.Remove(paths["custody"]))
			case "tampered custody digest":
				must(os.WriteFile(paths["custody"], []byte("{}"), 0600))
			case "unapproved pins":
				args[3] = strings.Repeat("0a", 32)
			case "duplicate key":
				raw, e := os.ReadFile(paths["pins"])
				must(e)
				raw = append([]byte(`{"version":1,`), raw[1:]...)
				must(os.WriteFile(paths["pins"], raw, 0600))
				args[3] = standardV2PreflightDigest(raw)
			case "duplicate flag":
				args = append(args, "--release", f.pins.DryRun.Release)
			case "symlink evidence":
				other := filepath.Join(dir, "renamed-chain")
				must(os.Rename(paths["evidence"], other))
				must(os.Symlink(other, paths["evidence"]))
			case "shared writable pins":
				must(os.Chmod(paths["pins"], 0660))
			case "not a local file":
				args[5] = dir
			case "BI2X excluded":
				args[len(args)-1] = "BI2X-BI2XUSD"
			}
			var out, err bytes.Buffer
			exit := runStandardV2Preflight(args, f.now, &out, &err)
			if name == "valid" {
				if exit != 0 || err.Len() != 0 {
					t.Fatalf("approved fixture rejected: %d %s", exit, err.String())
				}
				preflightWantOutput(t, out.Bytes())
			} else if exit == 0 || out.Len() != 0 {
				t.Fatalf("unsafe input produced a usable verdict: %d %s %s", exit, out.String(), err.String())
			}
		})
	}
}

func TestStandardV2PreflightNativeBinary(t *testing.T) {
	if os.Getenv("BITDX_STANDARD_PREFLIGHT_NATIVE_TEST") != "1" {
		t.Skip("private native binary preflight smoke")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	dir := t.TempDir()
	bin := filepath.Join(dir, "matching-engine")
	build := exec.CommandContext(ctx, "go", "build", "-o", bin, ".")
	build.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off")
	if raw, e := build.CombinedOutput(); e != nil {
		t.Fatalf("build standard matcher: %v %s", e, raw)
	}
	if e := os.WriteFile(filepath.Join(dir, ".env"), []byte("BITDX_FUTURES_V2_LIVE_MODE=active\nPOSTGRES_HOST=must-not-open\n"), 0600); e != nil {
		t.Fatal(e)
	}
	f := preflightTestFixture(t)
	a, p := f.write(t, dir)
	run := func(args ...string) ([]byte, int) {
		t.Helper()
		runCtx, stop := context.WithTimeout(ctx, 4*time.Second)
		defer stop()
		cmd := exec.CommandContext(runCtx, bin, args...)
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH"), futuresV2LiveModeEnv + "=active", "POSTGRES_HOST=must-not-open", "REDIS_HOST=must-not-open"}
		raw, e := cmd.CombinedOutput()
		var status *exec.ExitError
		if errors.As(e, &status) {
			return raw, status.ExitCode()
		}
		if e != nil {
			t.Fatal(e)
		}
		return raw, 0
	}
	raw, code := run(append([]string{standardV2PreflightCommand}, a...)...)
	if code != 0 {
		t.Fatalf("binary preflight failed: %s", raw)
	}
	preflightWantOutput(t, raw)
	for _, caseName := range []string{"wrong release", "tampered evidence", "wrong switch", "normal startup guard"} {
		t.Run(caseName, func(t *testing.T) {
			args := append([]string{standardV2PreflightCommand}, a...)
			switch caseName {
			case "wrong release":
				args[len(args)-3] = "unapproved-foreign-release"
			case "tampered evidence":
				raw, e := os.ReadFile(p["evidence"])
				if e != nil {
					t.Fatal(e)
				}
				raw = bytes.Replace(raw, []byte(`"NewExposure":false`), []byte(`"NewExposure":true`), 1)
				if e = os.WriteFile(p["evidence"], raw, 0600); e != nil {
					t.Fatal(e)
				}
			case "wrong switch":
				args[0] = "--future-v2-preflight"
			case "normal startup guard":
				args = nil
			}
			raw, code := run(args...)
			if code == 0 || bytes.Contains(raw, []byte("matching engine starting")) || bytes.Contains(raw, []byte("must-not-open")) ||
				(caseName == "normal startup guard" && !bytes.Contains(raw, []byte("Futures V2 admission refused"))) {
				t.Fatalf("standard binary crossed read-only/admission guard: %d %s", code, raw)
			}
		})
	}
}
