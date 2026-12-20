package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestFuturesV2LiveGateRejectsUnsupportedModes(t *testing.T) {
	for _, mode := range []string{"", "disabled", "active", "true", "dry-run", "lab", " enabled ", "DISABLED", "0"} {
		got := requireSupportedFuturesV2LiveMode(mode)
		if ok := mode == "" || mode == "disabled"; (got == nil) != ok {
			t.Fatalf("mode %q: unexpected result %v", mode, got)
		}
	}
}

func TestFuturesV2UnsupportedStartupDoesNotReachInfrastructure(t *testing.T) {
	if os.Getenv("BITDX_TEST_FUTURES_V2_LIVE_GATE_CHILD") == "1" {
		os.Args = os.Args[:1] // exercise the actual no-argument service entry
		main()
		t.Fatal("main returned without refusing unsupported mode")
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-test.run", "^TestFuturesV2UnsupportedStartupDoesNotReachInfrastructure$")
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + cmd.Dir,
		"BITDX_TEST_FUTURES_V2_LIVE_GATE_CHILD=1", futuresV2LiveModeEnv + "=active"}
	raw, e := cmd.CombinedOutput()
	ex, ok := e.(*exec.ExitError)
	msg := string(raw)
	if !ok || ex.ExitCode() != 1 || !strings.Contains(msg, "Futures V2 admission refused") ||
		strings.Contains(msg, "matching engine starting") {
		t.Fatalf("unsupported mode crossed startup gate: %v, %s", e, msg)
	}
}
