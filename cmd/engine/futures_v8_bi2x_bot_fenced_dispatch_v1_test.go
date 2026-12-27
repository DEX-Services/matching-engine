//go:build linux || darwin

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

func TestStandardBI2XBotFencedRecoveryNeverDispatchV8(t *testing.T) {
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256([]byte("test-only-root"))
	s := wallet.BI2XFeeBotFencedOpenPrivateSelectorV8{ReleaseRef: "test-release", ReleaseEpoch: 1, Symbol: wallet.BI2XRegistrySymbolV1, RootRef: "test-root", DurableRootSHA256: hex.EncodeToString(h[:]), WorkerGeneration: 1, PlanRef: "test-plan", PromotionTransactionID: "4294967341"}
	pin := func(role string) wallet.BI2XFeeBotFencedTransportPinV8 {
		c := sha256.Sum256([]byte(role + "-cert"))
		k := sha256.Sum256([]byte(role + "-spki"))
		return wallet.BI2XFeeBotFencedTransportPinV8{URI: "spiffe://fixture.local/bi2x/" + role, CertificateSHA256: hex.EncodeToString(c[:]), SPKISHA256: hex.EncodeToString(k[:])}
	}
	binding := wallet.BI2XFeeBotFencedAttemptBindingV8{
		StageTransactionID: "4294967340", Server: pin("server"), Dispatch: pin("dispatch"),
		HistoricalReader: pin("reader"), NativeActor: pin("actor"),
	}
	if _, e := newStandardBI2XBotFencedRecoveryV8(true, dir, s, binding); e == nil {
		t.Fatal("missing marker")
	}
	if _, e := newStandardBI2XBotFencedDispatchV8(false, dir, s, nil); e == nil {
		t.Fatal("default off")
	}
	// A test-only retained marker does not grant writer or historical read
	// authority. The wallet transport's separate tests prove actual durable
	// creation and same-world signed proof. This checks engine reopen refusal.
	k := sha256.Sum256([]byte("test-release\n1\n" + s.Symbol + "\ntest-root\n1"))
	name := filepath.Join(dir, "bi2x-bot-fenced-"+hex.EncodeToString(k[:])+".intent")
	b, _ := json.Marshal(struct {
		Version  int                                          `json:"version"`
		Kind     string                                       `json:"kind"`
		Selector wallet.BI2XFeeBotFencedOpenPrivateSelectorV8 `json:"selector"`
		Binding  wallet.BI2XFeeBotFencedAttemptBindingV8      `json:"binding"`
	}{1, "BI2X_V8_BOT_FENCED_ATTEMPT_LOCAL", s, binding})
	if os.WriteFile(name, b, 0600) != nil {
		t.Fatal("test marker")
	}
	g, e := newStandardBI2XBotFencedRecoveryV8(true, dir, s, binding)
	if e != nil || !g.attempted || g.transport != nil {
		t.Fatal("reopen reader only", e)
	}
	if out, e := g.dispatch(context.Background()); e == nil || len(out.TerminalOriginalBytes) > 0 {
		t.Fatal("recovery dispatched")
	}
	if out, e := g.recover(context.Background(), nil); e == nil || len(out.TerminalOriginalBytes) > 0 {
		t.Fatal("no independent reader")
	}
	alt := s
	alt.PlanRef = "other-plan"
	if _, e := newStandardBI2XBotFencedRecoveryV8(true, dir, alt, binding); e == nil {
		t.Fatal("mismatch")
	}
	alternate := binding
	alternate.StageTransactionID = "4294967339"
	if _, e := newStandardBI2XBotFencedRecoveryV8(true, dir, s, alternate); e == nil {
		t.Fatal("changed restart stage")
	}
}
