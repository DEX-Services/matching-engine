package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func retirementMarshal(t *testing.T, x any) []byte {
	t.Helper()
	b, e := json.Marshal(x)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func retirementFixture(t *testing.T, now time.Time, change func(int, *retirementAggregate), changePins func(*retirementPins, *retirementBundle)) ([]byte, []byte) {
	t.Helper()
	fence := strings.Repeat("a", 64)
	p := retirementPins{Version: 1, Release: "fixture-retirement", ReleaseEpoch: 64, LegacyGeneration: 71,
		FenceDigest: fence, FencedUnix: now.Unix() - 60, ExpiresUnix: now.Unix() + 60}
	b := retirementBundle{}
	catalog := retirementContractCatalog()
	if !slices.Equal(catalog, []string{"ADA-BI2XUSD", "AVAX-BI2XUSD", "BI2X-BI2XUSD", "BTC-BI2XUSD", "DOGE-BI2XUSD",
		"ETH-BI2XUSD", "LINK-BI2XUSD", "SOL-BI2XUSD", "TAO-BI2XUSD", "XRP-BI2XUSD"}) {
		t.Fatal("exact production Futures catalog changed")
	}
	for i, name := range retirementSources {
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 1)}, ed25519.SeedSize))
		head := strings.Repeat(string(rune('b'+i)), 64)
		counts := func() map[string]*int64 {
			m := map[string]*int64{}
			for _, name := range name.counters {
				m[name] = new(int64)
			}
			return m
		}
		a := retirementAggregate{Version: 1, Source: name.name, Release: p.Release, ReleaseEpoch: p.ReleaseEpoch,
			GenerationBefore: p.LegacyGeneration, GenerationAfter: p.LegacyGeneration, FenceDigest: fence, HeadBefore: head,
			HeadAfter: head, ObservedUnix: now.Unix() - 1, Complete: true, LegacyFenced: true, Unattributed: counts()}
		for _, symbol := range catalog {
			a.Rows = append(a.Rows, retirementRow{Symbol: symbol, Counters: counts()})
		}
		if change != nil {
			change(i, &a)
		}
		raw := retirementMarshal(t, a)
		b.Envelopes = append(b.Envelopes, retirementEnvelope{raw, ed25519.Sign(key, append([]byte(retirementAttestationDomain), raw...))})
		p.Sources = append(p.Sources, retirementSourcePin{name.name, head, standardV2PreflightDigest(raw), key.Public().(ed25519.PublicKey)})
	}
	if changePins != nil {
		changePins(&p, &b)
	}
	return retirementMarshal(t, p), retirementMarshal(t, b)
}

func TestRetirementExactAllTenSignedAggregate(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	p, b := retirementFixture(t, now, nil, nil)
	out, e := verifyV1RetirementExports(p, standardV2PreflightDigest(p), b, now)
	if e != nil || !out.ReadOnly || out.Retirement || out.V2Activation || len(out.Contracts) != 10 ||
		out.LegacyGeneration != 71 || out.Status != "SIGNED_V1_ZERO_EXPORTS_VERIFIED_FOR_OPERATOR_REVIEW" {
		t.Fatal("exact complete proof not verified read-only", e)
	}
	if _, err := verifyV1RetirementExports(p, strings.Repeat("e", 64), b, now); err == nil {
		t.Fatal("unapproved manifest returned a verdict")
	}
	if _, err := verifyV1RetirementExports(p, standardV2PreflightDigest(p), b, now.Add(61*time.Second)); err == nil {
		t.Fatal("expired evidence returned a verdict")
	}
	for _, tc := range []struct {
		name string
		src  int
		edit func(*retirementAggregate)
	}{
		{"missing-BI2X", 0, func(a *retirementAggregate) { a.Rows = append(a.Rows[:2], a.Rows[3:]...) }},
		{"mixed-contract", 0, func(a *retirementAggregate) { a.Rows[2].Symbol = "BI2X-PERP" }},
		{"duplicate-contract", 0, func(a *retirementAggregate) { a.Rows[2].Symbol = a.Rows[3].Symbol }},
		{"conditional-order", 0, func(a *retirementAggregate) { *a.Rows[2].Counters["conditionalOrders"] = 1 }},
		{"unattributed-wallet", 1, func(a *retirementAggregate) { *a.Unattributed["otherV1HoldAtoms"] = 1 }},
		{"missing-wallet-counter", 1, func(a *retirementAggregate) { delete(a.Rows[0].Counters, "positionHoldAtoms") }},
		{"unknown-wallet-counter", 1, func(a *retirementAggregate) { a.Rows[0].Counters["positionHoldAtoms"] = nil }},
		{"negative-wallet-counter", 1, func(a *retirementAggregate) { *a.Rows[0].Counters["positionHoldAtoms"] = -1 }},
		{"pending-bot", 2, func(a *retirementAggregate) { *a.Rows[0].Counters["pendingBotRequests"] = 1 }},
		{"unknown-wallet-sync", 2, func(a *retirementAggregate) { *a.Unattributed["pendingWalletSync"] = 1 }},
		{"writer-unfenced", 2, func(a *retirementAggregate) { a.LegacyFenced = false }},
		{"different-fence", 1, func(a *retirementAggregate) { a.FenceDigest = strings.Repeat("9", 64) }},
		{"source-incomplete", 1, func(a *retirementAggregate) { a.Complete = false }},
		{"source-head-moved", 2, func(a *retirementAggregate) { a.HeadAfter = strings.Repeat("9", 64) }},
		{"superseded-generation", 1, func(a *retirementAggregate) { a.GenerationAfter++ }},
		{"mixed-release", 2, func(a *retirementAggregate) { a.Release = "fixture-foreign" }},
		{"before-fence", 0, func(a *retirementAggregate) { a.ObservedUnix -= 75 }},
		{"from-future", 2, func(a *retirementAggregate) { a.ObservedUnix += 2 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, b := retirementFixture(t, now, func(i int, a *retirementAggregate) {
				if i == tc.src {
					tc.edit(a)
				}
			}, nil)
			if _, e := verifyV1RetirementExports(p, standardV2PreflightDigest(p), b, now); e == nil {
				t.Fatal("new signatures and approval hash did not make unsafe evidence safe")
			}
		})
	}
	for _, tc := range []struct {
		name string
		edit func(*retirementPins, *retirementBundle)
	}{
		{"same-signing-authority", func(p *retirementPins, b *retirementBundle) {
			key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
			p.Sources[1].PublicKey = p.Sources[0].PublicKey
			b.Envelopes[1].Signature = ed25519.Sign(key, append([]byte(retirementAttestationDomain), b.Envelopes[1].Body...))
		}},
		{"unapproved-source-signature", func(_ *retirementPins, b *retirementBundle) { b.Envelopes[0].Signature[3] ^= 1 }},
		{"unapproved-source-body", func(_ *retirementPins, b *retirementBundle) { b.Envelopes[0].Body[3] ^= 1 }},
		{"missing-source", func(_ *retirementPins, b *retirementBundle) { b.Envelopes = b.Envelopes[:2] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, b := retirementFixture(t, now, nil, tc.edit)
			if _, e := verifyV1RetirementExports(p, standardV2PreflightDigest(p), b, now); e == nil {
				t.Fatal("failed independent authority check")
			}
		})
	}
}

func TestRetirementActualNormalBinary(t *testing.T) {
	frozen := os.Getenv("BITDX_SYNTHETIC_RETIREMENT_NORMAL_BIN")
	if frozen == "" {
		t.Skip("exact separately built isolated normal binary not provided")
	}
	now := time.Now().UTC()
	p, b := retirementFixture(t, now, nil, nil)
	dir := t.TempDir()
	pinPath, bundlePath := filepath.Join(dir, "pins.json"), filepath.Join(dir, "bundle.json")
	for path, contents := range map[string][]byte{pinPath: p, bundlePath: b, filepath.Join(dir, ".env"): []byte("BITDX_FUTURES_V2_LIVE_MODE=active\nPOSTGRES_HOST=never-contact\n")} {
		if e := os.WriteFile(path, contents, 0600); e != nil {
			t.Fatal(e)
		}
	}
	args := []string{retirementPreflightCommand, "--pins", pinPath, "--pins-sha256", standardV2PreflightDigest(p), "--bundle", bundlePath}
	run := func(args []string, stdout, stderr *bytes.Buffer) int {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, frozen, args...)
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + dir, "BITDX_FUTURES_V2_LIVE_MODE=active", "POSTGRES_HOST=never-contact", "REDIS_HOST=never-contact"}
		cmd.Stdout, cmd.Stderr = stdout, stderr
		e := cmd.Run()
		var status *exec.ExitError
		if errors.As(e, &status) {
			return status.ExitCode()
		}
		if e != nil {
			t.Fatal(e)
		}
		return 0
	}
	var out, stderr bytes.Buffer
	if code := run(args, &out, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("normal binary refused authentic synthetic proof: %d %s", code, stderr.String())
	}
	var report retirementReport
	if json.Unmarshal(out.Bytes(), &report) != nil || !report.ReadOnly || report.Retirement || report.V2Activation || len(report.Contracts) != 10 {
		t.Fatal("normal CLI verdict was not bounded")
	}
	for _, tc := range []struct {
		name string
		edit func([]string) []string
		want int
	}{
		{"wrong-pin", func(a []string) []string { a[4] = strings.Repeat("e", 64); return a }, 1},
		{"duplicate-flag", func(a []string) []string { a[3] = "--bundle"; return a }, 2},
		{"unknown-command", func(a []string) []string { a[0] = "--fake-futures-preflight"; return a }, 2},
		{"normal-startup-keeps-guard", func(_ []string) []string { return nil }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out.Reset()
			stderr.Reset()
			code := run(tc.edit(slices.Clone(args)), &out, &stderr)
			stdoutOK := out.Len() == 0
			if tc.name == "normal-startup-keeps-guard" {
				var line struct {
					Message string `json:"msg"`
				}
				stdoutOK = json.Unmarshal(out.Bytes(), &line) == nil && line.Message == "Futures V2 admission refused"
			}
			if code != tc.want || !stdoutOK || strings.Contains(out.String()+stderr.String(), "never-contact") {
				t.Fatalf("unexpected/infrastructure result: %d %q %q", code, out.String(), stderr.String())
			}
		})
	}
	if !t.Failed() {
		t.Log("ACTUAL_SYDNEY_RETIREMENT_NORMAL_CLI_ISOLATED_PASS")
	}
}

func retirementEngineEvidenceFixture(t *testing.T, now time.Time, edit func(*retirementEngineCountExport)) ([]byte, []byte, retirementEngineEvidence, string) {
	t.Helper()
	meta := retirementEngineCheckpoint{Generation: 71, TrackingSinceNS: now.Add(-time.Hour).UnixNano(), LastFlushNS: now.Add(-time.Minute).UnixNano()}
	o := retirementEngineCountExport{
		Version: 1, Source: "engine", Release: "fixture-retirement", ReleaseEpoch: 64,
		Fence: strings.Repeat("a", 64), Checkpoint: meta, ObservedUnix: now.Unix() - 1,
		Unsigned: true, EngineSourceOnly: true, UnverifiedSources: retirementEngineUnverifiedSources(),
	}
	for _, symbol := range retirementContractCatalog() {
		o.Rows = append(o.Rows, retirementEngineCount{Symbol: symbol})
	}
	if edit != nil {
		edit(&o)
	}
	head := retirementEngineSourceHead(o.Checkpoint, o.Rows, o.Unattributed)
	o.ExpectedAndVerifiedHead = head
	pins, bundle := retirementFixture(t, now, func(i int, a *retirementAggregate) {
		if i == 0 {
			a.HeadBefore, a.HeadAfter = head, head
		}
	}, func(p *retirementPins, _ *retirementBundle) { p.Sources[0].Head = head })
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
	f := retirementEngineFence{
		Version: 1, Source: "engine", Release: o.Release, Database: "fixture", TLSName: "fixture",
		Reader: "bitdx_v1_engine_retirement_reader", Fence: o.Fence, ReleaseEpoch: o.ReleaseEpoch,
		LegacyGeneration: o.Checkpoint.Generation, FencedUnix: now.Unix() - 60, Expires: now.Unix() + 30,
		ExpectedTrackingSinceNS: o.Checkpoint.TrackingSinceNS, ExpectedLastFlushNS: o.Checkpoint.LastFlushNS,
		ExpectedSourceHead: head, EngineWriterStopped: true, Symbols: retirementContractCatalog(),
	}
	evidence := retirementEngineEvidence{
		FencePinsJSON: retirementMarshal(t, retirementEngineFencePins{Version: 1, PublicKey: key.Public().(ed25519.PublicKey)}),
		Fence:         retirementEngineSignedFence{Fence: f, Signature: ed25519.Sign(key, retirementEngineFenceBytes(f))},
		Observation:   o,
	}
	return pins, bundle, evidence, standardV2PreflightDigest(evidence.FencePinsJSON)
}

func TestRetirementCorrelatesEngineCountProjection(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	p, b, ev, fenceSHA := retirementEngineEvidenceFixture(t, now, nil)
	verify := func(p, b []byte, ev retirementEngineEvidence, sha string) (retirementReport, error) {
		return verifyV1RetirementEngineEvidence(p, standardV2PreflightDigest(p), b, retirementMarshal(t, ev), sha, now)
	}
	r, err := verify(p, b, ev, fenceSHA)
	if err != nil || r.Status != "SIGNED_V1_ZERO_EXPORTS_AND_PINNED_ENGINE_COUNTS_CORRELATED_FOR_OPERATOR_REVIEW" ||
		!r.ReadOnly || r.Retirement || r.V2Activation || len(r.Contracts) != 10 {
		t.Fatal("correlated read-only proof refused", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*retirementEngineCountExport)
	}{
		{"named-extra-journal", func(o *retirementEngineCountExport) { o.Rows[0].UnresolvedEngineJournal = 1 }},
		{"unknown-extra-journal", func(o *retirementEngineCountExport) { o.Unattributed.UnresolvedEngineJournal = 1 }},
		{"working", func(o *retirementEngineCountExport) { o.Rows[0].WorkingOrders = 1 }},
		{"conditional", func(o *retirementEngineCountExport) { o.Unattributed.ConditionalOrders = 1 }},
		{"position", func(o *retirementEngineCountExport) { o.Rows[0].OpenPositions = 1 }},
		{"unresolved-client", func(o *retirementEngineCountExport) { o.Unattributed.UnresolvedClientSubmissions = 1 }},
		{"missing-fill", func(o *retirementEngineCountExport) { o.Unattributed.MissingSettledFills = 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, b, ev, sha := retirementEngineEvidenceFixture(t, now, tc.edit)
			if _, err := verify(p, b, ev, sha); err == nil {
				t.Fatal("nonzero native projection accepted despite authentic synthetic signatures")
			}
		})
	}
	for _, tc := range []struct {
		name string
		edit func(*retirementEngineEvidence)
	}{
		{"wrong-release", func(e *retirementEngineEvidence) { e.Observation.Release = "other" }},
		{"wrong-fence", func(e *retirementEngineEvidence) { e.Observation.Fence = strings.Repeat("b", 64) }},
		{"wrong-head", func(e *retirementEngineEvidence) { e.Observation.ExpectedAndVerifiedHead = strings.Repeat("b", 64) }},
		{"different-checkpoint", func(e *retirementEngineEvidence) { e.Observation.Checkpoint.LastFlushNS++ }},
		{"different-observation-time", func(e *retirementEngineEvidence) { e.Observation.ObservedUnix-- }},
		{"unsigned-claim", func(e *retirementEngineEvidence) { e.Observation.Unsigned = false }},
		{"engine-only-claim", func(e *retirementEngineEvidence) { e.Observation.EngineSourceOnly = false }},
		{"incomplete-unverified", func(e *retirementEngineEvidence) { e.Observation.UnverifiedSources = nil }},
		{"missing-contract", func(e *retirementEngineEvidence) { e.Observation.Rows = e.Observation.Rows[:9] }},
		{"wrong-signature", func(e *retirementEngineEvidence) { e.Fence.Signature[0] ^= 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, b, ev, sha := retirementEngineEvidenceFixture(t, now, nil)
			tc.edit(&ev)
			if _, err := verify(p, b, ev, sha); err == nil {
				t.Fatal("tampered evidence accepted")
			}
		})
	}
	if _, err := verify(p, b, ev, strings.Repeat("9", 64)); err == nil {
		t.Fatal("unapproved fence pins accepted")
	}
	shared := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	ev.FencePinsJSON = retirementMarshal(t, retirementEngineFencePins{Version: 1, PublicKey: shared.Public().(ed25519.PublicKey)})
	ev.Fence.Signature = ed25519.Sign(shared, retirementEngineFenceBytes(ev.Fence.Fence))
	if _, err := verify(p, b, ev, standardV2PreflightDigest(ev.FencePinsJSON)); err == nil {
		t.Fatal("shared fence and aggregate signer accepted")
	}
}

func TestRetirementEngineEvidenceCLIIsReadOnly(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	p, b, e, sha := retirementEngineEvidenceFixture(t, now, nil)
	dir := t.TempDir()
	pinPath, bundlePath, evidencePath := filepath.Join(dir, "pins.json"), filepath.Join(dir, "bundle.json"), filepath.Join(dir, "engine.json")
	for path, raw := range map[string][]byte{pinPath: p, bundlePath: b, evidencePath: retirementMarshal(t, e)} {
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	old := []string{"--pins", pinPath, "--pins-sha256", standardV2PreflightDigest(p), "--bundle", bundlePath}
	full := append(slices.Clone(old), "--engine-evidence", evidencePath, "--engine-fence-pins-sha256", sha)
	for _, tc := range []struct {
		name   string
		args   []string
		code   int
		status string
	}{
		{"signed-only", old, 0, "SIGNED_V1_ZERO_EXPORTS_VERIFIED_FOR_OPERATOR_REVIEW"},
		{"correlated", full, 0, "SIGNED_V1_ZERO_EXPORTS_AND_PINNED_ENGINE_COUNTS_CORRELATED_FOR_OPERATOR_REVIEW"},
		{"incomplete", full[:8], 2, ""},
		{"wrong-fence-pin", append(slices.Clone(full[:9]), strings.Repeat("9", 64)), 1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			if code := runV1RetirementPreflight(tc.args, now, &out, &stderr); code != tc.code {
				t.Fatalf("exit %d != %d", code, tc.code)
			}
			if tc.code != 0 {
				if out.Len() != 0 {
					t.Fatal("failure printed proof")
				}
				return
			}
			var r retirementReport
			if json.Unmarshal(out.Bytes(), &r) != nil || r.Status != tc.status || !r.ReadOnly || r.Retirement || r.V2Activation {
				t.Fatal("unexpected verdict")
			}
		})
	}
}
