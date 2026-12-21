package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func engineRetirementFixture(t *testing.T, now time.Time) ([]byte, string, retirementEngineSignedFence, retirementEngineCheckpoint, []retirementEngineCount) {
	t.Helper()
	k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{23}, ed25519.SeedSize))
	pin, err := json.Marshal(retirementEngineFencePins{Version: 1, PublicKey: k.Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	meta := retirementEngineCheckpoint{Generation: 41, TrackingSinceNS: time.Unix(1750000000, 0).UnixNano(), LastFlushNS: time.Unix(1750001000, 0).UnixNano()}
	fence := retirementEngineFence{
		Version: 1, Source: "engine", Release: "fixture-engine-retirement", Database: "bitdx_engine_retirement_synthetic",
		TLSName: "127.0.0.1", Reader: "bitdx_v1_engine_retirement_reader", Fence: strings.Repeat("a", 64),
		ReleaseEpoch: 31, LegacyGeneration: meta.Generation, FencedUnix: now.Unix() - 2, Expires: now.Unix() + 30,
		ExpectedTrackingSinceNS: meta.TrackingSinceNS, ExpectedLastFlushNS: meta.LastFlushNS,
		EngineWriterStopped: true, Symbols: retirementContractCatalog(),
	}
	want := make([]retirementEngineCount, 0, len(fence.Symbols)+1)
	for _, s := range fence.Symbols {
		r := retirementEngineCount{Symbol: s}
		switch s {
		case "BI2X-BI2XUSD":
			r.ConditionalOrders, r.OpenPositions, r.LiquidationPending = 1, 1, 1
		case "BTC-BI2XUSD":
			r.WorkingOrders = 1
		}
		want = append(want, r)
	}
	unknown := retirementEngineCount{WorkingOrders: 1, OpenPositions: 1, MissingSettledFills: 3, UnresolvedClientSubmissions: 1, UnresolvedEngineJournal: 1}
	fence.ExpectedSourceHead = retirementEngineSourceHead(meta, want, unknown)
	signed := retirementEngineSignedFence{Fence: fence, Signature: ed25519.Sign(k, retirementEngineFenceBytes(fence))}
	return pin, standardV2PreflightDigest(pin), signed, meta, append(want, unknown)
}

func TestEngineRetirementSignedReferenceAndAggregateRefusals(t *testing.T) {
	now := time.Now().UTC()
	pin, pinDigest, s, m, rows := engineRetirementFixture(t, now)
	if e := verifyRetirementEngineFence(pin, pinDigest, s, now); e != nil {
		t.Fatal("exact independent reference refused")
	}
	if _, um, e := validateRetirementEngineProjection(s.Fence, m, rows); e != nil || um.UnresolvedClientSubmissions != 1 ||
		um.UnresolvedEngineJournal != 1 || um.MissingSettledFills != 3 {
		t.Fatal("unknown counters treated as zero", e)
	}
	k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{23}, ed25519.SeedSize))
	for _, tc := range []struct {
		name string
		edit func(*retirementEngineFence)
	}{
		{"fence-cannot-assert-stopped", func(f *retirementEngineFence) { f.EngineWriterStopped = false }},
		{"only-nine", func(f *retirementEngineFence) { f.Symbols = f.Symbols[:9] }},
		{"wallet-source", func(f *retirementEngineFence) { f.Source = "wallet" }},
		{"unexpected-role", func(f *retirementEngineFence) { f.Reader = "postgres" }},
		{"expired", func(f *retirementEngineFence) { f.Expires = now.Unix() }},
		{"wrong-final-write", func(f *retirementEngineFence) { f.ExpectedLastFlushNS = now.Add(time.Hour).UnixNano() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := s
			tc.edit(&b.Fence)
			b.Signature = ed25519.Sign(k, retirementEngineFenceBytes(b.Fence))
			if verifyRetirementEngineFence(pin, pinDigest, b, now) == nil {
				t.Fatal("signed unsafe source accepted")
			}
		})
	}
	if verifyRetirementEngineFence(pin, strings.Repeat("2", 64), s, now) == nil {
		t.Fatal("not independently pinned")
	}
	changed := m
	changed.Generation++
	if _, _, e := validateRetirementEngineProjection(s.Fence, changed, rows); e == nil {
		t.Fatal("superseded generation accepted")
	}
	rows[len(rows)-1].UnresolvedClientSubmissions = 0
	if _, _, e := validateRetirementEngineProjection(s.Fence, m, rows); e == nil {
		t.Fatal("changed count head accepted")
	}
}

func TestNativeEngineRetirementReadOnlyCounts(t *testing.T) {
	if os.Getenv("BITDX_ENGINE_RETIREMENT_SYNTHETIC_ONLY") != "dedicated-sydney-native" {
		t.Skip("requires the authorized Sydney disposable engine database fixture")
	}
	dsn := os.Getenv("BITDX_ENGINE_RETIREMENT_FIXTURE_DSN")
	u, err := url.Parse(dsn)
	if err != nil || u.Scheme != "postgresql" || u.User == nil ||
		u.User.Username() != "bitdx_v1_engine_retirement_reader" || u.Hostname() != "127.0.0.1" ||
		u.Path != "/bitdx_engine_retirement_synthetic" || u.Query().Get("sslmode") != "verify-full" || u.Query().Get("sslrootcert") == "" {
		t.Fatal("test requires exact synthetic verify-full DSN")
	}
	p, e := pgxpool.New(t.Context(), dsn)
	if e != nil {
		t.Fatal("synthetic read role connection refused")
	}
	defer p.Close()
	now := time.Now().UTC()
	pin, pinDigest, sealed, _, want := engineRetirementFixture(t, now)
	report, e := collectRetirementEngineCounts(t.Context(), p, pin, pinDigest, sealed, now)
	if e != nil || !report.Unsigned || !report.EngineSourceOnly || len(report.UnverifiedSources) < 4 || len(report.Rows) != 10 {
		t.Fatal("native exact externally pinned count projection refused", e)
	}
	for i, r := range report.Rows {
		if r != want[i] {
			t.Fatal("bad authoritative per-contract count", r)
		}
	}
	if report.Unattributed != want[len(want)-1] {
		t.Fatal("native unknowns were omitted or treated as proof", report.Unattributed)
	}
	redacted, _ := json.Marshal(report)
	for _, sensitive := range []string{"fixture-private-user", "fixture-private-order", "fixture-private-fill", "fictional-secret"} {
		if bytes.Contains(redacted, []byte(sensitive)) {
			t.Fatal("native payload or identity found in count export")
		}
	}
	if _, e := collectRetirementEngineCounts(t.Context(), p, pin, "unapproved", sealed, now); e == nil {
		t.Fatal("unapproved pin queried for success")
	}
	t.Log("ACTUAL_SYDNEY_ENGINE_RETIREMENT_AGGREGATE_NATIVE_PASS")
}
