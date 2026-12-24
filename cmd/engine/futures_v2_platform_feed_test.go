//go:build darwin || linux

package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/futuresv2scope"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"github.com/redis/go-redis/v9"
)

func standardBI2XFixtureFrame(source, quote, price string, ms int64) string {
	return fmt.Sprintf(`{"asset":"BI2X","source":%q,"quote_asset":%q,"last":%s,"timestamp_ms":%d,"change_percent":0,"high_24h":0,"low_24h":0,"quote_volume":0}`,
		source, quote, price, ms)
}

func TestStandardBI2XProtectedPlatformMarkStrictOriginalIdentity(t *testing.T) {
	now := time.Now().UTC()
	ms := now.Add(-15 * time.Millisecond).UnixMilli()
	valid := standardBI2XFixtureFrame(standardV2BI2XSource, standardV2BI2XQuote, "8.28500001", ms)
	want := []struct {
		label, raw string
		err        error
	}{
		{"fresh exact price", valid, nil},
		{"BIUSDB original rejected", standardBI2XFixtureFrame(standardV2BI2XSource, "BIUSDB", "8.28500001", ms), errV2PlatformQuote},
		{"USDT same amount still wrong", standardBI2XFixtureFrame(standardV2BI2XSource, "USDT", "8.28500001", ms), errV2PlatformQuote},
		{"Binance source", standardBI2XFixtureFrame("binance:bi2xusdt", standardV2BI2XQuote, "8.28500001", ms), errV2PlatformIdentity},
		{"Coinbase source", standardBI2XFixtureFrame("coinbase:bi2x-usdt", standardV2BI2XQuote, "8.28500001", ms), errV2PlatformIdentity},
		{"oversized numeric no rounding", standardBI2XFixtureFrame(standardV2BI2XSource, standardV2BI2XQuote, "8.285000001", ms), errV2PlatformIdentity},
		{"no synthetic scientific alias", standardBI2XFixtureFrame(standardV2BI2XSource, standardV2BI2XQuote, "8.285e0", ms), errV2PlatformIdentity},
		{"quoted numeric invalid", standardBI2XFixtureFrame(standardV2BI2XSource, standardV2BI2XQuote, "\"8.285\"", ms), errV2PlatformIdentity},
		{"stale boundary", standardBI2XFixtureFrame(standardV2BI2XSource, standardV2BI2XQuote, "8.285", now.Add(-4*time.Second).UnixMilli()), errV2PlatformStale},
		{"future timestamp", standardBI2XFixtureFrame(standardV2BI2XSource, standardV2BI2XQuote, "8.285", now.Add(time.Millisecond).UnixMilli()), errV2PlatformStale},
		{"invalid capitalization", strings.Replace(valid, "\"source\"", "\"Source\"", 1), errV2PlatformIdentity},
		{"duplicate quote", strings.TrimSuffix(valid, "}") + `,"quote_asset":"BI2XUSD"}`, errV2PlatformIdentity},
		{"missing source", strings.Replace(valid, `"source":"bitdxfeed:BI2X",`, "", 1), errV2PlatformIdentity},
		{"wrong asset", strings.Replace(valid, `"asset":"BI2X"`, `"asset":"BTC"`, 1), errV2PlatformIdentity},
		{"garbage JSON", valid + "x", errV2PlatformIdentity},
	}
	for _, tt := range want {
		t.Run(tt.label, func(t *testing.T) {
			m, e := parseStandardV2PlatformObservation([]byte(tt.raw), now)
			if tt.err == nil {
				if e != nil || m.Price.String() != "8.28500001" || m.ObservedAt.UnixMilli() != ms {
					t.Fatal("original price/time not preserved", m, e)
				}
			} else if !errors.Is(e, tt.err) || m != (standardV2PlatformObservation{}) {
				t.Fatal("unapproved mark leaked", m, e)
			}
		})
	}
}

func TestBI2XFeedProofDoesNotLiftAllTenFuturesBarrier(t *testing.T) {
	var supported []string
	for _, m := range currentMarkets {
		if m.market == models.Futures && futuresv2scope.EligibleContract(m.symbol) {
			supported = append(supported, m.symbol)
		}
	}
	h, e := matching.NewHeldFuturesContracts(supported)
	if e != nil {
		t.Fatal(e)
	}
	r := matching.NewRegistryWithHeldFutures(nil, nil, nil, nil, h)
	defer r.StopAll()
	d := &futuresV2OrderDispatch{legacy: r, lanes: map[string]recoveredFuturesV2Lane{}}
	for _, symbol := range supported {
		d.lanes[symbol] = recoveredFuturesV2Lane{}
	}
	stage := &standardV2CandidateService{startup: &standardV2PreparedStartup{dispatch: d}}
	rows := standardV2StagingInventoryWithPlatform(r, stage, "EXACT_NATIVE_FEED_OBSERVED")
	if len(rows) != 10 || standardV2AllFuturesStaged(rows) {
		t.Fatal("native mark alone resolved ten-contract staging", rows)
	}
	count := 0
	for _, row := range rows {
		if row.Symbol == standardV2BI2XContract {
			if row.State != "PLATFORM_WALLET_RUNTIME_PENDING" || row.Feed != "EXACT_NATIVE_FEED_OBSERVED" {
				t.Fatal("wrong independent readiness", row)
			}
		} else if row.State == "STAGED_ONLY" {
			count++
		}
	}
	if count != 9 {
		t.Fatal("unexpected staging outside the nine candidate scopes", rows)
	}
	delete(d.lanes, "BTC-BI2XUSD")
	if standardV2AllFuturesStaged(standardV2StagingInventoryWithPlatform(r, stage, "EXACT_NATIVE_FEED_OBSERVED")) {
		t.Fatal("missing supported market did not fail closed")
	}
	if _, e = wallet.NewLease(standardV2BI2XContract, "isolated-writer", 7, "synthetic-approved-fence-placeholder"); e == nil {
		t.Fatal("read-only feed check broadened canonical wallet whitelist")
	}
}

func TestNativeStandardBI2XReadUsesExactTLSAndACLWithoutLegacyFallback(t *testing.T) {
	nativeBI2XPlatformProof(t)
}

func nativeBI2XPlatformProof(t *testing.T) standardV2PlatformObservation {
	t.Helper()
	bin := os.Getenv("BITDX_TEST_PLATFORM_TLS_REDIS")
	if bin == "" {
		t.Skip("requires explicit verified TLS-enabled native Redis binary")
	}
	if !filepath.IsAbs(bin) || filepath.Base(bin) != "redis-server" {
		t.Fatal("not an explicit Redis executable")
	}
	dir := t.TempDir()
	issue, ca, roots := protectedTestTLSPair(t)
	serverCert, serverKey := issue("spiffe://isolated-index-test.example.org/redis", true)
	leaf, e := tls.X509KeyPair(serverCert, serverKey)
	if e != nil {
		t.Fatal(e)
	}
	spki := standardV2PreflightDigest(leaf.Leaf.RawSubjectPublicKeyInfo)
	// Temporary local credentials unique to this disposable fixture.
	secret := func() string {
		t.Helper()
		var raw [32]byte
		if _, e := rand.Read(raw[:]); e != nil {
			t.Fatal(e)
		}
		return hex.EncodeToString(raw[:])
	}
	const rUser, wUser = "v2stage-reader", "isolated-feed-writer"
	rPass, wPass := secret(), secret()
	acl := fmt.Sprintf("user default off\nuser %s on >%s ~v2mark:BI2X +hello +getrange\nuser %s on >%s ~v2mark:BI2X ~price:BI2X +hello +set +del\n", rUser, rPass, wUser, wPass)
	file := func(n string, b []byte) string {
		t.Helper()
		path := filepath.Join(dir, n)
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
		return path
	}
	cr, k, capem, aclFile := file("redis.crt", serverCert), file("redis.key", serverKey), file("ca.crt", ca), file("users.acl", []byte(acl))
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := l.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	_ = l.Close()
	cfg := fmt.Sprintf("port 0\ntls-port %s\nbind 127.0.0.1\nprotected-mode yes\nsave \"\"\nappendonly no\ndir %s\ntls-cert-file %s\ntls-key-file %s\ntls-ca-cert-file %s\ntls-auth-clients no\naclfile %s\n",
		port, dir, cr, k, capem, aclFile)
	path := file("redis.conf", []byte(cfg))
	ctx, stop := context.WithTimeout(t.Context(), 12*time.Second)
	defer stop()
	cmd := exec.CommandContext(ctx, bin, path)
	cmd.Dir = dir
	cmd.Stderr = nil
	if e = cmd.Start(); e != nil {
		t.Fatal("disposable Redis start", e)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	writer := redis.NewClient(&redis.Options{Addr: addr, Username: wUser, Password: wPass, Protocol: 2, DisableIndentity: true, MaxRetries: -1,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "127.0.0.1", RootCAs: roots}})
	defer writer.Close()
	until := time.Now().Add(4 * time.Second)
	for {
		e = writer.Set(ctx, "price:BI2X", standardBI2XFixtureFrame(standardV2BI2XSource, standardV2BI2XQuote, "8.285", time.Now().UnixMilli()), time.Minute).Err()
		if e == nil {
			break
		}
		if time.Now().After(until) {
			t.Fatal("isolated Redis TLS/ACL not available", e)
		}
		time.Sleep(25 * time.Millisecond)
	}
	h := standardV2OperatorHold{Version: 1, HostRef: "isolated-stage-test", Release: "native-feed-proof", Symbols: []string{"BTC-BI2XUSD"}}
	config := standardV2OperatorPlatformFeed{Version: 1, HostRef: h.HostRef, Release: h.Release, Contract: standardV2BI2XContract,
		Key: standardV2BI2XRedisKey, Source: standardV2BI2XSource, Quote: standardV2BI2XQuote, Address: addr, ServerName: "127.0.0.1",
		ServerSPKISHA256: spki, ServerCAPEM: ca, ReaderUsername: rUser, ReaderPassword: rPass}
	root, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal("cannot resolve private test staging directory", e)
	}
	raw := writeStageFile(t, root, standardV2OperatorFeed, config, 0600)
	h.PlatformFeedSHA256 = standardV2PreflightDigest(raw)
	writeStageFile(t, root, standardV2OperatorAnchor, h, 0600)
	provision, e := loadProtectedV2Provision(root, uint32(os.Getuid()), time.Now())
	if e != nil || provision.platform == nil || provision.provider != nil {
		t.Fatal("protected platform-only staging did not initialize", e)
	}
	defer provision.close()
	if got := provision.platformState(ctx); got != "UNAVAILABLE" {
		t.Fatal("legacy Redis key got fallback credit", got)
	}
	put := func(src, quote string, ms int64) {
		t.Helper()
		if e := writer.Set(ctx, standardV2BI2XRedisKey, standardBI2XFixtureFrame(src, quote, "8.28500001", ms), time.Minute).Err(); e != nil {
			t.Fatal(e)
		}
	}
	put(standardV2BI2XSource, "BIUSDB", time.Now().UnixMilli())
	if got := provision.platformState(ctx); got != "QUOTE_NOT_APPROVED" {
		t.Fatal("legacy quote accepted", got)
	}
	put("coinbase:bi2x-usdt", standardV2BI2XQuote, time.Now().UnixMilli())
	if got := provision.platformState(ctx); got != "SOURCE_OR_FRAME_NOT_APPROVED" {
		t.Fatal("external backup accepted", got)
	}
	put(standardV2BI2XSource, standardV2BI2XQuote, time.Now().Add(-5*time.Second).UnixMilli())
	if got := provision.platformState(ctx); got != "STALE_OR_FUTURE" {
		t.Fatal("stale tick accepted", got)
	}
	exact := time.Now().Add(-15 * time.Millisecond).UnixMilli()
	put(standardV2BI2XSource, standardV2BI2XQuote, exact)
	m, e := provision.platform.read(ctx)
	if e != nil || m.Price.String() != "8.28500001" || m.ObservedAt.UnixMilli() != exact {
		t.Fatal("exact original platform feed/price not proved", e, m)
	}
	// Actual Redis ACL denies this isolated reader a write and any other key.
	if e = provision.platform.redis.Set(ctx, standardV2BI2XRedisKey, "not-authorized", 0).Err(); e == nil {
		t.Fatal("candidate has forbidden Redis write")
	}
	if _, e = provision.platform.redis.GetRange(ctx, "price:BI2X", 0, standardV2BI2XFrameMax).Result(); e == nil {
		t.Fatal("reader granted legacy key")
	}
	wrong := config
	wrong.ServerSPKISHA256 = strings.Repeat("a", 64)
	bad, e := newStandardV2PlatformFeed(wrong, h)
	if e != nil {
		t.Fatal(e)
	}
	defer bad.close()
	if _, e = bad.read(ctx); e == nil {
		t.Fatal("wrong Redis TLS server pin accepted")
	}
	r := matching.NewRegistryWithHeldFutures(nil, nil, nil, nil, provision.hold)
	defer r.StopAll()
	if got := standardV2StagingInventoryWithPlatform(r, nil, provision.platformState(ctx)); standardV2AllFuturesStaged(got) {
		t.Fatal("one valid native index opened all ten")
	}
	t.Log("native TLS Redis and actual protected reader: original BI2XUSD/bitdxfeed:BI2X proved without legacy fallback; BIUSDB, alternate source, stale tick, wrong TLS pin, writes and unrelated key denied")
	return m
}

func TestStandardBI2XPlatformReaderRejectsKnownWriterPrincipal(t *testing.T) {
	_, ca, _ := protectedTestTLSPair(t)
	h := standardV2OperatorHold{Version: 1, HostRef: "fixture-host", Release: "fixture-release"}
	p := standardV2OperatorPlatformFeed{Version: 1, HostRef: h.HostRef, Release: h.Release,
		Contract: standardV2BI2XContract, Key: standardV2BI2XRedisKey, Source: standardV2BI2XSource, Quote: standardV2BI2XQuote,
		Address: "127.0.0.1:1", ServerName: "127.0.0.1", ServerSPKISHA256: strings.Repeat("a", 64), ServerCAPEM: ca,
		ReaderUsername: "fixture-only-reader", ReaderPassword: strings.Repeat("b", 40)}
	// Constructors only; no Redis connection or authentication is attempted.
	good, e := newStandardV2PlatformFeed(p, h)
	if e != nil || good == nil {
		t.Fatal("ordinary synthetic reader refused", e)
	}
	good.close()
	for _, user := range []string{"default", "bitdx-v2-bi2x-writer"} {
		t.Run(user, func(t *testing.T) {
			bad := p
			bad.ReaderUsername = user
			if c, e := newStandardV2PlatformFeed(bad, h); !errors.Is(e, errV2PlatformIdentity) || c != nil {
				t.Fatal("known non-reader principal constructed a reader")
			}
		})
	}
}
