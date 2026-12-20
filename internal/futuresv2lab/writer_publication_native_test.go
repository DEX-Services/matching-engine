//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"github.com/jackc/pgx/v5/pgxpool"
)

type privatePublicationCounter struct{ trades atomic.Int64 }

func (c *privatePublicationCounter) Publish(x *models.Event) {
	if x != nil && x.Type == models.EventTrade {
		c.trades.Add(1)
	}
}

func TestNativeWriterPublicationChild(t *testing.T) {
	phase := os.Getenv("BITDX_TEST_WRITER_PUBLICATION_CHILD")
	if phase == "" {
		t.Skip("explicit writer publication process only")
	}
	if phase != "publication-old" && phase != "publication-new" {
		t.Fatal("wrong synthetic publication role")
	}
	dir, e := os.Getwd()
	root := os.Getenv("BITDX_V2_WALLET_DIR")
	cfg, ce := pgxpool.ParseConfig(os.Getenv("BITDX_V2_WALLET_DSN"))
	parent, pe := filepath.EvalSymlinks(root)
	child, de := filepath.EvalSymlinks(dir)
	st, se := os.Lstat(dir)
	if e != nil || ce != nil || pe != nil || de != nil || se != nil || !st.IsDir() || st.Mode().Perm() != 0700 || filepath.Base(dir) != phase ||
		filepath.Dir(child) != parent || cfg.ConnConfig.Host != root || cfg.ConnConfig.Database != "bitdx_wallet_v2_mark_writer_publication" ||
		cfg.ConnConfig.User != "bitdx_wallet_v2" || len(cfg.ConnConfig.Fallbacks) != 0 || !strings.HasPrefix(filepath.Base(root), "bitdx-wallet-v2-") {
		t.Fatal("not the exact disposable two-process writer publication fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 23*time.Second)
	defer cancel()
	db, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	c, e := NewClient(os.Getenv("BITDX_V2_RELEASE_WALLET_TEST"), os.Getenv("BITDX_V2_WALLET_SECRET"))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	const ttl = 3500 * time.Millisecond
	if phase == "publication-old" {
		// Deliberately exercise a successful response arriving late, not a
		// timeout that never delivers the original ACK to the old matcher.
		c.http.Timeout = 11 * time.Second
		c.http.Transport.(*http.Transport).ResponseHeaderTimeout = 10 * time.Second
		w, e := c.AcquireWriterLease(ctx, releaseSymbol, phase, ttl)
		if e != nil || w.Epoch() != 1 {
			t.Fatalf("old initial writer lease: %v", e)
		}
		signed, e := c.WithWriterLease(w)
		if e != nil {
			t.Fatal(e)
		}
		s, e := NewSettlement(ctx, releaseSymbol, pgProofs{db}, signed)
		if e != nil {
			t.Fatal(e)
		}
		probe := &privatePublicationCounter{}
		book := matching.NewEngine(releaseSymbol, models.Futures, probe, s, nil, 0)
		defer book.Stop()
		a := releaseCmd{"release-maker-first", "publish-original-ask", models.Sell, "4", "100", "GTC", 40_000_000, 8_000_000, 180_000}
		b := releaseCmd{"release-buyer-first", "publish-original-bid", models.Buy, "4", "100", "IOC", 40_000_000, 8_000_000, 180_000}
		place := func(q releaseCmd, rest bool) ([]*models.Trade, *models.Order, error) {
			t.Helper()
			cm := q.request()
			r, e := signed.Execute(ctx, cm)
			if e != nil {
				t.Fatal(e)
			}
			ticket := order(q.oid, q.actor, q.side, q.qty, rest, false)
			ticket.Symbol = releaseSymbol
			ticket.Price = fixedpoint.Fixed(cm.LimitPriceRaw)
			if e = s.Bind(Binding{q.oid, q.actor, ReleaseOpeningLotBase(releaseSymbol, q.actor, q.oid), q.side, r.Version, ticket.Quantity, false}); e != nil {
				t.Fatal(e)
			}
			return book.SubmitSnapshot(ticket)
		}
		if ts, o, e := place(a, true); e != nil || len(ts) != 0 || o == nil || o.Status != models.StatusOpen {
			t.Fatalf("old native maker did not rest: %v", e)
		}
		ts, _, e := place(b, false)
		if !leaseConflict(e) || len(ts) != 0 || probe.trades.Load() != 0 || !book.IsHalted() {
			t.Fatalf("old matcher submitted native fill or trade after handoff: trades=%d, events=%d, err=%v", len(ts), probe.trades.Load(), e)
		}
		return
	}
	effect := os.Getenv("BITDX_TEST_COMMITTED_WALLET_EFFECT")
	evidence := strings.TrimPrefix(effect, "v2-fill:")
	if !id.MatchString(evidence) || effect != effectFor(evidence) {
		t.Fatal("missing exact committed match identity")
	}
	var w WriterLease
	for {
		w, e = c.AcquireWriterLease(ctx, releaseSymbol, phase, ttl)
		if e == nil {
			break
		}
		if !leaseConflict(e) {
			t.Fatalf("successor authority: %v", e)
		}
		select {
		case <-ctx.Done():
			t.Fatal("successor never acquired expired authority")
		case <-time.After(65 * time.Millisecond):
		}
	}
	if w.Epoch() != 2 {
		t.Fatalf("successor received wrong epoch: %d", w.Epoch())
	}
	signed, e := c.WithWriterLease(w)
	if e != nil {
		t.Fatal(e)
	}
	snap, e := signed.FetchBookRecovery(ctx, releaseSymbol)
	if e != nil || len(snap.Orders) != 0 || len(snap.Lots) != 2 {
		t.Fatalf("successor did not restore exact committed wallet match: %v", e)
	}
	for _, l := range snap.Lots {
		if l.QuantityRaw != 400_000_000 || l.RiskRaw != 40_000_000 || l.FeeRaw != 8_000_000 {
			t.Fatal("successor rebuilt corrupted native lot")
		}
	}
	p, e := signed.CommitWriterPublication(ctx, releaseSymbol, effect, evidence)
	if e != nil || p.Replayed || p.CommittedEpoch != 1 || p.PublishedEpoch != 2 {
		t.Fatalf("current owner did not durably consume original effect: %+v %v", p, e)
	}
	same, e := signed.CommitWriterPublication(ctx, releaseSymbol, effect, evidence)
	if e != nil || !same.Replayed || same.CommittedEpoch != 1 || same.PublishedEpoch != 2 || same.CommandHash != p.CommandHash {
		t.Fatalf("exact publication retry was not reconciliation-only: %+v %v", same, e)
	}
}

func TestNativeWriterCannotPublishDelayedWalletAckAfterHandoff(t *testing.T) {
	ctx, db, c, done := setupNativeMarkedGap(t, "writer-publication", 0)
	defer done()
	cfg := db.Config().ConnConfig
	dsn := fmt.Sprintf("host=%s port=%d dbname=%s user=%s sslmode=disable", cfg.Host, cfg.Port, cfg.Database, cfg.User)
	origin := strings.TrimSuffix(c.url, SettlementPath)
	target, e := url.Parse(origin)
	if e != nil {
		t.Fatal(e)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	walletACK := make(chan string, 1)
	proceed := make(chan struct{})
	var once, delivered atomic.Bool
	var stale int64
	var staleCount atomic.Int64
	proxy.ModifyResponse = func(r *http.Response) error {
		effect := r.Request.Header.Get("Idempotency-Key")
		if r.Request.URL.Path == SettlementPath && r.StatusCode == 200 && strings.HasPrefix(effect, "v2-fill:") && once.CompareAndSwap(false, true) {
			walletACK <- effect
			select {
			case <-proceed:
			case <-r.Request.Context().Done():
				return r.Request.Context().Err()
			}
			delivered.Store(true)
		}
		if r.Request.URL.Path == WriterPublicationPath && r.Request.Header.Get("X-BitDx-Writer-Epoch") == "1" && r.StatusCode == http.StatusConflict {
			staleCount.Add(1)
		}
		return nil
	}
	server := httptest.NewServer(proxy)
	defer server.Close()
	var released bool
	unblock := func() {
		if !released {
			close(proceed)
			released = true
		}
	}
	defer unblock()
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	child := func(role, origin, effect string, output *bytes.Buffer) *exec.Cmd {
		t.Helper()
		dir := filepath.Join(cfg.Host, role)
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
		cmd := exec.CommandContext(ctx, exe, "-test.run", "^TestNativeWriterPublicationChild$", "-test.v")
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "BITDX_TEST_WRITER_PUBLICATION_CHILD=" + role,
			"BITDX_V2_RELEASE_WALLET_TEST=" + origin, "BITDX_TEST_COMMITTED_WALLET_EFFECT=" + effect,
			"BITDX_V2_WALLET_DIR=" + cfg.Host, "BITDX_V2_WALLET_DSN=" + dsn, "BITDX_V2_WALLET_SECRET=" + c.secret}
		cmd.Stderr, cmd.Stdout = output, output
		return cmd
	}
	var previous bytes.Buffer
	a := child("publication-old", server.URL, "", &previous)
	if e = a.Start(); e != nil {
		t.Fatal(e)
	}
	defer a.Process.Kill()
	wait := make(chan error, 1)
	go func() { wait <- a.Wait() }()
	var effect string
	select {
	case effect = <-walletACK:
	case e := <-wait:
		t.Fatalf("old matcher stopped before signed wallet effect: %v %s", e, previous.String())
	case <-ctx.Done():
		t.Fatal("old real wallet effect never committed")
	}
	var after bytes.Buffer
	if e = child("publication-new", origin, effect, &after).Run(); e != nil {
		t.Fatalf("successor matcher failed: %v %s", e, after.String())
	}
	unblock()
	if e = <-wait; e != nil {
		t.Fatalf("old matcher failed its no-publication contract: %v %s", e, previous.String())
	}
	stale = staleCount.Load()
	if !delivered.Load() || stale != 1 {
		t.Fatalf("successor test did not deliver late ACK and see stale wallet publication denial: %d", stale)
	}
	var ready, consumed, receipt int
	var published int64
	if e = db.QueryRow(ctx, `SELECT
	 (SELECT count(*) FROM futures_v2_writer_publication_ready WHERE effect_id=$1 AND symbol=$2),
	 (SELECT count(*) FROM futures_v2_writer_publication_published WHERE effect_id=$1 AND symbol=$2),
	 (SELECT count(*) FROM futures_v2_receipts WHERE effect_id=$1),
	 (SELECT published_epoch FROM futures_v2_writer_publication_published WHERE effect_id=$1 AND symbol=$2)`,
		effect, releaseSymbol).Scan(&ready, &consumed, &receipt, &published); e != nil || ready != 1 || consumed != 1 || receipt != 1 || published != 2 {
		t.Fatalf("durable original execution/publication audit mismatch: %d/%d/%d/%d %v", ready, consumed, receipt, published, e)
	}
}
