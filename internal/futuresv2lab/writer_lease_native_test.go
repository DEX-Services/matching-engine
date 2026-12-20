//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/models"
	"github.com/jackc/pgx/v5/pgxpool"
)

func nativeLeaseOrder(owner, tag string) releaseCmd {
	account := "release-buyer-first"
	if owner == "host-bravo" {
		account = "release-maker-first"
	}
	return releaseCmd{account, owner + "-" + tag, models.Sell, "1", "100", "GTC", 10_000_000, 2_000_000, 45_000}
}
func leaseConflict(e error) bool {
	var h *HTTPError
	return errors.As(e, &h) && h.Status == http.StatusConflict
}

type leaseChildReport struct {
	Phase string
	Epoch int64
}

func leaseMark(t *testing.T, dir string, r leaseChildReport) {
	t.Helper()
	raw, e := json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	a := filepath.Join(dir, r.Phase+".tmp")
	if e = os.WriteFile(a, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(a, filepath.Join(dir, r.Phase)); e != nil {
		t.Fatal(e)
	}
}
func waitLeaseSignal(t *testing.T, ctx context.Context, dir, file string) {
	t.Helper()
	for {
		if _, e := os.Stat(filepath.Join(dir, file)); e == nil {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("timed out: %s", file)
		case <-time.After(40 * time.Millisecond):
		}
	}
}

func TestNativeFencedWriterContenderChild(t *testing.T) {
	owner := os.Getenv("BITDX_TEST_WRITER_LEASE_CHILD")
	if owner == "" {
		t.Skip("explicit isolated two-process fixture")
	}
	if owner != "host-alpha" && owner != "host-bravo" {
		t.Fatal("invalid synthetic owner")
	}
	dir, e := os.Getwd()
	pgdir := os.Getenv("BITDX_V2_WALLET_DIR")
	parent, parentErr := filepath.EvalSymlinks(pgdir)
	actualDir, dirErr := filepath.EvalSymlinks(dir)
	cfg, ce := pgxpool.ParseConfig(os.Getenv("BITDX_V2_WALLET_DSN"))
	st, se := os.Lstat(dir)
	if e != nil || ce != nil || se != nil || !st.IsDir() || st.Mode().Perm() != 0700 || filepath.Base(dir) != owner ||
		cfg.ConnConfig.Host != pgdir || cfg.ConnConfig.User != "bitdx_wallet_v2" || cfg.ConnConfig.Database != "bitdx_wallet_v2_mark_writer_lease" ||
		len(cfg.ConnConfig.Fallbacks) != 0 || parentErr != nil || dirErr != nil || filepath.Dir(actualDir) != parent || !strings.HasPrefix(filepath.Base(pgdir), "bitdx-wallet-v2-") {
		t.Fatal("wrong disposable per-process directory or database")
	}
	ctx, done := context.WithTimeout(context.Background(), 25*time.Second)
	defer done()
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
	waitLeaseSignal(t, ctx, dir, "start")
	const ttl = 4 * time.Second
	first, e := c.AcquireWriterLease(ctx, releaseSymbol, owner, ttl)
	post := func(cred WriterLease, tag string) {
		t.Helper()
		signed, e := c.WithWriterLease(cred)
		if e != nil {
			t.Fatal(e)
		}
		snap, e := signed.FetchBookRecovery(ctx, releaseSymbol)
		if e != nil {
			t.Fatal(e)
		}
		b, e := RestoreVerifiedBook(ctx, snap, pgProofs{db}, signed)
		if e != nil {
			t.Fatal(e)
		}
		defer b.Engine.Stop()
		submitNativeRelease(ctx, t, signed, b, nativeLeaseOrder(owner, tag))
		if _, ok := b.Engine.OrderByID(nativeLeaseOrder(owner, tag).oid); !ok {
			t.Fatal("confirmed wallet reserve did not rest in actual matcher")
		}
	}
	if e == nil {
		if first.Epoch() != 1 {
			t.Fatal("initial lease was not generation one")
		}
		post(first, "first")
		leaseMark(t, dir, leaseChildReport{"first", first.Epoch()})
		waitLeaseSignal(t, ctx, dir, "old-write")
		stale, e := c.WithWriterLease(first)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = stale.RenewWriterLease(ctx, first, ttl); !leaseConflict(e) {
			t.Fatalf("stale renew not rejected: %v", e)
		}
		for _, tag := range []string{"first", "stale-new"} {
			if _, e = stale.Execute(ctx, nativeLeaseOrder(owner, tag).request()); !leaseConflict(e) {
				t.Fatalf("wallet returned a stale authenticated replay or mutation for %s: %v", tag, e)
			}
		}
		leaseMark(t, dir, leaseChildReport{"stale-fenced", first.Epoch()})
		return
	}
	if !leaseConflict(e) {
		t.Fatalf("the other process did not hold a real wallet lease: %v", e)
	}
	if _, e = c.Execute(ctx, nativeLeaseOrder(owner, "no-lease").request()); !leaseConflict(e) {
		t.Fatalf("loser without token got a wallet mutation: %v", e)
	}
	leaseMark(t, dir, leaseChildReport{"lost", 0})
	waitLeaseSignal(t, ctx, dir, "takeover")
	var winner WriterLease
	attempts := 0
	for {
		winner, e = c.AcquireWriterLease(ctx, releaseSymbol, owner, ttl)
		if e == nil {
			break
		}
		if !leaseConflict(e) {
			t.Fatalf("abnormal authority response during takeover: %v", e)
		}
		attempts++
		select {
		case <-ctx.Done():
			t.Fatal("valid takeover never available")
		case <-time.After(90 * time.Millisecond):
		}
	}
	if winner.Epoch() != 2 || attempts == 0 {
		t.Fatalf("takeover did not wait for a previous live generation: %d, attempts %d", winner.Epoch(), attempts)
	}
	time.Sleep(15 * time.Millisecond)
	more, e := c.RenewWriterLease(ctx, winner, ttl)
	if e != nil || more.Epoch() != 2 || !more.ExpiresAt().After(winner.ExpiresAt()) {
		t.Fatalf("live exact renewal failed: %v", e)
	}
	post(more, "takeover-post")
	signed, e := c.WithWriterLease(more)
	if e != nil {
		t.Fatal(e)
	}
	other := "host-alpha"
	if owner == other {
		other = "host-bravo"
	}
	r, e := signed.Execute(ctx, nativeLeaseOrder(other, "first").request())
	if e != nil || !r.Replayed {
		t.Fatalf("new owner could not verify exact old committed receipt replay: %v", e)
	}
	leaseMark(t, dir, leaseChildReport{"rotated", more.Epoch()})
}

func TestNativeFencedWriterAcrossTwoMatcherProcesses(t *testing.T) {
	ctx, db, c, done := setupNativeMarkedGap(t, "writer-lease", 0)
	defer done()
	cfg := db.Config().ConnConfig
	pgdir := cfg.Host
	dsn := fmt.Sprintf("host=%s port=%d dbname=%s user=%s sslmode=disable", cfg.Host, cfg.Port, cfg.Database, cfg.User)
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	type host struct {
		owner, dir string
		output     bytes.Buffer
		cmd        *exec.Cmd
		exited     chan error
	}
	hs := []*host{{owner: "host-alpha"}, {owner: "host-bravo"}}
	for _, h := range hs {
		h.dir = filepath.Join(pgdir, h.owner)
		if e = os.Mkdir(h.dir, 0700); e != nil {
			t.Fatal(e)
		}
		h.cmd = exec.CommandContext(ctx, exe, "-test.run", "^TestNativeFencedWriterContenderChild$", "-test.v")
		h.cmd.Dir = h.dir
		h.cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + h.dir, "BITDX_TEST_WRITER_LEASE_CHILD=" + h.owner, "BITDX_V2_WALLET_DIR=" + pgdir,
			"BITDX_V2_WALLET_DSN=" + dsn, "BITDX_V2_WALLET_SECRET=" + c.secret, "BITDX_V2_RELEASE_WALLET_TEST=" + strings.TrimSuffix(c.url, SettlementPath)}
		h.exited = make(chan error, 1)
		h.cmd.Stdout, h.cmd.Stderr = &h.output, &h.output
		if e = h.cmd.Start(); e != nil {
			t.Fatal(e)
		}
		defer h.cmd.Process.Kill()
		go func(h *host) { h.exited <- h.cmd.Wait() }(h)
	}
	for _, h := range hs {
		leaseMark(t, h.dir, leaseChildReport{Phase: "start"})
	}
	var prior, challenger *host
	for prior == nil || challenger == nil {
		for _, h := range hs {
			if _, e = os.Stat(filepath.Join(h.dir, "first")); e == nil {
				prior = h
			}
			if _, e = os.Stat(filepath.Join(h.dir, "lost")); e == nil {
				challenger = h
			}
		}
		select {
		case e = <-hs[0].exited:
			t.Fatalf("first contender exited before proof: %v %s", e, hs[0].output.String())
		case e = <-hs[1].exited:
			t.Fatalf("second contender exited before proof: %v %s", e, hs[1].output.String())
		case <-ctx.Done():
			t.Fatal("missing initial competing lease evidence")
		case <-time.After(40 * time.Millisecond):
		}
	}
	if prior == challenger {
		t.Fatal("same process had both winning and losing roles")
	}
	leaseMark(t, challenger.dir, leaseChildReport{Phase: "takeover"})
	waitLeaseSignal(t, ctx, challenger.dir, "rotated")
	leaseMark(t, prior.dir, leaseChildReport{Phase: "old-write"})
	waitLeaseSignal(t, ctx, prior.dir, "stale-fenced")
	for _, h := range hs {
		if e = <-h.exited; e != nil {
			t.Fatalf("native matcher contender failed: %v %s", e, h.output.String())
		}
	}
	var grants, writes, denied int
	if e = db.QueryRow(ctx, `SELECT (SELECT count(*) FROM futures_v2_writer_lease_epochs WHERE symbol=$1),
 (SELECT count(*) FROM futures_v2_writer_fenced_effects WHERE symbol=$1),
 (SELECT count(*) FROM futures_v2_receipts WHERE receipt->>'symbol'=$1 AND effect_id ~ '(no-lease|stale-new)$')`, releaseSymbol).Scan(&grants, &writes, &denied); e != nil ||
		grants != 2 || writes != 2 || denied != 0 {
		t.Fatalf("durable fencing audit mismatch: grants/writes/denied=%d/%d/%d %v", grants, writes, denied, e)
	}
}
