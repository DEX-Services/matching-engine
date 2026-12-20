//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

func TestStandardWalletRecoveryNativeProbe(t *testing.T) {
	dir := os.Getenv("BITDX_V2_RECOVERY_INTEROP_DIR")
	if dir == "" {
		t.Skip("private signed native recovery fixture only")
	}
	st, e := os.Lstat(dir)
	if e != nil || !filepath.IsAbs(dir) || !strings.HasPrefix(filepath.Base(dir), "bitdx-v2-wallet-interop-") ||
		!st.IsDir() || !walletBookOwned(st, 0700) || string(walletBookPrivateFile(t, dir, "marker")) != "BITDX_STANDARD_RECOVERY_WALLET_INTEROP_V1\n" {
		t.Fatal("not an owned native recovery fixture")
	}
	var cfg struct {
		walletBookProbePlan
		Pin            wallet.RecoveryExpectation
		ExpectedOrders int
	}
	d := json.NewDecoder(bytes.NewReader(walletBookPrivateFile(t, dir, "recovery-probe.json")))
	d.DisallowUnknownFields()
	if d.Decode(&cfg) != nil || d.Decode(new(any)) != io.EOF || cfg.Symbol != dispatchSymbol {
		t.Fatal("invalid recovery fixture configuration")
	}
	u, e := url.Parse(cfg.Origin)
	if e != nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" || u.Port() == "" ||
		!strings.HasPrefix(cfg.WalletURI, "spiffe://fixture.local/") || !strings.HasPrefix(cfg.WriterURI, "spiffe://fixture.local/") {
		t.Fatal("native probe requires isolated loopback identities")
	}
	c, e := wallet.NewClient(wallet.Config{Origin: cfg.Origin, ServerName: "127.0.0.1", WalletURI: cfg.WalletURI, WriterURI: cfg.WriterURI, Symbol: cfg.Symbol, Writer: cfg.Writer,
		ServerCAPEM: walletBookPrivateFile(t, dir, "wallet-ca.pem"), WriterCertPEM: walletBookPrivateFile(t, dir, "writer-cert.pem"), WriterKeyPEM: walletBookPrivateFile(t, dir, "writer-key.pem")})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	lease, e := wallet.NewLease(cfg.Symbol, cfg.Writer, cfg.Epoch, cfg.LeaseToken)
	if e != nil {
		t.Fatal(e)
	}
	ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	got, e := c.ReadRecovery(ctx, lease, cfg.Pin)
	if e != nil || got.Sequence != cfg.Pin.Sequence || len(got.Orders) != cfg.ExpectedOrders || len(got.Positions) != 2 || len(got.Outbox) != 1 || got.Outbox[0].TradeID != "fixture-recovery-trade" {
		t.Fatalf("exact native signed wallet snapshot unavailable: sequence=%d orders=%d positions=%d outbox=%d (%v)", got.Sequence, len(got.Orders), len(got.Positions), len(got.Outbox), e)
	}
	if cfg.ExpectedOrders == 1 {
		o := got.Orders[0]
		if o.FilledRaw != 100_000_000 || o.HeldRaw != 22_000_000 || o.Version != 2 {
			t.Fatal("signed partial custody/version did not survive native transport")
		}
	}
	scope := futuresV2Scope{Symbol: cfg.Symbol, Release: cfg.Pin.ReleaseRef, Writer: cfg.Writer,
		Epoch: cfg.Epoch, Checkpoint: cfg.Pin.CheckpointRef}
	rows, e := standardV2OwnedRecoveryProjection(scope, got)
	if e != nil {
		t.Fatal(e)
	}
	mirror := matching.NewEngine(scope.Symbol, models.Futures, standardV2MirrorEvents{}, nil, nil, 0)
	defer mirror.Stop()
	var bookOrders []*models.Order
	for _, row := range rows.Orders {
		bookOrders = append(bookOrders, row.mirror())
	}
	if e = mirror.Restore(bookOrders); e != nil || len(mirror.AllOrders()) != cfg.ExpectedOrders {
		t.Fatal("verified snapshot could not restore exact Book mirror")
	}
	tampered := cfg.Pin
	tampered.SnapshotSHA256 = strings.Repeat("7a", 32)
	if alt, e := c.ReadRecovery(ctx, lease, tampered); !errors.Is(e, wallet.ErrAuthority) || alt.Sequence != 0 || len(alt.Orders) != 0 {
		t.Fatal("matcher accepted signed native bytes against the wrong independent snapshot pin")
	}
	stale := cfg.Pin
	stale.Sequence--
	if alt, e := c.ReadRecovery(ctx, lease, stale); !errors.Is(e, wallet.ErrAuthority) || alt.Sequence != 0 {
		t.Fatal("matcher accepted a nonexact or older pinned sequence")
	}
	t.Logf("private mTLS matcher verified native wallet checkpoint %d: owned orders=%d, positions=%d, audited outbox=%d; no writes", got.Sequence, len(got.Orders), len(got.Positions), len(got.Outbox))
}
