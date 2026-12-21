//go:build darwin || linux

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	fp "github.com/dex/matching-engine/internal/fixedpoint"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

// Native probe entered only through the owned, TLS loopback, disposable
// interop fixture. Uses the actual signed recovery, owned private TLS
// authority, standard owned Book, production-ready handlers and normal
// authenticated backend driver (not the former native fixture-backed Book).
func nativeCanonicalOwnedTransport(t *testing.T, ctx context.Context, dir string, cfg ownedTransportProbePlan, c *wallet.Client, a *wallet.OwnedAuthorityClient, lease wallet.Lease) {
	t.Helper()
	if cfg.Initial == nil || cfg.ExpectLost {
		t.Fatal("exact signed native recovery required")
	}
	p := cfg.Initial.Pin
	scope := futuresV2Scope{Symbol: cfg.Symbol, Release: cfg.Release, Writer: cfg.Writer, Epoch: cfg.Epoch, Checkpoint: cfg.Checkpoint}
	snap, e := c.ReadRecovery(ctx, lease, p)
	if e != nil {
		t.Fatal("actual private TLS canonical recovery unavailable", e)
	}
	proj, e := standardV2OwnedRecoveryProjection(scope, snap)
	if e != nil {
		t.Fatal("native recovery projection", e)
	}
	cold := cfg.Phase == "private-canonical-cold"
	if (!cold && len(proj.Orders) != 0) || (cold && (len(proj.Orders) != 1 || len(snap.Positions) != 2 || len(snap.Effects) != 3 || len(snap.Outbox) != 1)) {
		t.Fatal("wrong canonical inventory for rehearsal", len(proj.Orders), len(snap.Positions), len(snap.Effects), len(snap.Outbox))
	}
	pins := standardV2ProviderRequest{Scope: scope, ApprovalRef: p.ApprovalRef, BookDigest: standardV2Hash(proj.Orders),
		Receipts: int64(len(snap.Effects)), OutboxCursor: int64(len(snap.Outbox))}
	auth := &standardV2SignedBookAuthority{c, a, lease, p, pins}
	book, e := newStandardV2OwnedBook(ctx, scope, auth, c, lease)
	if e != nil {
		t.Fatal(e)
	}
	book.ownedAdmission = &standardV2PrivateOwnedAdmission{a, cfg.ReleaseEpoch, time.Now().UTC().Add(45 * time.Second).Unix()}
	book.recoveryPin = &standardV2LaneRecoveryPin{p.ApprovalRef, pins.BookDigest}
	held, e := matching.NewHeldFuturesContracts([]string{scope.Symbol})
	if e != nil {
		t.Fatal(e)
	}
	r := matching.NewRegistryWithHeldFutures(standardV2MirrorEvents{}, nil, nil, nil, held)
	defer r.StopAll()
	d, e := recoverFuturesV2OrderDispatch(ctx, r, map[string]futuresV2OrderLane{scope.Symbol: book})
	if e != nil {
		t.Fatal("actual canonical Book/fence recovery", e)
	}
	state := &standardV2PreparedStartup{dispatch: d, close: []func(){book.Close}}
	defer state.Close()
	if _, e = r.GetOrCreate(scope.Symbol, models.Futures); !errors.Is(e, matching.ErrFuturesBookHeld) {
		t.Fatal("native Book leaked legacy", e)
	}
	ca, peer, pin, serverCert, serverPin := privateHeldTestCertificate(t)
	h, e := state.privateHeldOrderHandler(pin)
	if e != nil {
		t.Fatal(e)
	}
	admission := new(standardV2CandidateAdmission)
	caRoots := x509.NewCertPool()
	caRoots.AddCert(ca)
	private := httptest.NewUnstartedServer(admission.place(h))
	private.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: caRoots, Certificates: []tls.Certificate{serverCert}}
	private.StartTLS()
	defer private.Close()
	driver := os.Getenv("BITDX_HELD_BACKEND_PROBE")
	if driver == "" {
		t.Fatal("missing actual normal authenticated backend driver")
	}
	send := func(in ownedTransportProbeAdmission, status string, filled int64) {
		runNativeBackendHeldDriver(t, ctx, driver, private.URL, ca, peer, pin, serverPin, cfg, in, status, filled)
	}
	if !cold {
		// Wrong signed pin before any order is allowed preserves the native
		// V1 hold and cannot expose even an empty alternate V2 Book.
		bad := *auth
		bad.expect.SnapshotSHA256 = pins.BookDigest
		refused, e := newStandardV2OwnedBook(ctx, scope, &bad, c, lease)
		if e != nil {
			t.Fatal(e)
		}
		defer refused.Close()
		if _, e = recoverFuturesV2OrderDispatch(ctx, r, map[string]futuresV2OrderLane{scope.Symbol: refused}); e == nil {
			t.Fatal("unproved initial checkpoint reached the candidate")
		}
		if _, e = r.GetOrCreate(scope.Symbol, models.Futures); !errors.Is(e, matching.ErrFuturesBookHeld) {
			t.Fatal("pre-write abort reopened held V1", e)
		}
		send(cfg.Maker, string(models.StatusOpen), 0)
		send(cfg.Taker, string(models.StatusFilled), cfg.Taker.Command.QtyRaw)
	} else {
		// The earlier opening tickets are bound to the previous checkpoint.
		// Do not use an expired/stale approval to simulate recovery. The active
		// lease and fresh signed recovered inventory can read exact prior
		// immutable owned outcomes without admitting another order.
		for _, it := range []struct {
			in     ownedTransportProbeAdmission
			status models.OrderStatus
			filled int64
		}{
			{cfg.Maker, models.StatusOpen, 0}, {cfg.Taker, models.StatusFilled, cfg.Taker.Command.QtyRaw},
		} {
			cmd := it.in.Command
			side := models.Buy
			if cmd.Side == "SHORT" {
				side = models.Sell
			}
			exact := futuresV2Request{Operation: futuresV2Place, Symbol: scope.Symbol, Account: cmd.UserID, ClientID: it.in.ClientID, Side: side,
				Price: fp.Fixed(cmd.LimitPriceRaw), Qty: fp.Fixed(cmd.QtyRaw), Leverage: int(cmd.Leverage)}
			out, found, e := auth.scopedPlacement(ctx, scope, exact, cmd.OrderID)
			if e != nil || !found || out.Status != it.status || int64(out.Filled) != it.filled {
				t.Fatal("cold exact immutable placement missing", e)
			}
		}
	}
	orders := book.ref.AllOrders()
	if len(orders) != 1 || orders[0].ID != cfg.Maker.Command.OrderID || orders[0].Filled != fp.Fixed(cfg.Taker.Command.QtyRaw) {
		t.Fatal("actual held Book lost or duplicated partial order", len(orders))
	}
	original := standardV2ExecutionCandidate{Scope: scope, Buyer: standardV2OrderTerms{ID: cfg.Maker.Command.OrderID}, Seller: standardV2OrderTerms{ID: cfg.Taker.Command.OrderID}}.effectID()
	confirmed, e := auth.ConfirmExecution(ctx, scope, original)
	if e != nil || confirmed.TradeID == "" {
		t.Fatal("no scoped canonical opening confirmation", e)
	}
	if e = admission.drain(ctx); e != nil {
		t.Fatal(e)
	}
	state.Close()
	if _, e = r.GetOrCreate(scope.Symbol, models.Futures); !errors.Is(e, matching.ErrFuturesBookHeld) {
		t.Fatal("drained or uncertain economic state reopened V1", e)
	}
	result, _ := json.Marshal(confirmed)
	n := "canonical-book-warm"
	if cold {
		n = "canonical-book-cold"
	}
	if e = os.WriteFile(filepath.Join(dir, n), result, 0600); e != nil {
		t.Fatal(e)
	}
	t.Logf("native real Book and canonical TLS reads (%s): exact held authenticated placements, one original wallet trade, continued V1 hold", n)
}
