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

	fp "github.com/dex/matching-engine/internal/fixedpoint"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

type ownedTransportProbeAdmission struct {
	ApprovalID, ClientID, Ticket string
	Command                      wallet.Command
	ExpiresAt                    time.Time
	IssuerEpoch                  int64
	IntentID                     string
	ConsentDigest                string
}

type ownedTransportProbePlan struct {
	walletBookProbePlan
	ReleaseEpoch        int64
	Release, Checkpoint string
	Phase               string
	ExpectLost          bool
	Maker, Taker        ownedTransportProbeAdmission
	Initial             *nativeHeldOrderCheckpoint
}

type nativeOwnedPrepareOnly struct {
	c            *wallet.OwnedAuthorityClient
	ctx          context.Context
	scope        futuresV2Scope
	lease        wallet.Lease
	releaseEpoch int64
	proof        wallet.OwnedPreparation
	err          error
	candidate    wallet.OwnedOpeningCandidate
}

func (g *nativeOwnedPrepareOnly) Settle(t *models.Trade) (ret error) {
	// This test has only the proof transport, never the wallet executor in
	// this Book callback. Stop before any fill can be applied or published.
	defer func() { g.err = ret }()
	c, e := standardV2OwnedOpeningWire(g.scope, g.releaseEpoch, t)
	if e != nil {
		return e
	}
	p, e := g.c.PrepareOpening(g.ctx, g.lease, c)
	if e != nil || p.Replayed {
		return errV2LaneAuthority
	}
	same, e := g.c.PrepareOpening(g.ctx, g.lease, c)
	if e != nil || !same.Replayed || same.EffectID != p.EffectID || same.EvidenceID != p.EvidenceID ||
		same.CandidateDigest != p.CandidateDigest {
		return errV2LaneAuthority
	}
	changed := c
	changed.TradeID += "-changed"
	if _, e = g.c.PrepareOpening(g.ctx, g.lease, changed); !ownedProbeRejected(e) {
		return errV2LaneAuthority
	}
	g.proof, g.candidate = p, c
	return wallet.ErrUnknown // canonical apply is independently exercised in backend fixture
}

func ownedProbeRejected(e error) bool {
	var rejected *wallet.Rejected
	return errors.As(e, &rejected) && rejected.Status == 409
}

func TestStandardWalletOwnedTransportNativeProbe(t *testing.T) {
	dir := os.Getenv("BITDX_V2_OWNED_TRANSPORT_INTEROP_DIR")
	if dir == "" {
		t.Skip("explicit local owned transport native fixture only")
	}
	st, e := os.Lstat(dir)
	if e != nil || !filepath.IsAbs(dir) || !strings.HasPrefix(filepath.Base(dir), "bitdx-v2-wallet-interop-") ||
		!st.IsDir() || !walletBookOwned(st, 0700) || string(walletBookPrivateFile(t, dir, "marker")) != "BITDX_STANDARD_OWNED_TRANSPORT_INTEROP_V1\n" {
		t.Fatal("not an owned native authority fixture")
	}
	var cfg ownedTransportProbePlan
	d := json.NewDecoder(bytes.NewReader(walletBookPrivateFile(t, dir, "owned-transport-probe.json")))
	d.DisallowUnknownFields()
	if d.Decode(&cfg) != nil || d.Decode(new(any)) != io.EOF || cfg.Symbol != dispatchSymbol ||
		cfg.ReleaseEpoch != 11 || (cfg.Phase == "replay" && cfg.Epoch != 15) || (cfg.Phase != "replay" && cfg.Epoch != 14) ||
		cfg.Phase != "prepare" && cfg.Phase != "seal" && cfg.Phase != "replay" && cfg.Phase != "order" && cfg.Phase != "private" && cfg.Phase != "private-cancel" && cfg.Phase != "private-canonical" && cfg.Phase != "private-canonical-cold" {
		t.Fatal("invalid exact approved release/writer fixture")
	}
	u, e := url.Parse(cfg.Origin)
	if e != nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" || u.Port() == "" ||
		!strings.HasPrefix(cfg.WalletURI, "spiffe://fixture.local/") || !strings.HasPrefix(cfg.WriterURI, "spiffe://fixture.local/") {
		t.Fatal("requires owned loopback test client/server identities")
	}
	c, e := wallet.NewClient(wallet.Config{Origin: cfg.Origin, ServerName: "127.0.0.1", WalletURI: cfg.WalletURI,
		WriterURI: cfg.WriterURI, Symbol: cfg.Symbol, Writer: cfg.Writer, ServerCAPEM: walletBookPrivateFile(t, dir, "wallet-ca.pem"),
		WriterCertPEM: walletBookPrivateFile(t, dir, "writer-cert.pem"), WriterKeyPEM: walletBookPrivateFile(t, dir, "writer-key.pem")})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	a, e := wallet.NewOwnedAuthorityClient(c, cfg.Release, cfg.ReleaseEpoch)
	if e != nil {
		t.Fatal(e)
	}
	lease, e := wallet.NewLease(cfg.Symbol, cfg.Writer, cfg.Epoch, cfg.LeaseToken)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if cfg.Phase == "private-canonical" || cfg.Phase == "private-canonical-cold" {
		nativeCanonicalOwnedTransport(t, ctx, dir, cfg, c, a, lease)
		return
	}
	if cfg.Phase == "order" || cfg.Phase == "private" || cfg.Phase == "private-cancel" {
		nativeOwnedViaAuthenticatedOrder(t, ctx, dir, cfg, c, a, lease)
		return
	}
	if cfg.Phase == "seal" {
		got, e := a.Seal(ctx, lease, cfg.Taker.Command.UserID, cfg.Taker.ClientID, 2)
		if e != nil || got.Outcome != "FILLED" || got.OrderID != cfg.Taker.Command.OrderID || got.Version != 2 {
			t.Fatal("could not verify terminal exact placement after the independently committed wallet effect", got, e)
		}
		return
	}
	prepare := func(entry ownedTransportProbeAdmission, replayed bool) wallet.Receipt {
		t.Helper()
		ticket, e := wallet.NewOwnedGatewayTicket(entry.Ticket)
		if e != nil {
			t.Fatal(e)
		}
		r, e := a.Admit(ctx, lease, ticket, entry.ApprovalID, entry.ClientID, entry.Command)
		if e != nil || r.WriterEpoch != 14 || len(r.CommandDigest) != 64 || r.Replayed != replayed {
			t.Fatal("canonical exact wallet admission/provenance did not verify", r, e)
		}
		return r
	}
	if cfg.Phase == "replay" {
		if r := prepare(cfg.Maker, true); r.WriterEpoch != 14 {
			t.Fatal("successor did not recover original owned custody generation")
		}
		t.Log("writer generation 15 received original bound reserve receipt from generation 14")
		return
	}
	initial := prepare(cfg.Maker, cfg.ExpectLost)
	retry := prepare(cfg.Maker, true)
	if retry.EffectID != initial.EffectID || retry.CommandDigest != initial.CommandDigest {
		t.Fatal("original debit receipt changed on exact retry")
	}
	makerCmd, takerCmd := cfg.Maker.Command, cfg.Taker.Command
	if got, e := a.Seal(ctx, lease, makerCmd.UserID, cfg.Maker.ClientID, 1); e != nil ||
		got.Outcome != "RESTING" || got.OrderID != makerCmd.OrderID {
		t.Fatal("maker admission did not seal owned resting order", got, e)
	}
	prepare(cfg.Taker, false)
	if _, e := a.Seal(ctx, lease, takerCmd.UserID, cfg.Taker.ClientID, 1); !ownedProbeRejected(e) {
		t.Fatal("pending crossing order sealed before actual settle", e)
	}
	scope := futuresV2Scope{Symbol: cfg.Symbol, Release: cfg.Release, Writer: cfg.Writer, Epoch: cfg.Epoch, Checkpoint: cfg.Checkpoint}
	gate := &nativeOwnedPrepareOnly{c: a, ctx: ctx, scope: scope, lease: lease, releaseEpoch: cfg.ReleaseEpoch}
	pub := new(standardV2TestPublisher)
	m := matching.NewEngine(scope.Symbol, models.Futures, pub, gate, nil, 0)
	defer m.Stop()
	mirror := func(cmd wallet.Command, client string, side models.OrderSide) *models.Order {
		return &models.Order{ID: cmd.OrderID, ClientOrderID: client, AccountID: cmd.UserID, Symbol: cmd.Symbol,
			Market: models.Futures, MarginMode: models.MarginIsolated, Type: models.Limit, Side: side, TimeInForce: models.GTC,
			QuoteCurrency: "BI2XUSD", Quantity: fp.Fixed(cmd.QtyRaw), Price: fp.Fixed(cmd.LimitPriceRaw), Leverage: int(cmd.Leverage),
			Status: models.StatusOpen, CreatedAt: time.Now().UTC()}
	}
	maker := mirror(makerCmd, cfg.Maker.ClientID, models.Buy)
	taker := mirror(takerCmd, cfg.Taker.ClientID, models.Sell)
	if e = m.Restore([]*models.Order{maker}); e != nil {
		t.Fatal(e)
	}
	filled, _, _ := m.SubmitSnapshot(taker)
	resting := m.AllOrders()
	pub.mu.Lock()
	escaped := len(pub.trades) != 0
	pub.mu.Unlock()
	if len(filled) != 0 || escaped || len(resting) != 1 || resting[0].Filled != 0 || !m.IsHalted() ||
		!errors.Is(gate.err, wallet.ErrUnknown) || gate.candidate.Scope.ReleaseEpoch != 11 || gate.proof.EffectID == "" ||
		gate.candidate.PriceRaw != makerCmd.LimitPriceRaw || gate.candidate.QtyRaw != takerCmd.QtyRaw {
		t.Fatal("actual Book proof did not halt before economic apply/publication", gate.err)
	}
	raw, e := json.Marshal(gate.proof)
	if e != nil {
		t.Fatal(e)
	}
	f, e := os.OpenFile(filepath.Join(dir, "owned-preparation.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	_, e = f.Write(raw)
	if errors.Join(e, f.Close()) != nil {
		t.Fatal("could not deliver isolated prepared canonical effect identity")
	}
	t.Log("matcher verified two canonical admissions and exact Book opening proof replay, with no accepted or published fill before independent wallet commit")
}
