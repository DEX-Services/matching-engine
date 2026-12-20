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
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

const walletBookProbeMarker = "BITDX_STANDARD_BOOK_WALLET_FIXTURE_V1\n"

type walletBookProbePlan struct {
	Origin         string `json:"origin"`
	WalletURI      string `json:"walletUri"`
	WriterURI      string `json:"writerUri"`
	Symbol         string `json:"symbol"`
	Writer         string `json:"writer"`
	Epoch          int64  `json:"epoch"`
	LeaseToken     string `json:"leaseToken"`
	RestartTradeID string `json:"restartTradeId,omitempty"`
}

type walletBookFill struct {
	Trade   models.Trade   `json:"trade"`
	Buyer   string         `json:"buyer"`
	Seller  string         `json:"seller"`
	Command wallet.Command `json:"command"`
}

type walletBookProbeGate struct {
	dir, symbol string
	ctx         context.Context
	client      *wallet.Client
	lease       wallet.Lease
	settledID   string
	deniedID    string
}

func (g *walletBookProbeGate) Settle(trade *models.Trade) error {
	// Persist the real Book's candidate before presenting an effect to the
	// wallet. The independent fixture checks it, chooses the allowed movement,
	// and persists the authoritative proof. This side cannot specify cash.
	if trade == nil || trade.BuyOrder == nil || trade.SellOrder == nil ||
		trade.Symbol != g.symbol || trade.Market != models.Futures ||
		trade.MakerOrderID != "fixture-order-bid" || trade.MakerSide != models.Buy ||
		trade.BuyOrder.AccountID != "fixture-payer" || trade.SellOrder.AccountID != "fixture-payee" {
		return errV2LaneAuthority
	}
	name := "applied"
	wantRejection := trade.TakerOrderID == "fixture-order-unfunded"
	if wantRejection {
		name = "unfunded"
	} else if trade.TakerOrderID != "fixture-order-ask" {
		return errV2LaneAuthority
	}
	cmd := wallet.Command{Version: wallet.Version, Kind: "execute", Symbol: g.symbol,
		EffectID: "book-" + trade.ID, EvidenceID: "book-evidence-" + trade.ID}
	fill := walletBookFill{Trade: *trade, Buyer: trade.BuyOrder.AccountID, Seller: trade.SellOrder.AccountID, Command: cmd}
	b, err := json.Marshal(fill)
	if err != nil {
		return err
	}
	path := filepath.Join(g.dir, name+".json")
	f, err := os.OpenFile(path+".next", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(b)
	closeErr := f.Close()
	if err = errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	if err := os.Rename(path+".next", path); err != nil {
		return err
	}
	receipt, err := g.client.Execute(g.ctx, g.lease, cmd)
	if wantRejection {
		var rejected *wallet.Rejected
		if errors.As(err, &rejected) && rejected.Status == 409 {
			g.deniedID = trade.ID
			return errV2Conflict
		}
		return errV2LaneAuthority
	}
	if err != nil || !receipt.Replayed || receipt.EffectID != cmd.EffectID {
		return errV2LaneAuthority
	}
	g.settledID = trade.ID
	return nil
}

type walletBookProbeEvents struct {
	mu      sync.Mutex
	trades  []string
	refused int
}

func (p *walletBookProbeEvents) Publish(e *models.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e.Type == models.EventTrade && e.Trade != nil {
		p.trades = append(p.trades, e.Trade.ID)
	}
	if e.Type == models.EventTradeSettlementFailed {
		p.refused++
	}
}

func walletBookPrivateFile(t *testing.T, dir, name string) []byte {
	t.Helper()
	f, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	before, err := f.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || !walletBookOwned(before, 0600) || before.Size() > 65536 {
		t.Fatalf("invalid private fixture file %s", name)
	}
	fp, err := f.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer fp.Close()
	after, err := fp.Stat()
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("fixture file changed")
	}
	raw, err := io.ReadAll(io.LimitReader(fp, 65537))
	if err != nil || len(raw) > 65536 {
		t.Fatal("invalid fixture file length")
	}
	return raw
}

func walletBookOwned(fi os.FileInfo, mode os.FileMode) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid() && fi.Mode().Perm() == mode
}

// TestStandardWalletBookInteropProbe is only launched by the backend's private
// native TLS/SQL fixture. It uses the standard dispatcher, normal matching
// Engine, and production-shaped wallet client, but synthetic order admission,
// gateway assertions, proof authority and custody throughout.
func TestStandardWalletBookInteropProbe(t *testing.T) {
	dir := os.Getenv("BITDX_V2_BOOK_WALLET_INTEROP_DIR")
	if dir == "" {
		t.Skip("requires private disposable standard wallet fixture")
	}
	info, err := os.Lstat(dir)
	if err != nil || !filepath.IsAbs(dir) || !strings.HasPrefix(filepath.Base(dir), "bitdx-v2-wallet-interop-") ||
		!info.IsDir() || !walletBookOwned(info, 0700) || string(walletBookPrivateFile(t, dir, "marker")) != walletBookProbeMarker {
		t.Fatal("invalid wallet fixture directory")
	}
	var p walletBookProbePlan
	dec := json.NewDecoder(bytes.NewReader(walletBookPrivateFile(t, dir, "probe.json")))
	dec.DisallowUnknownFields()
	if dec.Decode(&p) != nil || dec.Decode(new(any)) != io.EOF || p.Symbol != dispatchSymbol {
		t.Fatal("invalid wallet Book probe plan")
	}
	u, err := url.Parse(p.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" || u.Port() == "" ||
		!strings.HasPrefix(p.WalletURI, "spiffe://fixture.local/") || !strings.HasPrefix(p.WriterURI, "spiffe://fixture.local/") {
		t.Fatal("test requires private synthetic loopback and certificate identities")
	}
	client, err := wallet.NewClient(wallet.Config{Origin: p.Origin, ServerName: "127.0.0.1", WalletURI: p.WalletURI,
		WriterURI: p.WriterURI, Symbol: p.Symbol, Writer: p.Writer,
		ServerCAPEM: walletBookPrivateFile(t, dir, "wallet-ca.pem"), WriterCertPEM: walletBookPrivateFile(t, dir, "writer-cert.pem"),
		WriterKeyPEM: walletBookPrivateFile(t, dir, "writer-key.pem")})
	if err != nil {
		t.Fatal("invalid fixture wallet channel")
	}
	defer client.Close()
	lease, err := wallet.NewLease(p.Symbol, p.Writer, p.Epoch, p.LeaseToken)
	if err != nil {
		t.Fatal("invalid fixture lease")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	gate := &walletBookProbeGate{dir: dir, symbol: p.Symbol, ctx: ctx, client: client, lease: lease}
	pub := new(walletBookProbeEvents)
	epoch := new(atomic.Int64)
	epoch.Store(p.Epoch)
	lane := dispatchTestLane(t, filepath.Join(dir, "book-snapshot.json"), epoch, false)
	lane.book.Stop()
	lane.book = matching.NewEngine(p.Symbol, models.Futures, pub, gate, nil, 0)
	t.Cleanup(lane.book.Stop)
	lane.scope.Writer, lane.scope.Release = p.Writer, "fixture-release-write-v1"
	legacy := dispatchRegistry(t)
	d, err := recoverFuturesV2OrderDispatch(ctx, legacy, map[string]futuresV2OrderLane{p.Symbol: lane})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", dispatchService)
	legacyCalls := 0
	send := func(q url.Values, want int) OrderResponse {
		t.Helper()
		rec := dispatchHTTP(d, futuresV2Place, q.Encode(), true, &legacyCalls)
		if rec.Code != want {
			t.Fatalf("standard order entry returned %d, want %d; body=%s", rec.Code, want, rec.Body)
		}
		var out OrderResponse
		if want == 200 {
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	q := dispatchParams("fixture-payee", "ask")
	q.Set("side", "SELL")
	q.Set("qty", "0.25")
	if p.RestartTradeID != "" {
		// Only the fixture owns Book admission/recovery. Prove the standard
		// dispatcher gets the same outcome through that recovered lane, not a
		// new trade/effect or a fallback to legacy.
		got := send(q, 200)
		if got.Status != "FILLED" || got.Filled != "0.25" || got.Trades != 1 ||
			len(got.TradeIDs) != 1 || got.TradeIDs[0] != p.RestartTradeID {
			t.Fatalf("recovered order lost its exact outcome: %+v", got)
		}
		q.Set("qty", "0.50")
		send(q, 409)
		remaining := lane.book.AllOrders()
		pub.mu.Lock()
		defer pub.mu.Unlock()
		if len(remaining) != 1 || remaining[0].ID != "fixture-order-bid" || remaining[0].Filled.String() != "0.25" ||
			len(pub.trades) != 0 || pub.refused != 0 || gate.settledID != "" || gate.deniedID != "" || legacyCalls != 0 {
			t.Fatal("recovery changed the Book, published again or reached settlement/legacy")
		}
		t.Log("fresh matcher Book restored the known order and original trade ID; no second match or publication")
		return
	}
	if got := send(dispatchParams("fixture-payer", "bid"), 200); got.Status != "OPEN" {
		t.Fatalf("expected resting funded-fixture bid, got %+v", got)
	}
	if got := send(q, 200); got.Status != "FILLED" || got.Filled != "0.25" || got.Trades != 1 ||
		len(got.TradeIDs) != 1 || got.TradeIDs[0] != gate.settledID || gate.settledID == "" {
		t.Fatalf("cross did not fill after wallet receipt: %+v", got)
	}
	q.Set("clientOrderId", "unfunded")
	q.Set("qty", "0.50")
	send(q, 409)
	if gate.deniedID == "" || !lane.book.IsHalted() || legacyCalls != 0 || len(legacy.Engines()) != 0 {
		t.Fatal("unfunded fill did not halt the held book or reached legacy")
	}
	if remaining := lane.book.AllOrders(); len(remaining) != 1 ||
		remaining[0].ID != "fixture-order-bid" || remaining[0].Filled.String() != "0.25" {
		t.Fatal("refused fill changed the prior successful partial")
	}
	pub.mu.Lock()
	defer pub.mu.Unlock()
	if len(pub.trades) != 1 || pub.trades[0] != gate.settledID || pub.refused != 1 {
		t.Fatalf("expected exactly one trade publication plus one settlement refusal, got trades=%v refusal=%d", pub.trades, pub.refused)
	}
	t.Log("standard /order + native Book published only the wallet-confirmed trade")
}
