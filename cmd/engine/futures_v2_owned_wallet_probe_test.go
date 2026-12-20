//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

type ownedNativeBridge struct{ c *http.Client }
type ownedNativeBridgeRequest struct {
	Op, ID, Account, Proof, Digest string
	Scope                          futuresV2Scope
	Place                          futuresV2Request
	Outcome                        futuresV2Outcome
	Fill                           standardV2ExecutionCandidate
}
type ownedNativeBridgeResult struct {
	Checkpoint standardV2CutoverCheckpoint
	Snapshot   standardV2OwnedSnapshot
	Policy     standardV2ReservePolicy
	Order      standardV2OwnedOrder
	Outcome    futuresV2Outcome
	Prepared   standardV2PreparedExecution
	Applied    standardV2CommittedExecution
	Cancel     standardV2CancelRecord
	Found      bool
}

func (b ownedNativeBridge) call(ctx context.Context, in ownedNativeBridgeRequest) (out ownedNativeBridgeResult, e error) {
	raw, e := json.Marshal(in)
	if e != nil {
		return out, e
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, "http://private-fixture/authority", bytes.NewReader(raw))
	if e != nil {
		return out, e
	}
	resp, e := b.c.Do(req)
	if e != nil {
		return out, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return out, &ownedNativeBridgeError{string(raw)}
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 262144))
	dec.DisallowUnknownFields()
	if dec.Decode(&out) != nil || dec.Decode(new(any)) != io.EOF {
		return out, errV2LaneAuthority
	}
	return out, nil
}

type ownedNativeBridgeError struct{ msg string }

func (e *ownedNativeBridgeError) Error() string { return e.msg }
func (b ownedNativeBridge) RecoverCutover(ctx context.Context, s futuresV2Scope) (standardV2CutoverCheckpoint, error) {
	r, e := b.call(ctx, ownedNativeBridgeRequest{Op: "checkpoint", Scope: s})
	return r.Checkpoint, e
}
func (b ownedNativeBridge) AssertCurrent(ctx context.Context, s futuresV2Scope) error {
	_, e := b.call(ctx, ownedNativeBridgeRequest{Op: "fence", Scope: s})
	return e
}
func (b ownedNativeBridge) ReadBook(ctx context.Context, s futuresV2Scope) (standardV2OwnedSnapshot, error) {
	r, e := b.call(ctx, ownedNativeBridgeRequest{Op: "snapshot", Scope: s})
	return r.Snapshot, e
}
func (b ownedNativeBridge) AuthorizeGateway(ctx context.Context, s futuresV2Scope, p futuresV2Request, proof string) error {
	_, e := b.call(ctx, ownedNativeBridgeRequest{Op: "gateway", Scope: s, Place: p, Proof: proof})
	return e
}
func (b ownedNativeBridge) ReadPlacement(ctx context.Context, s futuresV2Scope, id string) (futuresV2Outcome, bool, error) {
	r, e := b.call(ctx, ownedNativeBridgeRequest{Op: "placement", Scope: s, ID: id})
	return r.Outcome, r.Found, e
}
func (b ownedNativeBridge) ReservePolicy(ctx context.Context, s futuresV2Scope, p futuresV2Request) (standardV2ReservePolicy, error) {
	r, e := b.call(ctx, ownedNativeBridgeRequest{Op: "policy", Scope: s, Place: p})
	return r.Policy, e
}
func (b ownedNativeBridge) ReadOwnedOrder(ctx context.Context, s futuresV2Scope, account, id string) (standardV2OwnedOrder, bool, error) {
	r, e := b.call(ctx, ownedNativeBridgeRequest{Op: "owned", Scope: s, ID: id, Account: account})
	return r.Order, r.Found, e
}
func (b ownedNativeBridge) SealPlacement(ctx context.Context, s futuresV2Scope, out futuresV2Outcome) (futuresV2Outcome, error) {
	r, e := b.call(ctx, ownedNativeBridgeRequest{Op: "seal", Scope: s, Outcome: out})
	return r.Outcome, e
}
func (b ownedNativeBridge) ConfirmCancel(ctx context.Context, s futuresV2Scope, id string) (standardV2CancelRecord, error) {
	r, e := b.call(ctx, ownedNativeBridgeRequest{Op: "cancel-record", Scope: s, ID: id})
	return r.Cancel, e
}
func (b ownedNativeBridge) PrepareExecution(ctx context.Context, c standardV2ExecutionCandidate, digest string) (standardV2PreparedExecution, error) {
	r, e := b.call(ctx, ownedNativeBridgeRequest{Op: "proof", Scope: c.Scope, Fill: c, Digest: digest})
	return r.Prepared, e
}
func (b ownedNativeBridge) ConfirmExecution(ctx context.Context, s futuresV2Scope, id string) (standardV2CommittedExecution, error) {
	r, e := b.call(ctx, ownedNativeBridgeRequest{Op: "outbox", Scope: s, ID: id})
	return r.Applied, e
}

func TestStandardWalletOwnedBookInteropProbe(t *testing.T) {
	dir := os.Getenv("BITDX_V2_OWNED_WALLET_INTEROP_DIR")
	if dir == "" {
		t.Skip("requires private native owned Book/wallet harness")
	}
	st, e := os.Lstat(dir)
	if e != nil || !filepath.IsAbs(dir) || !strings.HasPrefix(filepath.Base(dir), "bitdx-v2-wallet-interop-") ||
		!st.IsDir() || !walletBookOwned(st, 0700) || string(walletBookPrivateFile(t, dir, "marker")) != "BITDX_STANDARD_OWNED_WALLET_INTEROP_V1\n" {
		t.Fatal("not a private fixture")
	}
	var cfg struct {
		walletBookProbePlan
		Phase, Release, Checkpoint, TradeID, EffectID, EvidenceID string
		FeeRaw                                                    int64
	}
	dec := json.NewDecoder(bytes.NewReader(walletBookPrivateFile(t, dir, "owned-probe.json")))
	dec.DisallowUnknownFields()
	if dec.Decode(&cfg) != nil || dec.Decode(new(any)) != io.EOF || cfg.Symbol != dispatchSymbol {
		t.Fatal("bad owned fixture config")
	}
	u, e := url.Parse(cfg.Origin)
	if e != nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" || u.Port() == "" ||
		!strings.HasPrefix(cfg.WalletURI, "spiffe://fixture.local/") || !strings.HasPrefix(cfg.WriterURI, "spiffe://fixture.local/") {
		t.Fatal("owned fixture requires synthetic loopback and URI identities")
	}
	p := filepath.Join(dir, "authority.sock")
	st, e = os.Lstat(p)
	if e != nil || st.Mode()&os.ModeSocket == 0 || !walletBookOwned(st, 0600) {
		t.Fatal("not the private authority socket")
	}
	b := ownedNativeBridge{c: &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", p)
	}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	defer b.c.CloseIdleConnections()
	client, e := wallet.NewClient(wallet.Config{Origin: cfg.Origin, ServerName: "127.0.0.1", WalletURI: cfg.WalletURI, WriterURI: cfg.WriterURI, Symbol: cfg.Symbol, Writer: cfg.Writer,
		ServerCAPEM: walletBookPrivateFile(t, dir, "wallet-ca.pem"), WriterCertPEM: walletBookPrivateFile(t, dir, "writer-cert.pem"), WriterKeyPEM: walletBookPrivateFile(t, dir, "writer-key.pem")})
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	lease, e := wallet.NewLease(cfg.Symbol, cfg.Writer, cfg.Epoch, cfg.LeaseToken)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	s := futuresV2Scope{Symbol: cfg.Symbol, Release: cfg.Release, Writer: cfg.Writer, Checkpoint: cfg.Checkpoint, Epoch: cfg.Epoch}
	lane, e := newStandardV2OwnedBook(ctx, s, b, client, lease)
	if e != nil {
		t.Fatal(e)
	}
	defer lane.Close()
	d, e := recoverFuturesV2OrderDispatch(ctx, dispatchRegistry(t), map[string]futuresV2OrderLane{s.Symbol: lane})
	if e != nil {
		t.Fatal(e)
	}
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", dispatchService)
	legacy := 0
	send := func(op futuresV2Operation, q url.Values, status int) OrderResponse {
		t.Helper()
		r := dispatchHTTP(d, op, q.Encode(), true, &legacy)
		if r.Code != status {
			t.Fatalf("%s: HTTP %d want %d: %s", cfg.Phase, r.Code, status, r.Body)
		}
		var out OrderResponse
		if status == 200 && op != futuresV2Status {
			if e := json.Unmarshal(r.Body.Bytes(), &out); e != nil {
				t.Fatal(e)
			}
		}
		return out
	}
	maker := dispatchParams("fixture-payer", "owned-maker")
	taker := dispatchParams("fixture-payee", "owned-taker")
	taker.Set("side", "SELL")
	taker.Set("qty", "0.25")
	req, ok := parseFuturesV2Request(futuresV2Place, maker)
	if !ok {
		t.Fatal("bad fixed maker fixture")
	}
	id := standardV2OrderID(s, req)
	qc := url.Values{"market": {"FUTURES"}, "symbol": {s.Symbol}, "account": {"fixture-payer"}, "order_id": {id}}
	switch cfg.Phase {
	case "match":
		m := send(futuresV2Place, maker, 200)
		out := send(futuresV2Place, taker, 200)
		if m.OrderID != id || m.Status != "OPEN" || out.Status != "FILLED" || out.Filled != "0.25" || len(out.TradeIDs) != 1 {
			t.Fatal("did not produce a real partial native fill")
		}
		t.Log("owned native match completed: " + out.TradeIDs[0])
	case "cancel":
		got := send(futuresV2Place, taker, 200)
		if len(got.TradeIDs) != 1 || got.TradeIDs[0] != cfg.TradeID {
			t.Fatal("cold replay did not return the original trade")
		}
		taker.Set("qty", "0.50")
		send(futuresV2Place, taker, 409)
		qc.Set("account", "fixture-payee")
		send(futuresV2Cancel, qc, 404)
		qc.Set("account", "fixture-payer")
		got = send(futuresV2Cancel, qc, 200)
		if got.Status != "CANCELLED" || got.Filled != "0.25" || len(lane.ref.AllOrders()) != 0 {
			t.Fatal("cancel released the wrong order or changed its fill")
		}
		t.Log("same-generation cancel and exact lost-ACK retry completed")
	case "recover":
		// The original execution, not merely its display receipt, is
		// replayed through the actual private wallet client and its newer
		// lease. A changed proof cannot incur a second opening fee.
		if cfg.EffectID == "" || cfg.EvidenceID == "" || cfg.FeeRaw < 0 {
			t.Fatal("recovery requires the original canonical execution")
		}
		wire := wallet.Command{Version: wallet.Version, Kind: "execute", Symbol: s.Symbol, EffectID: cfg.EffectID, EvidenceID: cfg.EvidenceID}
		receipt, e := client.Execute(ctx, lease, wire)
		if e != nil || !receipt.Replayed || receipt.EffectID != wire.EffectID || receipt.EvidenceID != wire.EvidenceID ||
			receipt.RevenueRaw != cfg.FeeRaw || receipt.WriterEpoch != 7 {
			t.Fatalf("recovery did not return the original exact execution fee: %+v %v", receipt, e)
		}
		wire.EvidenceID = "changed-cold-execution-evidence"
		var denied *wallet.Rejected
		if _, e = client.Execute(ctx, lease, wire); !errors.As(e, &denied) || denied.Status != 409 {
			t.Fatalf("wallet accepted different cold execution evidence: %v", e)
		}
		got := send(futuresV2Cancel, qc, 200)
		if got.Status != "CANCELLED" || got.Filled != "0.25" || len(lane.ref.AllOrders()) != 0 {
			t.Fatal("restart changed the terminal order")
		}
	default:
		t.Fatal("unknown owned fixture phase")
	}
	if legacy != 0 {
		t.Fatal("native owned flow reached V1")
	}
}
