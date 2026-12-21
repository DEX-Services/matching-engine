//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/models"
)

type pairedNativeRequest struct {
	Op, ID, Digest string
	Case           int
	Scope          futuresV2Scope
	Candidate      standardV2PairedCloseCandidate
}
type privatePairedNativePlan struct {
	Pins         standardV2PairedClosePins
	Signed       standardV2SignedPairedClose
	WantConflict bool
	WantReplay   bool
}
type pairedNativeResult struct {
	Pair     standardV2ClosePair
	Prepared standardV2PreparedExecution
	Applied  standardV2CommittedExecution
}
type pairedNativeBridge struct{ client *http.Client }

func (b pairedNativeBridge) call(ctx context.Context, r pairedNativeRequest) (out pairedNativeResult, e error) {
	body, e := json.Marshal(r)
	if e != nil {
		return out, e
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, "http://private-paired-close-fixture/authority", bytes.NewReader(body))
	if e != nil {
		return out, e
	}
	resp, e := b.client.Do(req)
	if e != nil {
		return out, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return out, fmt.Errorf("fixture authority rejected %s: %s", r.Op, body)
	}
	d := json.NewDecoder(io.LimitReader(resp.Body, 65536))
	d.DisallowUnknownFields()
	if d.Decode(&out) != nil || d.Decode(new(any)) != io.EOF {
		return out, errV2LaneAuthority
	}
	return out, nil
}
func (b pairedNativeBridge) AssertCurrent(ctx context.Context, s futuresV2Scope) error {
	_, e := b.call(ctx, pairedNativeRequest{Op: "fence", Scope: s})
	return e
}
func (b pairedNativeBridge) PreparePairedClose(ctx context.Context, c standardV2PairedCloseCandidate, d string) (standardV2PreparedExecution, error) {
	r, e := b.call(ctx, pairedNativeRequest{Op: "proof", Scope: c.Pair.Scope, Candidate: c, Digest: d})
	return r.Prepared, e
}
func (b pairedNativeBridge) ConfirmPairedClose(ctx context.Context, s futuresV2Scope, id string) (standardV2CommittedExecution, error) {
	r, e := b.call(ctx, pairedNativeRequest{Op: "outbox", Scope: s, ID: id})
	return r.Applied, e
}

// Isolated fixture only: defer signed-pair authority to the test signer
// and canonical effect staging to the native PostgreSQL owner's old fixture.
// This does not provide a production consent issuer or canonical proof owner.
type pairedApprovedNativeBridge struct {
	*ownedFixture
	bridge pairedNativeBridge
	pins   standardV2PairedClosePins
}

func (b pairedApprovedNativeBridge) AssertCurrent(ctx context.Context, s futuresV2Scope) error {
	return b.bridge.AssertCurrent(ctx, s)
}
func (b pairedApprovedNativeBridge) RecoverCutover(ctx context.Context, s futuresV2Scope) (standardV2CutoverCheckpoint, error) {
	c, err := b.ownedFixture.RecoverCutover(ctx, s)
	c.ApprovalRef = b.pins.ApprovalRef
	return c, err
}
func (b pairedApprovedNativeBridge) PrepareApprovedPairedClose(ctx context.Context, c standardV2PairedCloseCandidate, d string, v standardV2SignedPairedClose) (standardV2PreparedExecution, error) {
	if c.Pair != v.Approval.Pair || verifyStandardV2PairedCloseApproval(b.pins, v, time.Now().UTC()) != nil {
		return standardV2PreparedExecution{}, errV2LaneAuthority
	}
	return b.bridge.PreparePairedClose(ctx, c, d)
}
func (b pairedApprovedNativeBridge) ConfirmPairedClose(ctx context.Context, s futuresV2Scope, id string) (standardV2CommittedExecution, error) {
	return b.bridge.ConfirmPairedClose(ctx, s, id)
}

func TestStandardWalletPairedCloseInteropProbe(t *testing.T) {
	dir := os.Getenv("BITDX_V2_PAIRED_CLOSE_INTEROP_DIR")
	if dir == "" {
		t.Skip("private native paired-close proof harness only")
	}
	st, e := os.Lstat(dir)
	if e != nil || !filepath.IsAbs(dir) || !strings.HasPrefix(filepath.Base(dir), "bitdx-v2-wallet-interop-") ||
		!st.IsDir() || !walletBookOwned(st, 0700) || string(walletBookPrivateFile(t, dir, "marker")) != "BITDX_STANDARD_PAIRED_CLOSE_INTEROP_V1\n" {
		t.Fatal("not an owned paired close fixture")
	}
	var cfg struct {
		walletBookProbePlan
		Release, Checkpoint, Phase string
		Replay                     []struct{ EffectID, EvidenceID string }
		SignedPairs                []privatePairedNativePlan
	}
	d := json.NewDecoder(bytes.NewReader(walletBookPrivateFile(t, dir, "paired-probe.json")))
	d.DisallowUnknownFields()
	if d.Decode(&cfg) != nil || d.Decode(new(any)) != io.EOF || cfg.Symbol != dispatchSymbol {
		t.Fatal("invalid paired close fixture config")
	}
	u, e := url.Parse(cfg.Origin)
	if e != nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" || u.Port() == "" ||
		!strings.HasPrefix(cfg.WalletURI, "spiffe://fixture.local/") || !strings.HasPrefix(cfg.WriterURI, "spiffe://fixture.local/") {
		t.Fatal("fixture requires synthetic loopback and identities")
	}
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
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
	defer stop()
	if cfg.Phase == "private-close" {
		scope := futuresV2Scope{Symbol: cfg.Symbol, Release: cfg.Release, Writer: cfg.Writer, Checkpoint: cfg.Checkpoint, Epoch: cfg.Epoch}
		runNativePrivatePairedCloseHTTP(t, ctx, dir, scope, client, lease, cfg.SignedPairs)
		return
	}
	socket := filepath.Join(dir, "authority.sock")
	st, e = os.Lstat(socket)
	if e != nil || st.Mode()&os.ModeSocket == 0 || !walletBookOwned(st, 0600) {
		t.Fatal("not the owned paired proof socket")
	}
	b := pairedNativeBridge{&http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(c, "unix", socket)
	}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	defer b.client.CloseIdleConnections()
	s := futuresV2Scope{Symbol: cfg.Symbol, Release: cfg.Release, Writer: cfg.Writer, Checkpoint: cfg.Checkpoint, Epoch: cfg.Epoch}
	switch cfg.Phase {
	case "match":
		legacy := dispatchRegistry(t)
		for i := 1; i <= 4; i++ {
			input, e := b.call(ctx, pairedNativeRequest{Op: "pair", Scope: s, Case: i})
			if e != nil || !input.Pair.valid(s) {
				t.Fatalf("could not independently recover pair %d: %+v %v", i, input.Pair, e)
			}
			if i == 4 {
				wrong := input.Pair
				wrong.Scope.Symbol = "ETH-BI2XUSD"
				if tr, e := matchStandardV2PairedClose(ctx, legacy, wrong, b, client, lease); tr != nil || !errors.Is(e, errV2LaneAuthority) {
					t.Fatal("wrong-contract lot tried to route or settle")
				}
			}
			pins, signed, _ := syntheticPairedCloseApproval(t, input.Pair, time.Now().UTC())
			authority := pairedApprovedNativeBridge{newOwnedFixture(t, filepath.Join(t.TempDir(), "opening-book.json"), s), b, pins}
			book, e := newStandardV2OwnedBook(ctx, s, authority, client, lease)
			if e != nil {
				t.Fatal(e)
			}
			book.recoveryPin = &standardV2LaneRecoveryPin{pins.ApprovalRef, standardV2Hash([]standardV2OwnedOrder(nil))}
			dispatch, e := recoverFuturesV2OrderDispatch(ctx, legacy, map[string]futuresV2OrderLane{s.Symbol: book})
			if e != nil {
				t.Fatal(e)
			}
			startup := &standardV2PreparedStartup{dispatch: dispatch, close: []func(){book.Close}}
			invalid := signed
			invalid.Approval.Pair.QtyRaw++
			if tr, e := startup.runApprovedPairedClose(ctx, pins, invalid); tr != nil || !errors.Is(e, errV2LaneAuthority) {
				t.Fatal("altered full-lot approval entered private native route")
			}
			got, e := startup.runApprovedPairedClose(ctx, pins, signed)
			switch {
			case i <= 3:
				if e != nil || got == nil || !book.blocked || got.Market != models.Futures {
					t.Fatalf("real whole-lot match %d did not settle and fence the mirror: trade=%+v error=%v", i, got, e)
				}
				if tr, e := startup.runApprovedPairedClose(ctx, pins, signed); tr != nil || !errors.Is(e, errV2LaneAuthority) {
					t.Fatal("stale held Book reentered after durable close")
				}
			default:
				if e == nil || got != nil {
					t.Fatalf("unfunded match returned a fill: trade=%+v error=%v", got, e)
				}
			}
			startup.Close()
		}
		if len(legacy.Engines()) != 0 {
			t.Fatal("close attempt routed to V1")
		}
		t.Log("three native whole-lot crossings settled; wrong scope and unfunded crossing published nothing")
	case "replay":
		if len(cfg.Replay) != 3 {
			t.Fatal("need three original exact paired close receipts")
		}
		for _, r := range cfg.Replay {
			cmd := wallet.Command{Version: wallet.Version, Kind: "execute", EffectID: r.EffectID, Symbol: s.Symbol, EvidenceID: r.EvidenceID}
			out, e := client.Execute(ctx, lease, cmd)
			if e != nil || !out.Replayed || out.EffectID != cmd.EffectID || out.EvidenceID != cmd.EvidenceID || out.WriterEpoch != 7 || out.RevenueRaw != 0 {
				t.Fatalf("original whole-lot effect did not replay: %+v %v", out, e)
			}
			cmd.EvidenceID = "different-after-paired-cold-restart"
			var denied *wallet.Rejected
			if _, e = client.Execute(ctx, lease, cmd); !errors.As(e, &denied) || denied.Status != 409 {
				t.Fatal("changed close proof replay accepted")
			}
		}
		t.Log("fresh matcher and PostgreSQL replayed all three original close receipts without an extra payout")
	default:
		t.Fatal("unsupported paired-close phase")
	}
}

func runNativePrivatePairedCloseHTTP(t *testing.T, ctx context.Context, dir string, scope futuresV2Scope, w *wallet.Client,
	lease wallet.Lease, plans []privatePairedNativePlan) {
	t.Helper()
	if len(plans) == 0 || len(plans) > 4 {
		t.Fatal("not an exact signed native pair fixture")
	}
	legacy := dispatchRegistry(t)
	d, e := recoverFuturesV2OrderDispatch(ctx, legacy, nil)
	if e != nil {
		t.Fatal(e)
	}
	d.lanes = map[string]recoveredFuturesV2Lane{scope.Symbol: {scope: scope}}
	ca, peer, gateway, serverCert, _ := privateHeldTestCertificate(t)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	var applied []standardV2PrivateCloseOutcome
	for _, plan := range plans {
		plan := plan
		if plan.Pins.Scope != scope || verifyStandardV2PairedCloseApproval(plan.Pins, plan.Signed, time.Now().UTC()) != nil {
			t.Fatal("fixture did not independently sign the exact native approved pair")
		}
		lane := standardV2PrivateCloseLane{plan.Pins, func(c context.Context, p standardV2PairedClosePins, v standardV2SignedPairedClose) (standardV2PrivateCloseOutcome, error) {
			// This test-only starter already owns the exact native wallet lease.
			// Every lookup, preparation and execution below checks that lease in
			// real SQL; no test fixture inserts a prepared close proof itself.
			a := standardV2CanonicalPairedClose{w, lease, scope, v, func(c context.Context, s futuresV2Scope) error {
				if s != scope || !lease.Matches(s.Symbol, s.Writer, s.Epoch) {
					return errV2LaneAuthority
				}
				return c.Err()
			}}
			return applyPrivatePairedClose(c, legacy, p, v, a, plan.WantReplay, func() bool { return !plan.WantReplay }, func() error { return wallet.ErrUnknown })
		}}
		server := httptest.NewUnstartedServer(standardV2PrivateHeldCloseHTTP(d, gateway, map[string]standardV2PrivateCloseLane{scope.Symbol: lane}))
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert},
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
		server.StartTLS()
		transport := server.Client().Transport.(*http.Transport).Clone()
		transport.TLSClientConfig = transport.TLSClientConfig.Clone()
		transport.TLSClientConfig.Certificates = []tls.Certificate{peer}
		raw, _ := json.Marshal(plan.Signed)
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+standardV2PrivateHeldClosePath, bytes.NewReader(raw))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Content-Type", "application/json")
		res, e := (&http.Client{Transport: transport, Timeout: 8 * time.Second}).Do(req)
		if e != nil {
			t.Fatal(e)
		}
		body, e := io.ReadAll(io.LimitReader(res.Body, 8192))
		res.Body.Close()
		server.Close()
		transport.CloseIdleConnections()
		if e != nil {
			t.Fatal(e)
		}
		if plan.WantConflict {
			if res.StatusCode != http.StatusConflict {
				t.Fatalf("expected fail-closed native paired close, got %d: %s", res.StatusCode, body)
			}
			continue
		}
		var out standardV2PrivateCloseOutcome
		if res.StatusCode != 200 || standardV2PreflightDecode(body, &out) != nil || out.Replayed != plan.WantReplay ||
			out.ReleaseEpoch != plan.Pins.ReleaseEpoch || out.EffectID != plan.Signed.Approval.Pair.effectID() ||
			out.QtyRaw != plan.Signed.Approval.Pair.QtyRaw || out.TradeID == "" || out.EvidenceID == "" {
			t.Fatalf("native private held close did not return exact committed result: %d %s", res.StatusCode, body)
		}
		applied = append(applied, out)
	}
	out, e := json.Marshal(applied)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(dir, "private-close-effects.json"), out, 0600); e != nil {
		t.Fatal(e)
	}
	t.Log("actual private matcher mTLS held-close path used signed independent pair and dedicated canonical wallet; original immutable trade on replay")
}
