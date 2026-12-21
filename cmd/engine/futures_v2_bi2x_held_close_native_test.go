//go:build darwin || linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
)

func TestNativeBI2XHeldCloseUsesDedicatedWallet(t *testing.T) {
	dir := os.Getenv("BITDX_BI2X_HELD_CLOSE_PROBE_DIR")
	if dir == "" {
		t.Skip("explicit isolated native paired close fixture")
	}
	info, e := os.Lstat(dir)
	if e != nil || (filepath.Dir(dir) != "/tmp" && filepath.Dir(dir) != "/private/tmp") ||
		!strings.HasPrefix(filepath.Base(dir), "bitdx-v2-wallet-interop-") || !info.IsDir() || !walletBookOwned(info, 0700) ||
		string(walletBookPrivateFile(t, dir, "marker")) != "BITDX_BI2X_CLOSE_MATCHER_V1\n" {
		t.Fatal("not the native BI2X shared-wallet phase")
	}
	var f struct {
		Phase, RecoveryOrigin, CloseOrigin, RecoverySPKI, CloseSPKI  string
		Release, Writer, Token, Checkpoint, Approval, SnapshotDigest string
		Signer, PairSigner                                           ed25519.PublicKey
		ReleaseEpoch, Generation, Sequence                           int64
		SignedPair                                                   standardV2SignedPairedClose
	}
	isLocal := func(origin string) bool {
		u, e := url.Parse(origin)
		return e == nil && u.Scheme == "https" && u.Hostname() == "127.0.0.1" && u.Port() != "" &&
			u.Path == "" && u.RawPath == "" && u.User == nil && !u.ForceQuery && u.RawQuery == "" && u.Fragment == ""
	}
	if standardV2PreflightDecode(walletBookPrivateFile(t, dir, "inputs.json"), &f) != nil ||
		(f.Phase != "warm" && f.Phase != "cold" && f.Phase != "underfunded") || !isLocal(f.CloseOrigin) ||
		f.Release != "canonical-fixture-release" || f.Writer != "fixture-independent-bi2x-writer" || f.ReleaseEpoch != 11 || f.Generation != 15 ||
		(f.Phase != "cold" && (!isLocal(f.RecoveryOrigin) || f.Approval != "fixture-independent-checkpoint-issuer" ||
			f.PairSigner.Equal(f.Signer))) ||
		(f.Phase == "warm" && (f.Checkpoint != "fixture-bi2x-preclose-checkpoint" || f.Sequence != 4)) ||
		(f.Phase == "cold" && f.Checkpoint != "fixture-bi2x-preclose-checkpoint") ||
		(f.Phase == "underfunded" && (f.Checkpoint != "fixture-bi2x-postclose-checkpoint" || f.Sequence != 5)) {
		t.Fatal("unexpected paired close native fixture scope")
	}
	p := f.SignedPair.Approval.Pair
	if p.Scope.Symbol != standardV2BI2XContract || p.Scope.Release != f.Release || p.Scope.Writer != f.Writer || p.Scope.Epoch != f.Generation ||
		p.Scope.Checkpoint != f.Checkpoint || p.QtyRaw != 100_000_000 || p.Long.LimitRaw != 11_000_000_000 || !p.LongMaker ||
		f.SignedPair.Approval.FeePolicyRef != "fixture-bi2x-independently-zero-closing-fee" ||
		(f.Phase == "underfunded" && f.SignedPair.Approval.ApprovalRef != "fixture-bi2x-underfunded-dual-approval") ||
		(f.Phase != "underfunded" && f.SignedPair.Approval.ApprovalRef != "fixture-bi2x-funded-dual-approval") {
		t.Fatal("pair has unsupported exact release or economics")
	}
	cfg := func(prefix, origin, writer string) wallet.Config {
		return wallet.Config{Origin: origin, ServerName: "127.0.0.1", WalletURI: "spiffe://fixture.local/settlement-wallet", WriterURI: writer,
			Symbol: standardV2BI2XContract, Writer: f.Writer, ServerCAPEM: walletBookPrivateFile(t, dir, prefix+"-ca.pem"),
			WriterCertPEM: walletBookPrivateFile(t, dir, prefix+"-cert.pem"), WriterKeyPEM: walletBookPrivateFile(t, dir, prefix+"-key.pem")}
	}
	holds, _ := matching.NewHeldFuturesContracts(nil)
	legacy := matching.NewRegistryWithHeldFutures(nil, nil, nil, nil, holds.WithBI2XReadOnlyHold())
	defer legacy.StopAll()
	var mirror *standardV2BI2XHeldRecovered
	if f.Phase != "cold" {
		r := cfg("recovery", f.RecoveryOrigin, "spiffe://fixture.local/shared-held-bi2x-writer")
		stage, e := newStandardV2BI2XHeldStage(standardV2OperatorBI2XHeld{Version: 1, HostRef: "fixture-bi2x-close-host", Release: f.Release,
			Symbol: r.Symbol, Asset: standardV2BI2XQuote, MarkKey: standardV2BI2XRedisKey, MarkSource: standardV2BI2XSource, HeldOnly: true,
			Wallet: standardV2OperatorTLS{Origin: r.Origin, ServerName: r.ServerName, AuthorityURI: r.WalletURI, ClientURI: r.WriterURI,
				AuthorityCAPEM: r.ServerCAPEM, ClientCertPEM: r.WriterCertPEM, ClientKeyPEM: r.WriterKeyPEM},
			ServerSPKI: f.RecoverySPKI, Writer: f.Writer, LeaseToken: f.Token, LeaseSHA256: standardV2PreflightDigest([]byte(f.Token)), WriterGeneration: f.Generation,
			Recovery: wallet.RecoveryExpectation{ReleaseRef: f.Release, ReleaseEpoch: f.ReleaseEpoch, CheckpointRef: f.Checkpoint,
				ApprovalRef: f.Approval, SnapshotSHA256: f.SnapshotDigest, Sequence: f.Sequence, Signer: f.Signer}},
			standardV2OperatorHold{HostRef: "fixture-bi2x-close-host", Release: f.Release})
		if e != nil {
			t.Fatal(e)
		}
		defer stage.close()
		mirror, e = stage.prepareForClose(t.Context(), legacy)
		if e != nil {
			t.Fatal("canonical signed full-lot inventory unavailable", e)
		}
		if len(mirror.book.AllOrders()) != 0 {
			mirror.book.Stop()
			t.Fatal("resting orders deny a paired close")
		}
	}
	c, e := wallet.NewBI2XHeldCloseClient(cfg("close", f.CloseOrigin, "spiffe://fixture.local/shared-held-bi2x-close-writer"),
		f.CloseSPKI, f.Release, f.ReleaseEpoch, f.Generation, f.Token, standardV2PreflightDigest([]byte(f.Token)))
	if e != nil {
		if mirror != nil {
			mirror.book.Stop()
		}
		t.Fatal(e)
	}
	pins := standardV2PairedClosePins{Scope: p.Scope, ReleaseEpoch: f.ReleaseEpoch, ApprovalRef: f.SignedPair.Approval.ApprovalRef,
		FeePolicyRef: f.SignedPair.Approval.FeePolicyRef, Key: f.PairSigner}
	lane, e := newBI2XHeldCloseLane(legacy, mirror, c, pins, f.Phase == "cold")
	if e != nil {
		c.Close()
		if mirror != nil {
			mirror.book.Stop()
		}
		t.Fatal(e)
	}
	defer lane.close()
	issue, _, pool := protectedTestTLSPair(t)
	const peer = "spiffe://fixture.local/canonical-close-gateway"
	cr, ck := issue(peer, false)
	clientPair, e := tls.X509KeyPair(cr, ck)
	if e != nil {
		t.Fatal(e)
	}
	sr, sk := issue("spiffe://fixture.local/held-close-matcher", true)
	serverPair, e := tls.X509KeyPair(sr, sk)
	if e != nil {
		t.Fatal(e)
	}
	h, e := lane.handler(standardV2PrivateGatewayIdentity{URI: peer, PublicKeyDigest: standardV2PreflightDigest(clientPair.Leaf.RawSubjectPublicKeyInfo)})
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewUnstartedServer(h)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, Certificates: []tls.Certificate{serverPair}}
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	trans := client.Transport.(*http.Transport)
	trans.TLSClientConfig.Certificates = []tls.Certificate{clientPair}
	trans.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 ||
			!bytes.Equal(cs.PeerCertificates[0].RawSubjectPublicKeyInfo, serverPair.Leaf.RawSubjectPublicKeyInfo) {
			return errV2LaneAuthority
		}
		return nil
	}
	call := func(path string, value standardV2SignedPairedClose, want int) standardV2PrivateCloseOutcome {
		t.Helper()
		var out standardV2PrivateCloseOutcome
		b, _ := json.Marshal(value)
		q, e := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+path, bytes.NewReader(b))
		if e != nil {
			t.Fatal(e)
		}
		q.Header.Set("Content-Type", "application/json")
		r, e := client.Do(q)
		if e != nil {
			t.Fatal(e)
		}
		defer r.Body.Close()
		if r.StatusCode != want {
			raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
			t.Fatalf("phase %s status %d want %d: %s", f.Phase, r.StatusCode, want, raw)
		}
		if want == 200 && json.NewDecoder(r.Body).Decode(&out) != nil {
			t.Fatal("invalid exact close outcome")
		}
		return out
	}
	call(standardV2PrivateHeldClosePath, f.SignedPair, 404)
	for _, mutate := range []func(*standardV2PairedCloseApproval){
		func(a *standardV2PairedCloseApproval) { a.Pair.QtyRaw-- },
		func(a *standardV2PairedCloseApproval) { a.MakerClosingFee = 1 },
		func(a *standardV2PairedCloseApproval) { a.OrderType = "MARKET" },
		func(a *standardV2PairedCloseApproval) { a.MarginMode = "CROSS" },
		func(a *standardV2PairedCloseApproval) { a.Pair.Scope.Symbol = "BTC-BI2XUSD" },
	} {
		bad := f.SignedPair
		mutate(&bad.Approval)
		call(bi2xPrivateHeldClosePath, bad, 409)
	}
	if f.Phase == "underfunded" {
		call(bi2xPrivateHeldClosePath, f.SignedPair, 409)
		call(bi2xPrivateHeldClosePath, f.SignedPair, 409) // prepared but uncommitted cannot rematch
		t.Log("canonical same-contract BI2X funding insufficient; actual native matcher produced no committed close")
		return
	}
	closed := call(bi2xPrivateHeldClosePath, f.SignedPair, 200)
	replay := call(bi2xPrivateHeldClosePath, f.SignedPair, 200)
	firstReplayed, afterReplayed := closed.Replayed, replay.Replayed
	closed.Replayed, replay.Replayed = false, false
	if firstReplayed != (f.Phase == "cold") || !afterReplayed || closed != replay || closed.PriceRaw != 11_000_000_000 || closed.QtyRaw != 100_000_000 ||
		!strings.HasPrefix(closed.EvidenceID, "approved-close-") || closed.ExecutedAt == "" {
		t.Fatal("cold step rematched or changed original signed close")
	}
	raw, _ := json.Marshal(closed)
	if e = os.WriteFile(filepath.Join(dir, "matcher-close-proof.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	t.Logf("%s exact full-lot isolated BI2X close crosses privately, 110 execution and immutable canonical receipt; no public publish route", f.Phase)
}
