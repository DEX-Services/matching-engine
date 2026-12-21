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
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
)

func TestNativeBI2XHeldCancelUsesDedicatedWallet(t *testing.T) {
	dir := os.Getenv("BITDX_BI2X_HELD_CANCEL_PROBE_DIR")
	if dir == "" {
		t.Skip("explicit isolated native shared-ledger cancellation fixture")
	}
	info, e := os.Lstat(dir)
	if e != nil || (filepath.Dir(dir) != "/tmp" && filepath.Dir(dir) != "/private/tmp") ||
		!strings.HasPrefix(filepath.Base(dir), "bitdx-v2-wallet-interop-") || !info.IsDir() || !walletBookOwned(info, 0700) ||
		string(walletBookPrivateFile(t, dir, "marker")) != "BITDX_BI2X_CANCEL_MATCHER_V1\n" {
		t.Fatal("not the private owned native cancellation fixture")
	}
	var f struct {
		Phase, RecoveryOrigin, CancelOrigin, RecoverySPKI, CancelSPKI string
		Release, Writer, Token, Checkpoint, Approval, SnapshotDigest  string
		Signer                                                        ed25519.PublicKey
		ReleaseEpoch, Generation, Sequence                            int64
		Input                                                         wallet.OwnedCancelRequest
		LoseExecuteReply                                              bool
	}
	local := func(origin string) bool {
		u, e := url.Parse(origin)
		return e == nil && u.Scheme == "https" && u.Hostname() == "127.0.0.1" && u.Port() != "" &&
			u.Path == "" && u.RawPath == "" && u.User == nil && !u.ForceQuery && u.RawQuery == "" && u.Fragment == ""
	}
	if standardV2PreflightDecode(walletBookPrivateFile(t, dir, "inputs.json"), &f) != nil ||
		(f.Phase != "warm" && f.Phase != "cold") || !local(f.RecoveryOrigin) || !local(f.CancelOrigin) ||
		f.Release != "canonical-fixture-release" || f.Writer != "fixture-independent-bi2x-writer" ||
		f.ReleaseEpoch != 11 || f.Generation != 15 || f.Approval != "fixture-independent-checkpoint-issuer" ||
		!f.Input.Valid() || f.Input.Command.Symbol != standardV2BI2XContract || f.Input.Command.UserID != "fixture-bi2x-maker" ||
		f.Input.Command.ExpectedVersion != 2 || f.Input.IntentID != "fixture-independent-bi2x-owner-cancel" ||
		(f.Phase == "warm" && (f.Checkpoint != "fixture-bi2x-postfill-checkpoint" || f.Sequence != 2)) ||
		(f.Phase == "cold" && (f.Checkpoint != "fixture-bi2x-postcancel-checkpoint" || f.Sequence != 3 || f.LoseExecuteReply)) {
		t.Fatal("incorrect native cancel fixture scope")
	}
	cfg := func(prefix, origin, client string) wallet.Config {
		return wallet.Config{Origin: origin, ServerName: "127.0.0.1", WalletURI: "spiffe://fixture.local/settlement-wallet", WriterURI: client,
			Symbol: standardV2BI2XContract, Writer: f.Writer, ServerCAPEM: walletBookPrivateFile(t, dir, prefix+"-ca.pem"),
			WriterCertPEM: walletBookPrivateFile(t, dir, prefix+"-cert.pem"), WriterKeyPEM: walletBookPrivateFile(t, dir, prefix+"-key.pem")}
	}
	r := cfg("recovery", f.RecoveryOrigin, "spiffe://fixture.local/shared-held-bi2x-writer")
	stage, e := newStandardV2BI2XHeldStage(standardV2OperatorBI2XHeld{Version: 1, HostRef: "fixture-bi2x-cancel-host", Release: f.Release,
		Symbol: r.Symbol, Asset: standardV2BI2XQuote, MarkKey: standardV2BI2XRedisKey, MarkSource: standardV2BI2XSource, HeldOnly: true,
		Wallet: standardV2OperatorTLS{Origin: r.Origin, ServerName: r.ServerName, AuthorityURI: r.WalletURI, ClientURI: r.WriterURI,
			AuthorityCAPEM: r.ServerCAPEM, ClientCertPEM: r.WriterCertPEM, ClientKeyPEM: r.WriterKeyPEM},
		ServerSPKI: f.RecoverySPKI, Writer: f.Writer, LeaseToken: f.Token, LeaseSHA256: standardV2PreflightDigest([]byte(f.Token)), WriterGeneration: f.Generation,
		Recovery: wallet.RecoveryExpectation{ReleaseRef: f.Release, ReleaseEpoch: f.ReleaseEpoch, CheckpointRef: f.Checkpoint,
			ApprovalRef: f.Approval, SnapshotSHA256: f.SnapshotDigest, Sequence: f.Sequence, Signer: f.Signer}},
		standardV2OperatorHold{HostRef: "fixture-bi2x-cancel-host", Release: f.Release})
	if e != nil {
		t.Fatal(e)
	}
	defer stage.close()
	holds, _ := matching.NewHeldFuturesContracts(nil)
	legacy := matching.NewRegistryWithHeldFutures(nil, nil, nil, nil, holds.WithBI2XReadOnlyHold())
	defer legacy.StopAll()
	rec, e := stage.prepareForExit(t.Context(), legacy, true)
	if e != nil {
		t.Fatal("dedicated native wallet could not restore accepted exit inventory", e)
	}
	n := len(rec.book.AllOrders())
	if (f.Phase == "warm" && n != 1) || (f.Phase == "cold" && n != 0) || len(rec.snapshot.Positions) != 2 || len(rec.snapshot.Outbox) != 1 {
		rec.book.Stop()
		t.Fatal("fixture signed inventory differs from the partial cancel case")
	}
	if f.Phase == "warm" {
		// An active staged wallet intent correctly makes startup unresolved.
		// Notify the independent fixture owner only AFTER verifying/restoring
		// the native pre-intent checkpoint; never bypass the live check.
		if e := os.WriteFile(filepath.Join(dir, "matcher-recovered"), []byte("BI2X_MATCHER_RECOVERED_V1\n"), 0600); e != nil {
			rec.book.Stop()
			t.Fatal(e)
		}
		approved := filepath.Join(dir, "cancel-approved")
		deadline := time.Now().Add(15 * time.Second)
		for {
			info, e := os.Lstat(approved)
			if e == nil {
				if !info.Mode().IsRegular() || !walletBookOwned(info, 0600) ||
					string(walletBookPrivateFile(t, dir, "cancel-approved")) != "BI2X_CANCEL_APPROVED_V1\n" {
					rec.book.Stop()
					t.Fatal("unexpected independent cancellation approval marker")
				}
				break
			}
			if !os.IsNotExist(e) || time.Now().After(deadline) || t.Context().Err() != nil {
				rec.book.Stop()
				t.Fatal("independent cancellation approval did not arrive", e)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	c, e := wallet.NewBI2XHeldCancelClient(cfg("cancel", f.CancelOrigin, "spiffe://fixture.local/shared-held-bi2x-cancel-writer"), f.CancelSPKI,
		f.Release, f.ReleaseEpoch, f.Generation, f.Token, standardV2PreflightDigest([]byte(f.Token)))
	if e != nil {
		rec.book.Stop()
		t.Fatal(e)
	}
	lane, e := newBI2XHeldCancelLane(t.Context(), legacy, rec, c, time.Now().UTC().Add(time.Minute))
	if e != nil {
		c.Close()
		rec.book.Stop()
		t.Fatal(e)
	}
	defer lane.close()
	issue, _, pool := protectedTestTLSPair(t)
	uri := "spiffe://fixture.local/exit-gateway"
	pc, pk := issue(uri, false)
	clientPair, e := tls.X509KeyPair(pc, pk)
	if e != nil {
		t.Fatal(e)
	}
	sr, sk := issue("spiffe://fixture.local/held-matcher", true)
	srvPair, e := tls.X509KeyPair(sr, sk)
	if e != nil {
		t.Fatal(e)
	}
	h, e := lane.handler(standardV2PrivateGatewayIdentity{URI: uri, PublicKeyDigest: standardV2PreflightDigest(clientPair.Leaf.RawSubjectPublicKeyInfo)})
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewUnstartedServer(h)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, Certificates: []tls.Certificate{srvPair}}
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	trans := client.Transport.(*http.Transport)
	trans.TLSClientConfig.Certificates = []tls.Certificate{clientPair}
	trans.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 ||
			!bytes.Equal(cs.PeerCertificates[0].RawSubjectPublicKeyInfo, srvPair.Leaf.RawSubjectPublicKeyInfo) {
			return errV2LaneAuthority
		}
		return nil
	}
	call := func(path string, in wallet.OwnedCancelRequest, want int) wallet.OwnedCancelResult {
		t.Helper()
		var result wallet.OwnedCancelResult
		b, _ := json.Marshal(in)
		req, e := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+path, bytes.NewReader(b))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Content-Type", "application/json")
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			errText, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
			t.Fatalf("phase %s status %d want %d: %s", f.Phase, res.StatusCode, want, errText)
		}
		if want == 200 && json.NewDecoder(res.Body).Decode(&result) != nil {
			t.Fatal("malformed private matcher receipt")
		}
		return result
	}
	call(standardV2PrivateHeldCancelPath, f.Input, 404)
	wrong := f.Input
	wrong.Command.UserID = "fixture-unapproved-owner"
	payload, _ := json.Marshal([]any{"futures-v2-cancel-v1", wrong.ReleaseRef, wrong.ReleaseEpoch, wrong.Command.Symbol, wrong.Command.UserID,
		wrong.Command.OrderID, wrong.Command.ExpectedVersion, wrong.IntentID, wrong.ConsentDigest})
	wrong.Command.EffectID = "cancel-v2-" + standardV2PreflightDigest(payload)
	body, _ := json.Marshal(wrong.Command)
	wrong.CommandDigest = standardV2PreflightDigest(body)
	call(bi2xPrivateHeldCancelPath, wrong, 409)
	if f.LoseExecuteReply {
		call(bi2xPrivateHeldCancelPath, f.Input, 503)
		if len(rec.book.AllOrders()) != 1 {
			t.Fatal("unconfirmed execute removed the partial order before canonical replay")
		}
	}
	out := call(bi2xPrivateHeldCancelPath, f.Input, 200)
	again := call(bi2xPrivateHeldCancelPath, f.Input, 200)
	if out.Receipt.Replayed != (f.Phase == "cold" || f.LoseExecuteReply) || !again.Receipt.Replayed || !sameV2CancelReceipt(out, again) ||
		len(rec.book.AllOrders()) != 0 || out.FilledAfterRaw != 100_000_000 || out.ReleasedRaw != 20_000_000 ||
		out.PositionHoldBeforeRaw != 20_000_000 || out.PositionHoldAfterRaw != 20_000_000 ||
		out.WalletTotalBeforeRaw != out.WalletTotalAfterRaw {
		t.Fatal("BI2X cancellation duplicated or changed a settled leg or position")
	}
	again.Receipt.Replayed = false
	data, _ := json.Marshal(again)
	if e = os.WriteFile(filepath.Join(dir, "matcher-cancel-receipt.json"), data, 0600); e != nil {
		t.Fatal(e)
	}
	t.Logf("%s dedicated BI2X matcher mTLS wallet cancellation exact receipt; 20 remaining refunded, 20 position collateral retained, replay no second refund", f.Phase)
}
