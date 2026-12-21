package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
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

type nativeBI2XAtomicRestingProbe struct {
	Phase, Origin, ServerURI, ServerSPKI, Writer, LeaseToken   string
	RecoverySignerDigest, MarkSignerDigest, IntentSignerDigest string
	PlacementSigner, Body                                      []byte
	LoseWarmReply                                              bool
	RecoveredCheckpoint                                        string
	RecoveredSigner, RecoveredSnapshot, RecoveredManifest      []byte
	RecoveredSignature                                         []byte
	RecoveredSequence                                          int64
}

func TestNativeBI2XAtomicPlacementWalletInterop(t *testing.T) {
	dir := os.Getenv("BITDX_BI2X_ATOMIC_PLACE_PROBE_DIR")
	if dir == "" {
		t.Skip("isolated native PostgreSQL/mTLS fixture only")
	}
	info, err := os.Lstat(dir)
	actual, linkErr := filepath.EvalSymlinks(dir)
	if err != nil || !info.IsDir() || !walletBookOwned(info, 0700) || linkErr != nil || actual != dir ||
		filepath.Dir(dir) != "/tmp" || !strings.HasPrefix(filepath.Base(dir), "bitdx-bi2x-shared-native-") {
		t.Fatal("refused unrelated probe path")
	}
	if string(walletBookPrivateFile(t, dir, "bi2x-atomic-place-probe.marker")) != "BITDX_BI2X_ATOMIC_PLACE_MATCHER_V1\n" {
		t.Fatal("refused unrelated fixture marker")
	}
	var f nativeBI2XAtomicRestingProbe
	var in wallet.BI2XHeldAtomicRestingRequest
	if standardV2PreflightDecode(walletBookPrivateFile(t, dir, "bi2x-atomic-place-probe.json"), &f) != nil ||
		(f.Phase != "warm" && f.Phase != "cold" && f.Phase != "recovered") ||
		standardV2PreflightDecode(f.Body, &in) != nil || len(f.PlacementSigner) != ed25519.PublicKeySize {
		t.Fatal("bad disposable atomic fixture metadata")
	}
	body, _ := json.Marshal(in)
	u, err := url.Parse(f.Origin)
	if !bytes.Equal(body, f.Body) || err != nil || u.Hostname() != "127.0.0.1" ||
		!strings.HasPrefix(f.ServerURI, "spiffe://fixture.local/") {
		t.Fatal("fixture placement is not exact or purely loopback")
	}
	ca := walletBookPrivateFile(t, dir, "atomic-place-ca.pem")
	cert := walletBookPrivateFile(t, dir, "atomic-place-client.pem")
	key := walletBookPrivateFile(t, dir, "atomic-place-client.key")
	pair, e := tls.X509KeyPair(cert, key)
	if e != nil || pair.Leaf == nil || len(pair.Leaf.URIs) != 1 ||
		!strings.HasPrefix(pair.Leaf.URIs[0].String(), "spiffe://fixture.local/") {
		t.Fatal("fixture placement client was not independently scoped")
	}
	pin := wallet.BI2XHeldAtomicPlacementPins{PlacementSigner: ed25519.PublicKey(f.PlacementSigner),
		PlacementSignerSHA: standardV2PreflightDigest(f.PlacementSigner), RecoverySignerSHA: f.RecoverySignerDigest,
		MarkSignerSHA: f.MarkSignerDigest, IntentSignerSHA: f.IntentSignerDigest}
	c, e := wallet.NewBI2XHeldAtomicRestingClient(wallet.Config{Origin: f.Origin, ServerName: "127.0.0.1",
		WalletURI: f.ServerURI, WriterURI: pair.Leaf.URIs[0].String(), Symbol: standardV2BI2XContract, Writer: f.Writer,
		ServerCAPEM: ca, WriterCertPEM: cert, WriterKeyPEM: key}, f.ServerSPKI, in.Request.ReleaseRef, in.Request.ReleaseEpoch,
		in.Request.WriterGeneration, f.LeaseToken, standardV2PreflightDigest([]byte(f.LeaseToken)), pin)
	if e != nil || !c.ValidExact(in) {
		t.Fatal("exact private atomic transport configuration refused")
	}
	defer c.Close()
	hold, err := matching.NewHeldFuturesContracts(nil)
	if err != nil {
		t.Fatal(err)
	}
	r := matching.NewRegistryWithHeldFutures(nil, nil, nil, nil, hold.WithBI2XReadOnlyHold())
	t.Cleanup(r.StopAll)
	ctx, stop := context.WithTimeout(t.Context(), 9*time.Second)
	defer stop()
	var got wallet.BI2XHeldOpeningEvidence
	switch f.Phase {
	case "warm":
		// Native fixture owner established the exact signed preconditions and
		// supplies the envelope. This hook does not claim to have read live Redis.
		a := &bi2xHeldAtomicRestingAttempt{reg: r, client: c, original: in, expires: time.UnixMilli(in.Authority.ExpiresMillis)}
		got, e = a.placeOnce(ctx)
		if f.LoseWarmReply {
			if !errors.Is(e, wallet.ErrUnknown) || got != (wallet.BI2XHeldOpeningEvidence{}) {
				t.Fatal("lost reply must be an unknown outcome, never Book evidence")
			}
			if a.sent == false {
				t.Fatal("lost reply did not pass the one-shot matcher boundary")
			}
			got, e = nativeBI2XAtomicExpiredReplay(t, ctx, r, c, in)
			t.Log("NATIVE_BI2X_ATOMIC_FIRST_REPLY_LOSS_RECONCILED")
		} else if !a.sent {
			t.Fatal("no exact warm place attempted")
		}
	case "cold", "recovered":
		got, e = nativeBI2XAtomicExpiredReplay(t, ctx, r, c, in)
	}
	if e != nil || !c.ExactCommitted(in, got) {
		t.Fatal("exact original native wallet placement unproved", e)
	}
	if f.Phase == "recovered" {
		proveNativeBI2XAtomicFreshRestingView(t, ctx, r, c, in, got, f)
	}
	canonical, _ := json.Marshal(got)
	dst := filepath.Join(dir, "bi2x-atomic-place-result.json")
	file, e := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(e, os.ErrExist) {
		if !bytes.Equal(walletBookPrivateFile(t, dir, "bi2x-atomic-place-result.json"), canonical) {
			t.Fatal("exact old durable result changed across invocation")
		}
	} else if e != nil {
		t.Fatal("cannot preserve disposable exact placement result")
	} else {
		_, e = file.Write(canonical)
		if e != nil || file.Close() != nil {
			t.Fatal("cannot preserve disposable exact placement result")
		}
	}
	t.Logf("NATIVE_BI2X_ATOMIC_MATCHER_WALLET_%s_PROOF_OK", strings.ToUpper(f.Phase))
}

func nativeBI2XAtomicExpiredReplay(t *testing.T, ctx context.Context, r *matching.Registry,
	c *wallet.BI2XHeldAtomicRestingClient, in wallet.BI2XHeldAtomicRestingRequest) (wallet.BI2XHeldOpeningEvidence, error) {
	t.Helper()
	timer := time.NewTimer(time.Until(time.UnixMilli(in.Authority.ExpiresMillis).Add(20 * time.Millisecond)))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return wallet.BI2XHeldOpeningEvidence{}, ctx.Err()
	case <-timer.C:
		return replayBI2XHeldAtomicRestingOriginal(ctx, r, c, in)
	}
}

func proveNativeBI2XAtomicFreshRestingView(t *testing.T, ctx context.Context, r *matching.Registry,
	c *wallet.BI2XHeldAtomicRestingClient, in wallet.BI2XHeldAtomicRestingRequest, result wallet.BI2XHeldOpeningEvidence, f nativeBI2XAtomicRestingProbe) {
	t.Helper()
	var m struct {
		ReleaseRef     string `json:"releaseRef"`
		ReleaseEpoch   int64  `json:"releaseEpoch"`
		ApprovalRef    string `json:"approvalRef"`
		CheckpointRef  string `json:"checkpointRef"`
		Sequence       int64  `json:"sequence"`
		SnapshotSHA256 string `json:"snapshotSha256"`
	}
	if f.RecoveredSequence <= in.Request.CheckpointSequence || len(f.RecoveredSigner) != ed25519.PublicKeySize ||
		standardV2PreflightDigest(f.RecoveredSigner) != f.RecoverySignerDigest ||
		json.Unmarshal(f.RecoveredManifest, &m) != nil || m.Sequence != f.RecoveredSequence ||
		m.CheckpointRef != f.RecoveredCheckpoint || len(f.RecoveredSnapshot) == 0 || len(f.RecoveredSignature) != ed25519.SignatureSize {
		t.Fatal("fresh exact native recovery checkpoint not furnished")
	}
	// The wallet fixture supplies actual signed bytes from its new native
	// PostgreSQL checkpoint. This test-only loopback TLS relay is not the
	// live/prod/native recovery listener and cannot modify signed contents.
	issue, ca, pool := protectedTestTLSPair(t)
	serverURI, readerURI := "spiffe://fixture.local/atomic-order-recovery-relay", "spiffe://fixture.local/atomic-recovery-reader"
	serverPEM, keyPEM := issue(serverURI, true)
	cert, e := tls.X509KeyPair(serverPEM, keyPEM)
	if e != nil {
		t.Fatal(e)
	}
	readerCert, readerKey := issue(readerURI, false)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path != wallet.BI2XHeldRecoveryPath || q.TLS == nil || len(q.TLS.VerifiedChains) == 0 ||
			q.TLS.PeerCertificates[0].URIs[0].String() != readerURI || q.Method != "POST" {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"sequence": f.RecoveredSequence, "snapshot": f.RecoveredSnapshot,
			"manifest": f.RecoveredManifest, "signature": f.RecoveredSignature})
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	cfg := wallet.Config{Origin: srv.URL, ServerName: "127.0.0.1", WalletURI: serverURI, WriterURI: readerURI,
		Symbol: standardV2BI2XContract, Writer: f.Writer, ServerCAPEM: ca, WriterCertPEM: readerCert, WriterKeyPEM: readerKey}
	expect := wallet.RecoveryExpectation{ReleaseRef: m.ReleaseRef, ReleaseEpoch: m.ReleaseEpoch, ApprovalRef: m.ApprovalRef,
		CheckpointRef: m.CheckpointRef, Sequence: m.Sequence, SnapshotSHA256: m.SnapshotSHA256, Signer: f.RecoveredSigner}
	reader, e := wallet.NewBI2XHeldRecoveryClient(cfg, standardV2PreflightDigest(cert.Leaf.RawSubjectPublicKeyInfo), in.Request.WriterGeneration,
		f.LeaseToken, standardV2PreflightDigest([]byte(f.LeaseToken)), expect)
	if e != nil {
		t.Fatal("fresh native retained snapshot cannot be verified through recovery")
	}
	defer reader.Close()
	fresh := &standardV2BI2XHeldStage{w: reader, scope: futuresV2Scope{Symbol: in.Request.Symbol, Release: in.Request.ReleaseRef,
		Writer: f.Writer, Checkpoint: f.RecoveredCheckpoint, Epoch: in.Request.WriterGeneration}, releaseEpoch: in.Request.ReleaseEpoch,
		writerURI: readerURI, recoverySignerDigest: f.RecoverySignerDigest}
	view, e := restoreBI2XHeldAtomicRestingView(ctx, r, fresh, c, in, result)
	if e != nil {
		t.Fatal("durable placement did not project from exact new native signature", e)
	}
	defer view.close()
	order, yes := view.mirror.book.OrderByID(in.Request.OrderID)
	nativeCreated := int64(0)
	for _, order := range view.mirror.snapshot.Orders {
		if order.ID == in.Request.OrderID {
			nativeCreated = order.CreatedNS
		}
	}
	if !yes || order == nil || nativeCreated <= 0 || order.CreatedAt.UnixNano() != nativeCreated || !order.Filled.IsZero() {
		t.Fatal("recovered mirror did not preserve original signed order time and zero fill")
	}
	t.Log("NATIVE_BI2X_ATOMIC_MATCHER_SIGNED_NEW_BOOK_PROJECTION_OK")
}
