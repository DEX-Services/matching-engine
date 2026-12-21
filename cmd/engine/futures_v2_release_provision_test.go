//go:build darwin || linux

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/futuresv2scope"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/dex/matching-engine/internal/statestore"
)

func stageTestKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	p, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return p, k
}

func protectedTestTLSPair(t *testing.T) (func(string, bool) ([]byte, []byte), []byte, *x509.CertPool) {
	t.Helper()
	pub, key := stageTestKey(t)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, e := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	root, e := x509.ParseCertificate(raw)
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	n := int64(1)
	return func(uri string, server bool) ([]byte, []byte) {
		t.Helper()
		n++
		p, k := stageTestKey(t)
		u, e := url.Parse(uri)
		if e != nil {
			t.Fatal(e)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(n), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, URIs: []*url.URL{u}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if server {
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			leaf.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
		}
		cr, e := x509.CreateCertificate(rand.Reader, leaf, root, p, key)
		if e != nil {
			t.Fatal(e)
		}
		pk, e := x509.MarshalPKCS8PrivateKey(k)
		if e != nil {
			t.Fatal(e)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cr}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
	}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), pool
}

func writeStageFile(t *testing.T, d, name string, value any, mode os.FileMode) []byte {
	t.Helper()
	b, e := json.Marshal(value)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(d, name), b, mode); e != nil {
		t.Fatal(e)
	}
	return b
}

func TestProtectedV2ProvisionFailsClosedOrPreservesDisabled(t *testing.T) {
	const symbol = "BTC-BI2XUSD"
	owner := uint32(os.Getuid())
	now := time.Now().UTC()
	missing := filepath.Join(t.TempDir(), "missing")
	off, e := loadProtectedV2Provision(missing, owner, now)
	if e != nil || off == nil || off.provider != nil {
		t.Fatal("legacy default not preserved", e)
	}

	h := standardV2OperatorHold{Version: 1, HostRef: "test-matcher-host", Release: "test-staged", Symbols: []string{symbol}}
	d := t.TempDir()
	if _, e = loadProtectedV2Provision(d, owner, now); !errors.Is(e, errV2OperatorProvision) {
		t.Fatal("existing directory lost anchor without refusing", e)
	}
	writeStageFile(t, d, standardV2OperatorAnchor, h, 0600)
	p, e := loadProtectedV2Provision(d, owner, now)
	if e != nil || p.provider != nil {
		t.Fatal("explicit hold-only tried to stage", e)
	}
	reg := matching.NewRegistryWithHeldFutures(nil, nil, nil, nil, p.hold)
	defer reg.StopAll()
	if _, e = reg.GetOrCreate(symbol, models.Futures); !errors.Is(e, matching.ErrFuturesBookHeld) {
		t.Fatal("explicit hold reopened V1", e)
	}
	if x, e := p.prepare(t.Context(), reg, now); x != nil || e != nil {
		t.Fatal("hold-only prepared a runtime", e)
	}

	h.CandidateSHA256 = strings.Repeat("a", 64)
	writeStageFile(t, d, standardV2OperatorAnchor, h, 0600)
	if _, e = loadProtectedV2Provision(d, owner, now); !errors.Is(e, errV2OperatorProvision) {
		t.Fatal("pinned missing candidate fell back to V1", e)
	}
	writeStageFile(t, d, standardV2OperatorManifest, struct{ Version int }{1}, 0600)
	if _, e = loadProtectedV2Provision(d, owner, now); !errors.Is(e, errV2OperatorProvision) {
		t.Fatal("changed protected manifest accepted", e)
	}
	link := filepath.Join(t.TempDir(), "linked")
	if e = os.Symlink(d, link); e != nil {
		t.Fatal(e)
	}
	if _, e = loadProtectedV2Provision(link, owner, now); !errors.Is(e, errV2OperatorProvision) {
		t.Fatal("symlink root accepted", e)
	}
	if e = os.Remove(filepath.Join(d, standardV2OperatorAnchor)); e != nil {
		t.Fatal(e)
	}
	foreign := t.TempDir()
	writeStageFile(t, foreign, standardV2OperatorAnchor, h, 0600)
	if e = os.Symlink(filepath.Join(foreign, standardV2OperatorAnchor), filepath.Join(d, standardV2OperatorAnchor)); e != nil {
		t.Fatal(e)
	}
	if _, e = loadProtectedV2Provision(d, owner, now); !errors.Is(e, errV2OperatorProvision) {
		t.Fatal("symlink trust root accepted", e)
	}
}

func TestStandardMainProtectedProviderCallsRealTLSAndRefusesMissingIndependentAuthority(t *testing.T) {
	const symbol = "BTC-BI2XUSD"
	const realm = "spiffe://synthetic-admitted.example.org/"
	reg, c, _, now := startupFixture(t, []string{symbol})
	state := c.Contracts[0].Chain[len(c.Contracts[0].Chain)-1].State
	var mp standardV2PreflightPins
	if standardV2PreflightDecode(c.Contracts[0].ManifestJSON, &mp) != nil {
		t.Fatal("bad synthetic channel")
	}
	cash, e := verifyStandardV2CustodyExport(c.Contracts[0].CustodyJSON, mp, state)
	if e != nil {
		t.Fatal(e)
	}
	s := futuresV2Scope{Symbol: symbol, Release: c.Release, Writer: state.WriterID, Checkpoint: state.WalletCheckpoint, Epoch: state.WriterGeneration}
	gen, ca, roots := protectedTestTLSPair(t)
	writer, writerKey := gen(realm+"matcher-writer", false)
	srvPEM, srvKey := gen(realm+"wallet", true)
	pair, e := tls.X509KeyPair(srvPEM, srvKey)
	if e != nil {
		t.Fatal(e)
	}
	wpk, wsig := stageTestKey(t)
	dpk, dsig := stageTestKey(t)
	vpk, _ := stageTestKey(t)
	rpk, _ := stageTestKey(t)
	cpk, _ := stageTestKey(t)
	tgt := wallet.SecureKafkaTarget{Bootstrap: "broker.admitted.example.org:9093", Brokers: []string{"broker.admitted.example.org:9093"},
		ClusterID: strings.Repeat("Q", 22), Topic: "bitdx-v2-execution-btc", Destination: "exact-recipient", MinInSync: 1,
		Stream: wallet.PublicationStream{Symbol: symbol, ReleaseRef: c.Release, ReleaseEpoch: 11}}
	pin := standardV2RuntimePins{KafkaRoutingDigest: standardV2KafkaRoutingDigest(tgt), ReleaseEpoch: 11, Symbol: symbol, Release: c.Release, AuthorityRef: cash.WalletAuthorityRef,
		DeliveryRef: "independent-receiver", ClusterID: tgt.ClusterID, Topic: tgt.Topic, Recipient: tgt.Destination, ProducerRef: "journal-publisher", VerifierRef: "exact-verifier",
		VerifierKey: vpk, AuthorityKey: wpk, DeliveryKey: dpk}
	var challenges, recoveries atomic.Int32
	var bad atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates[0].URIs) != 1 ||
			r.TLS.PeerCertificates[0].URIs[0].String() != realm+"matcher-writer" ||
			r.Header.Get(wallet.WriterOwnerHeader) != s.Writer || r.Header.Get(wallet.WriterEpochHeader) != strconv.FormatInt(s.Epoch, 10) ||
			r.Header.Get(wallet.WriterTokenHeader) != standardStartupLease {
			t.Error("unsigned/mis-scoped wallet transport")
			http.Error(w, "denied", 403)
			return
		}
		switch r.URL.Path {
		case wallet.RuntimeEvidencePath:
			challenges.Add(1)
			var req struct {
				Symbol, Nonce string
				Request       standardV2ProviderRequest
			}
			if json.NewDecoder(r.Body).Decode(&req) != nil || req.Request.Scope != s || req.Symbol != symbol || !validStandardV2Digest(req.Nonce) {
				t.Error("runtime challenge not independently scoped")
				http.Error(w, "denied", 403)
				return
			}
			a := standardV2RuntimeAttestation{KafkaRoutingDigest: pin.KafkaRoutingDigest, Version: 1, ExpiresUnix: time.Now().UTC().Add(20 * time.Second).Unix(),
				ReleaseEpoch: 11, Nonce: req.Nonce, Request: req.Request, AuthorityRef: pin.AuthorityRef, DeliveryRef: pin.DeliveryRef, ClusterID: pin.ClusterID,
				Topic: pin.Topic, Recipient: pin.Recipient, ProducerRef: pin.ProducerRef, VerifierRef: pin.VerifierRef, VerifierKeyDigest: standardV2PreflightDigest(vpk),
				Admission: true, Cancel: true, FundedExit: true, Recovery: true, HoldReconciled: true, DurableReceipt: true}
			if bad.Load() {
				a.Nonce = strings.Repeat("1", 64)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(standardV2SignedRuntime{a, ed25519.Sign(wsig, standardV2RuntimeAttestationBytes("wallet", a)),
				ed25519.Sign(dsig, standardV2RuntimeAttestationBytes("delivery", a))})
		case wallet.RecoveryPath:
			recoveries.Add(1)
			// A valid runtime statement alone is not recovery: the routed
			// scope still needs its independently sealed current checkpoint.
			http.Error(w, "missing snapshot", 503)
		default:
			t.Error("runtime startup attempted wallet write or another route")
			http.Error(w, "denied", 403)
		}
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, Certificates: []tls.Certificate{pair}}
	server.StartTLS()
	defer server.Close()
	pubCert, pubPrivate := gen(realm+"journal-publisher", false)
	serverPriv, privateKey := gen(realm+"matcher-held", true)
	consent := standardV2PairedClosePins{Scope: s, ReleaseEpoch: 11, ApprovalRef: mp.DryRun.ApprovalRef, FeePolicyRef: "approved-zero-fee", Key: cpk}
	proof := wallet.RecoveryExpectation{ReleaseRef: c.Release, ReleaseEpoch: 11, CheckpointRef: s.Checkpoint, ApprovalRef: mp.DryRun.ApprovalRef,
		SnapshotSHA256: strings.Repeat("d", 64), Sequence: 1, Signer: rpk}
	lane := standardV2OperatorLane{Recovery: proof, Pins: pin, Wallet: standardV2OperatorTLS{server.URL, "127.0.0.1", realm + "wallet", realm + "matcher-writer", ca, writer, writerKey},
		Journal:  standardV2OperatorTLS{"https://127.0.0.1:55443", "127.0.0.1", realm + "journal", realm + "journal-publisher", ca, pubCert, pubPrivate},
		Observer: standardV2OperatorTLS{"https://127.0.0.1:55444", "127.0.0.1", realm + "receipt-observer", realm + "journal-publisher", ca, pubCert, pubPrivate},
		Writer:   s.Writer, WriterGeneration: s.Epoch, WriterLease: standardStartupLease, PublisherEpoch: 4, PublisherLease: "canonical-opaque-publisher-grant-test-only",
		Kafka: tgt, KafkaAuth: standardV2OperatorKafkaAuth{ServerCAPEM: ca, ClientCertPEM: pubCert, ClientKeyPEM: pubPrivate}, ClosePins: consent}
	wire := standardV2OperatorCandidate{Version: 1, Candidate: c, Listener: standardV2OperatorListener{Address: "127.0.0.1:55445", ServerURI: realm + "matcher-held",
		ServerCertPEM: serverPriv, ServerKeyPEM: privateKey, ClientCAPEM: ca,
		Gateway:      standardV2PrivateGatewayIdentity{realm + "gateway", strings.Repeat("b", 64)},
		CloseGateway: standardV2PrivateGatewayIdentity{realm + "close-gateway", strings.Repeat("c", 64)}},
		Lanes: []standardV2OperatorLane{lane}}
	for _, replayed := range []bool{true, false} {
		bad.Store(replayed)
		dir := t.TempDir()
		m := writeStageFile(t, dir, standardV2OperatorManifest, wire, 0600)
		writeStageFile(t, dir, standardV2OperatorAnchor, standardV2OperatorHold{Version: 1, HostRef: c.HostRef, Release: c.Release,
			Symbols: []string{symbol}, CandidateSHA256: standardV2PreflightDigest(m)}, 0600)
		cfg, e := loadProtectedV2Provision(dir, uint32(os.Getuid()), now)
		if e != nil || cfg.provider == nil {
			t.Fatal("protected normal constructor did not use real typed transports", e)
		}
		if x, e := cfg.prepare(t.Context(), reg, now); e == nil || x != nil {
			t.Fatal("incomplete independent evidence prepared private listener", e)
		}
		cfg.close()
	}
	if challenges.Load() != 2 || recoveries.Load() != 1 {
		t.Fatal("runtime challenge did not independently gate native signed recovery", challenges.Load(), recoveries.Load())
	}
	if _, e = reg.GetOrCreate(symbol, models.Futures); !errors.Is(e, matching.ErrFuturesBookHeld) {
		t.Fatal("when private recovery failed V1 opened", e)
	}
}

func TestAllFuturesStagingRecoveryCoverageNoBI2XUSDTSubstitution(t *testing.T) {
	var eligible []string
	for _, m := range currentMarkets {
		if m.market == models.Futures && futuresv2scope.EligibleContract(m.symbol) {
			eligible = append(eligible, m.symbol)
		}
	}
	sort.Strings(eligible)
	if len(eligible) != 9 {
		t.Fatal("candidate contract catalog changed; review independent release and feed coverage")
	}
	reg, c, provider, now := startupFixture(t, eligible)
	st, e := prepareStandardFuturesV2Startup(t.Context(), reg, c, provider, now)
	if e != nil || len(st.dispatch.lanes) != len(eligible) {
		t.Fatal("all eligible contracts did not stage independently", e)
	}
	defer st.Close()
	inventory := standardV2StagingInventory(reg, &standardV2CandidateService{startup: st})
	counts := map[string]int{}
	for _, v := range inventory {
		counts[v.State]++
	}
	if len(inventory) != 10 || counts["STAGED_ONLY"] != 9 || counts["PLATFORM_FEED_AND_RUNTIME_GATE_PENDING"] != 1 {
		t.Fatal("wrong complete Futures inventory", inventory)
	}
	if _, ok := st.dispatch.lanes["BI2X-BI2XUSD"]; ok {
		t.Fatal("platform feed got an implicit external-USDT lane")
	}
	for _, sym := range eligible {
		if _, e = reg.GetOrCreate(sym, models.Futures); !errors.Is(e, matching.ErrFuturesBookHeld) {
			t.Fatal("staged lane opened V1", sym, e)
		}
	}
	reg2, c2, p2, now2 := startupFixture(t, eligible)
	p2.authorities["DOGE-BI2XUSD"].ok = false
	denied, e := prepareStandardFuturesV2Startup(t.Context(), reg2, c2, p2, now2)
	if e == nil || denied == nil || len(denied.dispatch.lanes) != 0 {
		t.Fatal("failed one-contract recovery exposed a partial candidate", e)
	}
	for _, sym := range eligible {
		if _, e = reg2.GetOrCreate(sym, models.Futures); !errors.Is(e, matching.ErrFuturesBookHeld) {
			t.Fatal("failed private recovery opened V1", sym, e)
		}
	}
}

func TestV2StagingLegacyRecoveryCannotBulkReleaseOrRestoreHeldPositions(t *testing.T) {
	h, e := matching.NewHeldFuturesContracts([]string{"BTC-BI2XUSD"})
	if e != nil {
		t.Fatal(e)
	}
	r := matching.NewRegistryWithHeldFutures(nil, nil, nil, nil, h)
	defer r.StopAll()
	m := &recoveryManager{legacyOwnership: r, gate: new(recoveryGate)}
	p := settlement.PositionSnapshot{Key: "scoped-btc", Position: settlement.Position{Symbol: "BTC-BI2XUSD"}}
	if !errors.Is(m.verifyLegacyOwnedSnapshot(statestore.Snapshot{Positions: []settlement.PositionSnapshot{p}}), errV2LegacyRecoveryHold) {
		t.Fatal("legacy held position could restore/settle")
	}
	if _, e = m.CancelAccount(t.Context(), "account", "admin", "test"); !errors.Is(e, errV2LegacyRecoveryHold) {
		t.Fatal("legacy broad market unlock not denied", e)
	}
	if e = m.flush(t.Context()); !errors.Is(e, errV2LegacyRecoveryHold) {
		t.Fatal("unproved legacy restorer could overwrite pending state", e)
	}
}

func TestNativeHeldStageLeavesPriorLegacyRowsAndLocksUnchanged(t *testing.T) {
	pool := recPool(t)
	first := newRecProc(t, pool, &fakeLocks{})
	first.locks = restingScenario(t, first)
	p2 := newRecProc(t, pool, first.locks)
	p2.backfill(t, map[string]string{"mk": first.acct(t, "mk")[0], "tk": first.acct(t, "tk")[0]})
	h, e := matching.NewHeldFuturesContracts([]string{recSymbol})
	if e != nil {
		t.Fatal(e)
	}
	r := matching.NewRegistryWithHeldFutures(nil, nil, nil, nil, h)
	defer r.StopAll()
	p2.mgr.legacyOwnership = r
	p2.mgr.restore = func(string, models.MarketType, []*models.Order) error {
		t.Fatal("protected stale state entered a legacy Book")
		return nil
	}
	before, e := p2.store.Load(t.Context())
	if e != nil || len(before.Orders) != 1 || len(before.Positions) != 2 {
		t.Fatal("no native fixture state", e)
	}
	p2.mgr.Run(t.Context(), p2.meta)
	if p2.gate.verified.Load() || p2.gate.tradingOpen() || len(p2.positions()) != 0 || len(first.locks.released) != 0 {
		t.Fatal("unreconciled held startup changed wallet/memory or opened trading")
	}
	if e = p2.mgr.flush(t.Context()); !errors.Is(e, errV2LegacyRecoveryHold) {
		t.Fatal("retained stale proof permitted write", e)
	}
	after, e := p2.store.Load(t.Context())
	if e != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("held staging changed old durable rows", e)
	}
	t.Log("native held startup refused actual pre-existing order/two positions without changing those rows or releasing any lock")
}
