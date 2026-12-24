package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

func TestProtectedBI2XHeldRuntimeConstructsRealScopedClientsWithoutDialOrActivation(t *testing.T) {
	now := time.Now().UTC()
	r, rkey := stageTestKey(t)
	approval, akey := stageTestKey(t)
	v, _ := stageTestKey(t)
	o, _ := stageTestKey(t)
	mark, _ := stageTestKey(t)
	intent, _ := stageTestKey(t)
	issue, ca, _ := protectedTestTLSPair(t)
	const prefix = "spiffe://protected-review.example/"
	const host = "protected-review-node"
	const release = "protected-review-release"
	const token = "isolated-protected-writer-token-fixture-000001"
	raw, err := json.Marshal(struct {
		Symbol, ReleaseRef string
		ReleaseEpoch       int64
		Orders             []wallet.RecoveryOrder
		Positions          []wallet.RecoveryPosition
		Effects            []wallet.RecoveryEffect
		Outbox             []wallet.RecoveryEvent
		CustodyReconciled  bool
		UnresolvedEffects  int64
	}{standardV2BI2XContract, release, 11, []wallet.RecoveryOrder{}, []wallet.RecoveryPosition{}, []wallet.RecoveryEffect{}, []wallet.RecoveryEvent{}, true, 0})
	if err != nil {
		t.Fatal(err)
	}
	digest := standardV2PreflightDigest(raw)
	manifest := bi2xDemoStageManifest{Version: 1, Symbol: standardV2BI2XContract, Release: release, Epoch: 11, Writer: "held-bi2x-review",
		Generation: 17, Checkpoint: "verified-review-checkpoint", Sequence: 8, Approval: "verified-review-approval", Product: "LIMIT_GTC",
		Currency: standardV2BI2XQuote, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute), SnapshotSHA256: digest, V1Drained: true}
	m, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	expected := wallet.RecoveryExpectation{ReleaseRef: release, ReleaseEpoch: 11, CheckpointRef: manifest.Checkpoint, Sequence: manifest.Sequence,
		ApprovalRef: manifest.Approval, SnapshotSHA256: digest, Signer: r}
	client := func(port, server, uri string, cert, key []byte) standardV2OperatorTLS {
		return standardV2OperatorTLS{Origin: "https://127.0.0.1:" + port, ServerName: "127.0.0.1", AuthorityURI: prefix + server, ClientURI: prefix + uri,
			AuthorityCAPEM: ca, ClientCertPEM: cert, ClientKeyPEM: key}
	}
	leaf := func(cert, key []byte) string {
		p, e := tls.X509KeyPair(cert, key)
		if e != nil {
			t.Fatal(e)
		}
		return standardV2PreflightDigest(p.Leaf.RawSubjectPublicKeyInfo)
	}
	ar, ark := issue(prefix+"atomic-actor", false)
	pr, prk := issue(prefix+"publisher-actor", false)
	rr, rrk := issue(prefix+"recovery-actor", false)
	kr, krk := issue(prefix+"producer-actor", false)
	base := standardV2OperatorBI2XHeld{HostRef: host, Release: release, Symbol: standardV2BI2XContract, HeldOnly: true,
		Wallet: client("25130", "recovery-server", "recovery-actor", rr, rrk), ServerSPKI: strings.Repeat("1", 64),
		Writer: manifest.Writer, WriterGeneration: 17, Recovery: expected}
	h := standardV2OperatorHold{HostRef: host, Release: release}
	stock := standardV2OperatorCandidate{Candidate: standardV2CandidateConfig{HostRef: host, Release: release}, Lanes: make([]standardV2OperatorLane, 9)}
	for i := range stock.Lanes {
		stock.Lanes[i].Recovery.ReleaseEpoch = 11
	}
	k := wallet.SecureKafkaTarget{Bootstrap: "no-dial.protected-review.example:9093", Brokers: []string{"no-dial.protected-review.example:9093"}, MinInSync: 1,
		ClusterID: strings.Repeat("a", 22), Topic: "bitdx-v2-execution-bi2x-review", Destination: "held-independent-destination",
		Stream: wallet.PublicationStream{Symbol: standardV2BI2XContract, ReleaseRef: release, ReleaseEpoch: 11}}
	sign := wallet.BI2XHeldPublicationApproval{Version: 1, Stream: k.Stream, Destination: k.Destination,
		RoutingDigest: wallet.BI2XHeldPublicationRoutingDigest(k), JournalURI: prefix + "journal-server", JournalSPKI: strings.Repeat("2", 64),
		ObserverURI: prefix + "observer-server", ObserverSPKI: strings.Repeat("3", 64), PublisherURI: prefix + "publisher-actor", PublisherClientSPKI: leaf(pr, prk),
		Producer: "held-producer", ProducerKafkaURI: prefix + "producer-actor", ObserverKafkaURI: prefix + "observer-actor", Verifier: "independent-held-witness",
		VerifierDigest: standardV2PreflightDigest(v), CheckpointSignerDigest: standardV2PreflightDigest(r), CheckpointRef: manifest.Checkpoint,
		SnapshotDigest: digest, WalletWriter: manifest.Writer, WalletGeneration: 17, PublisherEpoch: 4, CheckpointSequence: 8,
		PublisherLeaseDigest: standardV2PreflightDigest([]byte(token)), NotBefore: now.Add(-time.Second).Unix(), Expires: now.Add(time.Minute).Unix()}
	meta := standardV2OperatorBI2XHeldRuntime{Version: 1, HostRef: host, Release: release, HeldOnly: true, Atomic: standardV2OperatorBI2XAtomicRuntime{
		Wallet: client("25131", "atomic-server", "atomic-actor", ar, ark), ServerSPKI: strings.Repeat("4", 64), Writer: manifest.Writer, WriterGeneration: 17,
		LeaseToken: token, LeaseSHA256: standardV2PreflightDigest([]byte(token)), PlacementSigner: o, PlacementSignerSHA: standardV2PreflightDigest(o),
		MarkSignerSHA: standardV2PreflightDigest(mark), IntentSignerSHA: standardV2PreflightDigest(intent)},
		Publication: standardV2OperatorBI2XPublicationRuntime{
			Journal: client("25132", "journal-server", "publisher-actor", pr, prk), Observer: client("25133", "observer-server", "publisher-actor", pr, prk),
			Kafka: k, KafkaAuth: standardV2OperatorKafkaAuth{ServerCAPEM: ca, ClientCertPEM: kr, ClientKeyPEM: krk},
			PublisherToken: token, OperatorKey: approval, VerifierKey: v,
			Approval:   wallet.BI2XHeldSignedPublicationApproval{Approval: sign, Signature: ed25519.Sign(akey, wallet.BI2XHeldPublicationReleaseBytes(sign))},
			Checkpoint: wallet.BI2XHeldSignedCheckpoint{Sequence: 8, Snapshot: raw, Manifest: m, Signature: ed25519.Sign(rkey, m)}}}

	d := t.TempDir()
	b := writeStageFile(t, d, standardV2BI2XHeldRuntimeFile, meta, 0600)
	buf, e := loadStandardV2BI2XHeldRuntime(d, uint32(os.Getuid()), standardV2PreflightDigest(b))
	if e != nil {
		t.Fatal("protected runtime packet not loaded", e)
	}
	p, e := newStandardV2BI2XHeldRuntimeProof(buf, h, base, stock, now)
	if e != nil || p == nil || p.readHead == nil || p.state(t.Context(), nil, nil, nil, nil, time.Time{}, now) != bi2xRuntimeWithheld {
		t.Fatal("actual scoped typed client construction with no installed market failed", e)
	}
	defer p.close()
	for _, tc := range []struct {
		name string
		edit func(*standardV2OperatorBI2XHeldRuntime)
	}{
		{"not-held", func(x *standardV2OperatorBI2XHeldRuntime) { x.HeldOnly = false }},
		{"stock-topic", func(x *standardV2OperatorBI2XHeldRuntime) { x.Publication.Kafka.Topic = "bitdx-execution-stock" }},
		{"mixed-checkpoint", func(x *standardV2OperatorBI2XHeldRuntime) { x.Publication.Approval.Approval.CheckpointSequence++ }},
		{"another-release", func(x *standardV2OperatorBI2XHeldRuntime) { x.Release = "foreign-review-release" }},
		{"foreign-writer", func(x *standardV2OperatorBI2XHeldRuntime) { x.Atomic.WriterGeneration++ }},
		{"same-atomic-and-recovery-role", func(x *standardV2OperatorBI2XHeldRuntime) { x.Atomic.Wallet.ClientURI = base.Wallet.ClientURI }},
		{"same-observer-publisher", func(x *standardV2OperatorBI2XHeldRuntime) {
			x.Publication.Approval.Approval.ObserverURI = sign.PublisherURI
		}},
		{"same-atomic-and-observer-signer", func(x *standardV2OperatorBI2XHeldRuntime) { x.Atomic.MarkSignerSHA = standardV2PreflightDigest(v) }},
		{"missing-signature", func(x *standardV2OperatorBI2XHeldRuntime) { x.Publication.Approval.Signature = nil }},
		{"forbidden-fixture-role", func(x *standardV2OperatorBI2XHeldRuntime) {
			x.Atomic.Wallet.ClientURI = "spiffe://fixture.local/atomic"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := buf
			tc.edit(&bad)
			v, e := newStandardV2BI2XHeldRuntimeProof(bad, h, base, stock, now)
			if v != nil || !errors.Is(e, errV2OperatorProvision) {
				t.Fatal("non-independent or mismatched held proof configured", e)
			}
		})
	}
	if _, e = loadStandardV2BI2XHeldRuntime(d, uint32(os.Getuid()), strings.Repeat("9", 64)); !errors.Is(e, errV2OperatorProvision) {
		t.Fatal("valid protected file accepted under different anchor", e)
	}
	if e = os.Chmod(filepath.Join(d, standardV2BI2XHeldRuntimeFile), 0660); e != nil {
		t.Fatal(e)
	}
	if _, e = loadStandardV2BI2XHeldRuntime(d, uint32(os.Getuid()), standardV2PreflightDigest(b)); !errors.Is(e, errV2OperatorProvision) {
		t.Fatal("group-writable secret file accepted", e)
	}
}

func TestNormalBI2XHeldRuntimeReadCannotBypassExactTenOrBind(t *testing.T) {
	now := time.Now().UTC()
	all := retirementContractCatalog()
	var nine []string
	for _, s := range all {
		if s != standardV2BI2XContract {
			nine = append(nine, s)
		}
	}
	holds, e := matching.NewHeldFuturesContracts(nine)
	if e != nil {
		t.Fatal(e)
	}
	reg := matching.NewRegistryWithHeldFutures(nil, nil, nil, nil, holds.WithBI2XReadOnlyHold())
	defer reg.StopAll()
	other := matching.NewRegistryWithHeldFutures(nil, nil, nil, nil, holds)
	defer other.StopAll()
	d := &futuresV2OrderDispatch{legacy: reg, lanes: map[string]recoveredFuturesV2Lane{}}
	var success []standardV2StageEntry
	for _, s := range all {
		if s == standardV2BI2XContract {
			success = append(success, standardV2StageEntry{Symbol: s, State: "PLATFORM_HELD_OPENING_RECOVERY_STAGED", Feed: "EXACT_NATIVE_FEED_OBSERVED"})
		} else {
			d.lanes[s] = recoveredFuturesV2Lane{scope: futuresV2Scope{Symbol: s, Release: "held-runtime-release"}}
			success = append(success, standardV2StageEntry{Symbol: s, State: "STAGED_ONLY"})
		}
	}
	stock := &standardV2CandidateService{legacy: reg, release: "held-runtime-release", startup: &standardV2PreparedStartup{dispatch: d}}
	book := matching.NewEngine(standardV2BI2XContract, models.Futures, standardV2MirrorEvents{}, standardV2BI2XHeldNoSettle{}, nil, 0)
	defer book.Stop()
	s := wallet.BI2XHeldRecoverySnapshot{Symbol: standardV2BI2XContract, Release: "held-runtime-release", ReleaseEpoch: 11, Writer: "held-writer",
		WriterGeneration: 17, Checkpoint: "held-checkpoint", Sequence: 8, Digest: strings.Repeat("b", 64)}
	mirror := &standardV2BI2XHeldRecovered{book: book, snapshot: s}
	calls := 0
	p := &standardV2BI2XHeldRuntimeProof{release: s.Release, releaseEpoch: s.ReleaseEpoch, writer: s.Writer, writerGeneration: s.WriterGeneration,
		checkpoint: s.Checkpoint, sequence: s.Sequence, snapshot: s.Digest, expires: now.Add(time.Minute).Unix(),
		readHead: func(ctx context.Context, x wallet.BI2XHeldRecoverySnapshot, cursor int64) error {
			calls++
			if _, ok := ctx.Deadline(); !ok || cursor != 0 || x.Digest != s.Digest {
				t.Fatal("unbounded or mismatched reader")
			}
			return nil
		}}
	bad := *mirror
	bad.snapshot.Sequence++
	if ((*standardV2BI2XHeldRuntimeProof)(nil)).state(t.Context(), reg, stock, mirror, success, now, now) != bi2xRuntimeOff ||
		p.state(t.Context(), other, stock, mirror, success, now, now) != bi2xRuntimeWithheld ||
		p.state(t.Context(), reg, stock, mirror, success[1:], now, now) != bi2xRuntimeWithheld ||
		p.state(t.Context(), reg, stock, &bad, success, now, now) != bi2xRuntimeWithheld ||
		p.state(t.Context(), reg, stock, mirror, success, now, now.Add(time.Hour)) != bi2xRuntimeWithheld || calls != 0 {
		t.Fatal("read proof reached a session without the exact current ten")
	}
	stock.bindState.Store(1)
	if p.state(t.Context(), reg, stock, mirror, success, now, now) != bi2xRuntimeWithheld || calls != 0 {
		t.Fatal("bound runtime approved as unbound proof")
	}
	stock.bindState.Store(0)
	if p.state(t.Context(), reg, stock, mirror, success, now, now) != bi2xRuntimeReadProof || calls != 1 ||
		reg.CheckLegacyBook(standardV2BI2XContract, models.Spot) != nil ||
		!errors.Is(reg.CheckLegacyBook(standardV2BI2XContract, models.Futures), matching.ErrFuturesBookHeld) ||
		stock.bindState.Load() != 0 {
		t.Fatal("exact read proof changed admission or Spot")
	}
	now = time.Now().UTC()
	if p.state(t.Context(), reg, stock, mirror, success, now.Add(-standardV2BI2XMarkAge), now) != bi2xRuntimeWithheld || calls != 1 {
		t.Fatal("expired source reached journal read")
	}
	// A sample fresh on entry expires during the already bounded read.
	sourceTime := now.Add(-standardV2BI2XMarkAge + 200*time.Millisecond)
	p.readHead = func(ctx context.Context, _ wallet.BI2XHeldRecoverySnapshot, _ int64) error {
		calls++
		timer := time.NewTimer(time.Until(sourceTime.Add(standardV2BI2XMarkAge)))
		defer timer.Stop()
		select {
		case <-timer.C:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if p.state(t.Context(), reg, stock, mirror, success, sourceTime, now) != bi2xRuntimeWithheld || calls != 2 ||
		stock.bindState.Load() != 0 || reg.CheckLegacyBook(standardV2BI2XContract, models.Spot) != nil ||
		!errors.Is(reg.CheckLegacyBook(standardV2BI2XContract, models.Futures), matching.ErrFuturesBookHeld) {
		t.Fatal("expired read proof reported current or changed ownership")
	}
}

func TestStandardV2PlatformSourceTimeStrictBoundary(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	for _, tc := range []struct {
		source, now time.Time
		want        bool
	}{
		{time.Time{}, now, false},
		{now, time.Time{}, false},
		{now.Add(time.Nanosecond), now, false},
		{now.Add(-standardV2BI2XMarkAge - time.Nanosecond), now, false},
		{now.Add(-standardV2BI2XMarkAge), now, false},
		{now.Add(-standardV2BI2XMarkAge + time.Nanosecond), now, true},
		{now, now, true},
	} {
		if got := freshStandardV2PlatformSourceTime(tc.source, tc.now); got != tc.want {
			t.Fatal("strict native mark age mismatch")
		}
	}
}

func TestStandardProtectedHoldRejectsBI2XRuntimeWithoutAllPrerequisites(t *testing.T) {
	d := t.TempDir()
	h := standardV2OperatorHold{Version: 1, HostRef: "held-review-host", Release: "held-review-release", Symbols: []string{"BTC-BI2XUSD"}}
	writeStageFile(t, d, standardV2OperatorAnchor, h, 0600)
	p, e := loadProtectedV2Provision(d, uint32(os.Getuid()), time.Now().UTC())
	if e != nil || p == nil || p.provider != nil || p.bi2xRuntime != nil {
		t.Fatal("optional runtime changed prior held-only startup")
	}
	defer p.close()
	h.BI2XHeldRuntimeSHA256 = strings.Repeat("1", 64)
	writeStageFile(t, d, standardV2OperatorAnchor, h, 0600)
	if p, e = loadProtectedV2Provision(d, uint32(os.Getuid()), time.Now().UTC()); p != nil || !errors.Is(e, errV2OperatorProvision) {
		t.Fatal("normal loader accepted capability without protected predecessor anchors", e)
	}
}
