//go:build darwin || linux

package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type nativeKafkaObservedStore struct{ pool *pgxpool.Pool }

func (s nativeKafkaObservedStore) PersistObserved(ctx context.Context, current KafkaDestinationEvidence) (KafkaDestinationEvidence, error) {
	var zero KafkaDestinationEvidence
	tx, e := s.pool.Begin(ctx)
	if e != nil {
		return zero, e
	}
	defer tx.Rollback(ctx)
	bytes, _ := json.Marshal(current)
	_, e = tx.Exec(ctx, `INSERT INTO kafka_receipt_fixture.observed VALUES($1,$2,$3,$4,$5,$6)
	  ON CONFLICT(symbol,release_ref,release_epoch,destination,effect) DO NOTHING`,
		current.Stream.Symbol, current.Stream.ReleaseRef, current.Stream.ReleaseEpoch, current.Destination, current.EffectID, bytes)
	if e != nil {
		return zero, e
	}
	var saved []byte
	e = tx.QueryRow(ctx, `SELECT evidence FROM kafka_receipt_fixture.observed WHERE symbol=$1 AND release_ref=$2 AND release_epoch=$3
	 AND destination=$4 AND effect=$5`, current.Stream.Symbol, current.Stream.ReleaseRef, current.Stream.ReleaseEpoch,
		current.Destination, current.EffectID).Scan(&saved)
	var durable KafkaDestinationEvidence
	if e != nil || json.Unmarshal(saved, &durable) != nil || !sameKafkaLogicalEvidence(durable, current) {
		return zero, ErrAuthority
	}
	if e = tx.Commit(ctx); e != nil {
		return zero, e
	}
	return durable, nil
}

type kafkaNativeWalletSource struct {
	Expectation RecoveryExpectation
	Envelope    recoveryEnvelope
	Archive     PublicationJournalArchive
	At          []KafkaPublicationLocator
}

func TestIsolatedKafkaPublicationNative(t *testing.T) {
	dir := os.Getenv("BITDX_KAFKA_PUBLICATION_NATIVE_DIR")
	if dir == "" {
		t.Skip("owned temporary actual Kafka/PG fixture only")
	}
	st, e := os.Lstat(dir)
	if e != nil || !filepath.IsAbs(dir) || !strings.HasPrefix(filepath.Base(dir), "bitdx-kafka-publication-native-") ||
		!st.IsDir() || !ownerMode(st, 0700) || string(readInteropFile(t, dir, "marker")) != "BITDX_KAFKA_PUBLICATION_NATIVE_V1\n" {
		t.Fatal("not an owned disposable Kafka/PG fixture")
	}
	var plan struct {
		Target IsolatedKafkaTarget
		Socket string
		Port   uint16
	}
	read := func(file string, into any) {
		t.Helper()
		d := json.NewDecoder(bytes.NewReader(readInteropFile(t, dir, file)))
		d.DisallowUnknownFields()
		if d.Decode(into) != nil || d.Decode(new(any)) != io.EOF {
			t.Fatal("bad native fixture document", file)
		}
	}
	write := func(file string, value any) {
		t.Helper()
		b, e := json.Marshal(value)
		if e != nil {
			t.Fatal(e)
		}
		f, e := os.OpenFile(filepath.Join(dir, file), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			t.Fatal(e)
		}
		_, e = f.Write(b)
		if errors.Join(e, f.Sync(), f.Close()) != nil {
			t.Fatal("could not persist native fixture", file)
		}
	}
	read("plan.json", &plan)
	root, e := filepath.EvalSymlinks(dir)
	socket, se := filepath.EvalSymlinks(plan.Socket)
	if e != nil || se != nil || socket != filepath.Join(root, "pgsocket") || plan.Port == 0 ||
		!plan.Target.valid() || plan.Target.Stream.Symbol != ordinarySymbol || plan.Target.Destination != journalFixtureDestination {
		t.Fatal("test target must be exact owned broker and PostgreSQL fixture")
	}
	phase := os.Getenv("BITDX_KAFKA_PUBLICATION_PHASE")
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	const verifier = "isolated-kafka-destination-verifier"
	j := &PublicationJournalClient{stream: plan.Target.Stream, destination: plan.Target.Destination}
	if phase == "provision-verifier" {
		pub, priv, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		write("independent-verifier-public.json", pub)
		write("independent-verifier-private.json", priv)
		return
	}

	var source kafkaNativeWalletSource
	var snap RecoverySnapshot
	if phase == "produce" {
		p, m, s, signer, now := recoveryTestRecord(t)
		effect := "book-" + strings.Repeat("a", 64)
		s.Effects[0].ID, s.Outbox[0].EffectID = effect, effect
		snapshot, _ := json.Marshal(s)
		source.Envelope = makeRecoveryEnvelope(t, &p, m, signer, snapshot)
		source.Expectation = p
		wire, _ := json.Marshal(publicationJournalWireEvent{Version: 1, Kind: "owned-opening-receipt", ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch,
			Symbol: s.Symbol, Destination: plan.Target.Destination, EffectID: effect, EvidenceID: "own-fill-" + s.Outbox[0].CandidateDigest,
			TradeID: s.Outbox[0].TradeID, CandidateDigest: s.Outbox[0].CandidateDigest, WalletCommandDigest: s.Effects[0].Digest,
			ExecutedAt: now.Format(time.RFC3339Nano), WalletWriter: "isolated-wallet-writer", WalletWriterEpoch: 6})
		source.Archive = PublicationJournalArchive{DispatchNo: 1, EffectID: effect, EventHash: ownedDigest(wire), Exact: wire}
	} else {
		read("immutable-event.json", &source)
	}
	snap, e = verifyRecoverySnapshot(source.Envelope, fixtureLease(t, 6), source.Expectation, time.Now().UTC())
	if e != nil {
		t.Fatal("synthetic signed outbox source unavailable", e)
	}
	event, e := j.RestoreEvent(snap, source.Archive)
	if e != nil {
		t.Fatal(e)
	}
	if phase == "produce" {
		p, e := NewIsolatedKafkaPublicationProducer(plan.Target, "isolated-kafka-proof-producer")
		if e != nil {
			t.Fatal(e)
		}
		defer p.Close()
		altered := event
		altered.archive.Exact = bytes.Clone(event.archive.Exact)
		altered.archive.Exact[0] = '['
		if _, e = p.Produce(ctx, altered); !errors.Is(e, ErrAuthority) {
			t.Fatal("new producer accepted an arbitrary payload", e)
		}
		wrong := plan.Target
		wrong.ClusterID = "aaaaaaaaaaaaaaaaaaaaaa"
		pAlt, e := NewIsolatedKafkaPublicationProducer(wrong, "isolated-kafka-wrong-cluster")
		if e != nil {
			t.Fatal(e)
		}
		defer pAlt.Close()
		if _, e = pAlt.Produce(ctx, event); !errors.Is(e, ErrAuthority) {
			t.Fatal("unexpected broker cluster identity was not refused", e)
		}
		for i := 0; i < 2; i++ {
			at, e := p.Produce(ctx, event)
			if e != nil || at.Offset != int64(i) || at.Partition != 0 {
				t.Fatalf("actual Kafka RequireAll acknowledgement at offset %d not proved: %+v %v", i, at, e)
			}
			source.At = append(source.At, at)
		}
		write("immutable-event.json", source)
		t.Log("real broker returned two physical offsets (0,1) for one stable exact wallet effect")
		return
	}
	if phase != "observe" && phase != "replay" {
		t.Fatal("unknown native test phase")
	}
	var priv ed25519.PrivateKey
	var pub ed25519.PublicKey
	read("independent-verifier-private.json", &priv)
	read("independent-verifier-public.json", &pub)
	cfg, e := pgxpool.ParseConfig("sslmode=disable")
	if e != nil {
		t.Fatal(e)
	}
	cfg.ConnConfig.Host, cfg.ConnConfig.Port, cfg.ConnConfig.Database = socket, plan.Port, "bitdx_kafka_receipt_fixture"
	cfg.ConnConfig.User, cfg.ConnConfig.Password, cfg.ConnConfig.Fallbacks = "bitdx_fixture_kafka_verifier", "", nil
	pool, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer pool.Close()
	var dataDir, user string
	if e = pool.QueryRow(ctx, "SELECT kafka_receipt_fixture.data_root(),current_user").Scan(&dataDir, &user); e != nil {
		t.Fatal(e)
	}
	realData, pathErr := filepath.EvalSymlinks(dataDir)
	if pathErr != nil || user != "bitdx_fixture_kafka_verifier" || realData != filepath.Join(root, "pgdata") {
		t.Fatalf("receipt storage is not the independent owned PostgreSQL test fixture: %v", e)
	}
	observer, e := NewIsolatedKafkaDestinationObserver(plan.Target, verifier, priv, nativeKafkaObservedStore{pool})
	if e != nil {
		t.Fatal(e)
	}
	defer observer.Close()
	phantom := source.At[1]
	phantom.Offset++
	if _, e = observer.Observe(ctx, event, phantom); e == nil {
		t.Fatal("producer coordinate for missing log record created a logical receipt")
	}
	var before int
	if e = pool.QueryRow(ctx, "SELECT count(*) FROM kafka_receipt_fixture.observed").Scan(&before); e != nil ||
		(phase == "observe" && before != 0) || (phase == "replay" && before != 1) {
		t.Fatal("independent receipt unexpectedly existed or disappeared", e, before)
	}
	// Consume offset 1 first; duplicate offset 0 can be observed later. The
	// original physical receipt does not change even for earlier fetches.
	record, e := observer.Observe(ctx, event, source.At[1])
	if e != nil {
		t.Fatal("independent read-committed consuming verifier could not attest actual broker bytes after restart", e)
	}
	replayed, e := observer.Observe(ctx, event, source.At[0])
	if e != nil || replayed.Evidence != record.Evidence || !bytes.Equal(replayed.Signature, record.Signature) {
		t.Fatal("physical duplicate gave a second logical receipt", e)
	}
	a, e := VerifyKafkaDestinationAttestation(plan.Target, event, record, verifier, pub)
	if e != nil || !destinationReference.MatchString(a.DestinationReceiptRef) || !validRecoveryDigest(a.AttestationDigest) {
		t.Fatal("genuine independent proof could not be verified for private journal format", e)
	}
	changed := record
	changed.Evidence.Location.Offset++
	if _, e = VerifyKafkaDestinationAttestation(plan.Target, event, changed, verifier, pub); !errors.Is(e, ErrAuthority) {
		t.Fatal("tampered durable observation authenticated")
	}
	var count int
	if e = pool.QueryRow(ctx, "SELECT count(*) FROM kafka_receipt_fixture.observed").Scan(&count); e != nil || count != 1 {
		t.Fatal("duplicate broker deliveries caused duplicate persisted receipts", count, e)
	}
	if phase == "observe" {
		write("original-durable-receipt.json", record)
	} else {
		var old SignedKafkaDestinationEvidence
		read("original-durable-receipt.json", &old)
		if old.Evidence != record.Evidence || !bytes.Equal(old.Signature, record.Signature) {
			t.Fatal("cold native PostgreSQL and Kafka replay did not return original receipt")
		}
	}
	t.Logf("real Kafka independently fetched two physical messages after broker restart; one immutable PostgreSQL consumer receipt at offset %d (%s)", record.Evidence.Location.Offset, phase)
}
