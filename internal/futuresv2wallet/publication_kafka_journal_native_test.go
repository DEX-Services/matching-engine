//go:build darwin || linux

package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

type nativeJournalKafkaPlan struct {
	Target IsolatedKafkaTarget
	Socket string
	Port   uint16
}

const combinedKafkaVerifier = "isolated-kafka-journal-verifier"

func (p nativeJournalKafkaPlan) pool(t *testing.T, ctx context.Context) *pgxpool.Pool {
	t.Helper()
	socket, e := filepath.EvalSymlinks(p.Socket)
	root := filepath.Dir(socket)
	if e != nil || filepath.Base(socket) != "pgsocket" || !strings.HasPrefix(filepath.Base(root), "bitdx-kafka-publication-native-") ||
		(filepath.Dir(root) != "/tmp" && filepath.Dir(root) != "/private/tmp") || p.Port == 0 {
		t.Fatal("consumer evidence requires the isolated Kafka trial PostgreSQL socket")
	}
	cfg, e := pgxpool.ParseConfig("sslmode=disable")
	if e != nil {
		t.Fatal(e)
	}
	cfg.ConnConfig.Host, cfg.ConnConfig.Port, cfg.ConnConfig.Database = socket, p.Port, "bitdx_kafka_receipt_fixture"
	cfg.ConnConfig.User, cfg.ConnConfig.Password, cfg.ConnConfig.Fallbacks = "bitdx_fixture_kafka_verifier", "", nil
	pool, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(pool.Close)
	var data, user string
	if e = pool.QueryRow(ctx, "SELECT kafka_receipt_fixture.data_root(),current_user").Scan(&data, &user); e != nil {
		t.Fatal(e)
	}
	realData, pathErr := filepath.EvalSymlinks(data)
	if pathErr != nil || user != "bitdx_fixture_kafka_verifier" || realData != filepath.Join(root, "pgdata") {
		t.Fatal("canonical Kafka consumer proof store outside owned test scope", e)
	}
	return pool
}

func nativeJournalKafkaWrite(t *testing.T, dir, name string, value any) {
	t.Helper()
	b, e := json.Marshal(value)
	if e != nil {
		t.Fatal(e)
	}
	f, e := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	_, e = f.Write(b)
	if errors.Join(e, f.Sync(), f.Close()) != nil {
		t.Fatal("could not persist witnessed disposable delivery", name)
	}
}

func nativeJournalKafkaRead(t *testing.T, dir, name string, v any) {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(readInteropFile(t, dir, name)))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		t.Fatal("invalid exact Kafka journal fixture document", name)
	}
}

func nativeJournalKafkaObserve(t *testing.T, ctx context.Context, dir string, plan nativeJournalKafkaPlan, event PublicationJournalEvent) {
	t.Helper()
	var key ed25519.PrivateKey
	var at KafkaPublicationLocator
	nativeJournalKafkaRead(t, dir, "native-kafka-verifier-private.json", &key)
	nativeJournalKafkaRead(t, dir, "native-kafka-locator.json", &at)
	store := nativeKafkaObservedStore{plan.pool(t, ctx)}
	o, e := NewIsolatedKafkaDestinationObserver(plan.Target, combinedKafkaVerifier, key, store)
	if e != nil {
		t.Fatal(e)
	}
	defer o.Close()
	observed, e := o.Observe(ctx, event, at)
	if e != nil || observed.Evidence.EffectID != event.Reference().EffectID || observed.Evidence.Location != at {
		t.Fatal("canonical wallet event did not reach independent real Kafka consumer and durable receipt", e)
	}
	var rows int
	if e = store.pool.QueryRow(ctx, "SELECT count(*) FROM kafka_receipt_fixture.observed WHERE effect=$1 AND destination=$2",
		event.Reference().EffectID, plan.Target.Destination).Scan(&rows); e != nil || rows != 1 {
		t.Fatal("native scope did not have one durable consumer observation", rows, e)
	}
	nativeJournalKafkaWrite(t, dir, "native-kafka-signed-receipt.json", observed)
	t.Log("independent consumer fetched exact canonical wallet payload from actual Kafka and committed one scoped receipt in a separate PostgreSQL role")
}

func nativeJournalKafkaVerify(t *testing.T, dir string, plan nativeJournalKafkaPlan, event PublicationJournalEvent) {
	t.Helper()
	var pin ed25519.PublicKey
	var observed SignedKafkaDestinationEvidence
	nativeJournalKafkaRead(t, dir, "native-kafka-verifier-public.json", &pin)
	nativeJournalKafkaRead(t, dir, "native-kafka-signed-receipt.json", &observed)
	got, e := VerifyKafkaDestinationAttestation(plan.Target, event, observed, combinedKafkaVerifier, pin)
	if e != nil {
		t.Fatal("separate fixture importer did not verify the approved consumer signature", e)
	}
	wrong := observed
	wrong.Evidence.Location.Offset++
	if _, e = VerifyKafkaDestinationAttestation(plan.Target, event, wrong, combinedKafkaVerifier, pin); !errors.Is(e, ErrAuthority) {
		t.Fatal("altered broker location imported as real consumer proof", e)
	}
	nativeJournalKafkaWrite(t, dir, "native-kafka-import-evidence.json", got)
	t.Log("isolated importer verified actual independent destination receipt and refused an altered offset")
}
