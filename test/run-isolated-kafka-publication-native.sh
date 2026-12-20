#!/bin/sh
# Actual loopback-only Kafka, no installed system services, no Kafka/AWS credentials.
# Usage: run-isolated-kafka-publication-native.sh /path/to/verified/extracted/apache-kafka
set -eu
umask 077
engine=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
kafka=$(CDPATH= cd -- "${1:?supply separately verified temporary Apache Kafka distribution}" && pwd)
pg=${BITDX_LAB_PG_BIN:-/Library/PostgreSQL/18/bin}
test -x "$kafka/bin/kafka-server-start.sh"
work=$(mktemp -d /tmp/bitdx-kafka-publication-native-XXXXXXXX)
pid=
owned_probe_dir=
pub_probe_dir=
cleanup() {
 if [ -n "$pid" ]; then kill -TERM "$pid" 2>/dev/null || :; wait "$pid" || :; fi
 if [ -f "$work/pgdata/postmaster.pid" ]; then "$pg/pg_ctl" -D "$work/pgdata" -m fast -w stop >/dev/null 2>&1 || :; fi
 if [ -n "$owned_probe_dir" ]; then rm -rf "$owned_probe_dir"; fi
 if [ -n "$pub_probe_dir" ]; then rm -rf "$pub_probe_dir"; fi
 rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' TERM HUP INT
unset KAFKA_OPTS KAFKA_JMX_OPTS KAFKA_LOG4J_OPTS CLASSPATH JMX_PORT BITDX_V2_OWNED_TRANSPORT_INTEROP_DIR
unset PGHOST PGHOSTADDR PGPORT PGUSER PGPASSWORD PGDATABASE PGSERVICE PGSERVICEFILE PGOPTIONS PGDATA PGSSLMODE
export JAVA_HOME=${BITDX_LOCAL_JAVA_HOME:-$(/usr/libexec/java_home -v 21)}
export KAFKA_HEAP_OPTS="-Xms128m -Xmx512m" LOG_DIR="$work/process-logs"
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
set -- $(python3 - <<'PY'
import socket
s=[socket.socket() for i in range(3)]
for v in s: v.bind(('127.0.0.1',0))
print(*(x.getsockname()[1] for x in s))
PY
)
broker_port=$1
controller_port=$2
pg_port=$3
topic=bitdx-v2-isolated-$(python3 -c 'import secrets;print(secrets.token_hex(12))')
cluster=$("$kafka/bin/kafka-storage.sh" random-uuid)
mkdir "$work/pgsocket" "$work/process-logs"
cat >"$work/kafka.properties" <<CONF
process.roles=broker,controller
node.id=1
controller.quorum.bootstrap.servers=127.0.0.1:$controller_port
listeners=PLAINTEXT://127.0.0.1:$broker_port,CONTROLLER://127.0.0.1:$controller_port
advertised.listeners=PLAINTEXT://127.0.0.1:$broker_port
controller.listener.names=CONTROLLER
inter.broker.listener.name=PLAINTEXT
listener.security.protocol.map=PLAINTEXT:PLAINTEXT,CONTROLLER:PLAINTEXT
log.dirs=$work/kafka-data
auto.create.topics.enable=false
num.partitions=1
offsets.topic.replication.factor=1
transaction.state.log.replication.factor=1
transaction.state.log.min.isr=1
log.flush.interval.messages=1
CONF
"$kafka/bin/kafka-storage.sh" format --standalone -t "$cluster" -c "$work/kafka.properties" >/dev/null
start_kafka() {
 "$kafka/bin/kafka-server-start.sh" "$work/kafka.properties" >"$work/kafka.log" 2>&1 &
 pid=$!
 for _ in $(seq 1 40); do
  if grep -q 'Kafka Server started' "$work/kafka.log"; then return; fi
  if ! kill -0 "$pid" 2>/dev/null; then cat "$work/kafka.log" >&2; return 1; fi
  sleep 1
 done
 cat "$work/kafka.log" >&2
 return 1
}
restart_kafka() {
 kill -TERM "$pid"
 wait "$pid" || :
 pid=
 start_kafka
}
start_kafka
"$kafka/bin/kafka-topics.sh" --bootstrap-server "127.0.0.1:$broker_port" --create --topic "$topic" --partitions 1 --replication-factor 1 >/dev/null
"$pg/initdb" -D "$work/pgdata" -U bitdx_fixture_kafka_owner --auth-local=trust --auth-host=reject --no-locale -E UTF8 >/dev/null
"$pg/pg_ctl" -D "$work/pgdata" -o "-h '' -p $pg_port -k $work/pgsocket" -l "$work/postgres.log" -w start >/dev/null
"$pg/createdb" -h "$work/pgsocket" -p "$pg_port" -U bitdx_fixture_kafka_owner bitdx_kafka_receipt_fixture
"$pg/psql" -X -v ON_ERROR_STOP=1 -h "$work/pgsocket" -p "$pg_port" -U bitdx_fixture_kafka_owner bitdx_kafka_receipt_fixture <<'SQL' >/dev/null
CREATE ROLE bitdx_fixture_kafka_verifier LOGIN;
CREATE SCHEMA kafka_receipt_fixture;
CREATE TABLE kafka_receipt_fixture.observed(
 symbol text NOT NULL, release_ref text NOT NULL, release_epoch bigint NOT NULL, destination text NOT NULL, effect text NOT NULL, evidence jsonb NOT NULL,
 PRIMARY KEY(symbol,release_ref,release_epoch,destination,effect));
CREATE FUNCTION kafka_receipt_fixture.data_root() RETURNS text
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$ SELECT current_setting('data_directory') $$;
REVOKE ALL ON FUNCTION kafka_receipt_fixture.data_root() FROM PUBLIC;
GRANT USAGE ON SCHEMA kafka_receipt_fixture TO bitdx_fixture_kafka_verifier;
GRANT EXECUTE ON FUNCTION kafka_receipt_fixture.data_root() TO bitdx_fixture_kafka_verifier;
GRANT SELECT,INSERT ON kafka_receipt_fixture.observed TO bitdx_fixture_kafka_verifier;
SQL
printf 'BITDX_KAFKA_PUBLICATION_NATIVE_V1\n' >"$work/marker"
python3 - "$work" "$broker_port" "$pg_port" "$cluster" "$topic" <<'PY'
import json,pathlib,sys
base=pathlib.Path(sys.argv[1])
target={"Address":"127.0.0.1:"+sys.argv[2],"ClusterID":sys.argv[4],"Topic":sys.argv[5],"Destination":"signed-recipient-42",
        "Stream":{"Symbol":"BTC-BI2XUSD","ReleaseRef":"approved-release","ReleaseEpoch":4}}
(base/"plan.json").write_text(json.dumps({"Target":target,"Socket":str(base/"pgsocket"),"Port":int(sys.argv[3])}))
PY
(cd "$engine"; go test -race -c -o "$work/kafka-probe" ./internal/futuresv2wallet)
phase() {
 env -i HOME="$work" PATH="$PATH" BITDX_KAFKA_PUBLICATION_NATIVE_DIR="$work" BITDX_KAFKA_PUBLICATION_PHASE="$1" \
  "$work/kafka-probe" -test.run '^TestIsolatedKafkaPublicationNative$' -test.v
}
phase provision-verifier
phase produce
restart_kafka
phase observe
"$pg/pg_ctl" -D "$work/pgdata" -m fast -w restart >/dev/null
restart_kafka
phase replay

# Optional stronger native composition with the separately frozen backend.
if [ -n "${BITDX_KAFKA_COMBINED_BACKEND:-}" ]; then
 canonical_topic=bitdx-v2-isolated-$(python3 -c 'import secrets; print(secrets.token_hex(12))')
 "$kafka/bin/kafka-topics.sh" --bootstrap-server "127.0.0.1:$broker_port" --create --topic "$canonical_topic" --partitions 1 --replication-factor 1 >/dev/null
 python3 - "$work" "$canonical_topic" <<'PY'
import json,pathlib,sys
d=pathlib.Path(sys.argv[1])
p=json.loads((d/"plan.json").read_text())
p["Target"]["Topic"]=sys.argv[2]
p["Target"]["Destination"]="fixture-destination-reconciler"
p["Target"]["Stream"].update({"ReleaseRef":"canonical-fixture-release","ReleaseEpoch":11})
(d/"canonical-plan.json").write_text(json.dumps(p))
PY
 if [ "${BITDX_KAFKA_COMBINED_GATEWAY:-0}" = 1 ]; then
  owned_probe_dir=$(/bin/sh "$engine/test/run-standard-wallet-owned-transport-native.sh" "$BITDX_KAFKA_COMBINED_BACKEND" --prepare)
  pub_probe_dir=$(/bin/sh "$engine/test/run-standard-wallet-publication-authority-native.sh" "$BITDX_KAFKA_COMBINED_BACKEND" --prepare)
  BITDX_NATIVE_COMBINED_GATEWAY_KAFKA=1 BITDX_NATIVE_STANDARD_OWNED_HTTP=1 BITDX_KAFKA_COMBINED_FIXTURE="$work" \
    BITDX_NATIVE_OWNED_MATCHER_PROBE="$owned_probe_dir/matcher-owned-probe" GOFLAGS="-overlay=$owned_probe_dir/overlay.json" \
    BITDX_NATIVE_PUBLICATION_MATCHER_PROBE="$pub_probe_dir/publication-journal-probe" BITDX_NATIVE_PUBLICATION_OVERLAY="$pub_probe_dir/overlay.json" \
    BITDX_CANONICAL_TREASURY_TEST_PORT="${BITDX_CANONICAL_TREASURY_TEST_PORT:-56589}" \
    /bin/sh "$BITDX_KAFKA_COMBINED_BACKEND/internal/repo/testdata/run-standard-canonical-treasury-native.sh"
 else
  BITDX_KAFKA_COMBINED_FIXTURE="$work" /bin/sh "$engine/test/run-standard-wallet-publication-authority-native.sh" "$BITDX_KAFKA_COMBINED_BACKEND"
 fi
fi
