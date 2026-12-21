#!/usr/bin/env bash
# Disposable local fixture. No external broker endpoints or credentials.
set -euo pipefail
umask 077
repo=$(cd "$(dirname "$0")/.." && pwd)
if [[ $# != 1 || ! -x "$1/bin/kafka-storage.sh" ]]; then
  echo 'Usage: run-futures-v2-secure-kafka.sh /path/to/verified-apache-kafka' >&2
  exit 2
fi
bin=$(cd "$1/bin" && pwd)
if [[ -z "${JAVA_HOME:-}" || ! -x "$JAVA_HOME/bin/keytool" ]]; then
  echo 'Set JAVA_HOME to a JDK supported by the Kafka distribution.' >&2
  exit 2
fi
base=$(mktemp -d /tmp/bitdx-v2-secure-native.XXXXXX)
pid=''
cleanup() {
  if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  rm -rf -- "$base"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
unset KAFKA_OPTS KAFKA_JMX_OPTS JMX_PORT JAVA_TOOL_OPTIONS _JAVA_OPTIONS JDK_JAVA_OPTIONS
export KAFKA_HEAP_OPTS="-Xms128m -Xmx512m"
result=$(python3 -c 'import socket; s=[socket.socket() for _ in range(3)]; [v.bind(("127.0.0.1",0)) for v in s]; print(*(v.getsockname()[1] for v in s))')
read -r ctl adm sec <<< "$result"
cd "$base"
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 2 -keyout ca.key -out ca.crt -subj /CN=disposable-kafka-ca >/dev/null 2>&1
for r in broker publisher verifier; do
  cn=$r; kind=clientAuth; extra=""
  if [ "$r" = broker ]; then cn=broker.test; kind=serverAuth; extra="subjectAltName=DNS:broker.test"; fi
  printf 'extendedKeyUsage=%s\n%s\n' "$kind" "$extra" > "$r.ext"
  openssl req -new -newkey rsa:2048 -nodes -keyout "$r.key" -out "$r.csr" -subj "/CN=$cn" >/dev/null 2>&1
  openssl x509 -req -in "$r.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -sha256 -out "$r.crt" -extfile "$r.ext" >/dev/null 2>&1
done
pass=synthetic-fixture-only
openssl pkcs12 -export -in broker.crt -inkey broker.key -certfile ca.crt -out broker.p12 -passout "pass:$pass" >/dev/null 2>&1
"$JAVA_HOME/bin/keytool" -importcert -noprompt -alias fixture-ca -file ca.crt -keystore trust.p12 -storetype PKCS12 -storepass "$pass" >/dev/null 2>&1
"$bin/kafka-storage.sh" random-uuid > cluster
cat > server.properties <<EOF
process.roles=broker,controller
node.id=1
controller.quorum.voters=1@127.0.0.1:$ctl
controller.listener.names=CONTROLLER
listeners=CONTROLLER://127.0.0.1:$ctl,INTERNAL://127.0.0.1:$adm,SECURE://127.0.0.1:$sec
advertised.listeners=INTERNAL://127.0.0.1:$adm,SECURE://broker.test:$sec
listener.security.protocol.map=CONTROLLER:PLAINTEXT,INTERNAL:PLAINTEXT,SECURE:SSL
inter.broker.listener.name=INTERNAL
log.dirs=$base/data
num.partitions=1
auto.create.topics.enable=false
offsets.topic.replication.factor=1
transaction.state.log.replication.factor=1
transaction.state.log.min.isr=1
listener.name.secure.ssl.keystore.location=$base/broker.p12
listener.name.secure.ssl.keystore.type=PKCS12
listener.name.secure.ssl.keystore.password=$pass
listener.name.secure.ssl.key.password=$pass
listener.name.secure.ssl.truststore.location=$base/trust.p12
listener.name.secure.ssl.truststore.type=PKCS12
listener.name.secure.ssl.truststore.password=$pass
listener.name.secure.ssl.client.auth=required
authorizer.class.name=org.apache.kafka.metadata.authorizer.StandardAuthorizer
allow.everyone.if.no.acl.found=false
super.users=User:ANONYMOUS
EOF
"$bin/kafka-storage.sh" format -t "$(cat cluster)" -c server.properties > format.log 2>&1
"$bin/kafka-server-start.sh" server.properties > broker.log 2>&1 &
pid=$!
for iter in $(seq 1 35); do
  if ! kill -0 "$pid" 2>/dev/null; then tail -30 broker.log; exit 1; fi
  if grep -q 'Kafka Server started' broker.log; then break; fi
  sleep 1
done
"$bin/kafka-topics.sh" --bootstrap-server "127.0.0.1:$adm" --create --topic bitdx-v2-execution-btc --partitions 1 --replication-factor 1 > topic.log 2>&1 || { cat topic.log; tail -25 broker.log; exit 1; }
"$bin/kafka-acls.sh" --bootstrap-server "127.0.0.1:$adm" --add --allow-principal User:CN=publisher --operation Write --operation Describe --topic bitdx-v2-execution-btc
"$bin/kafka-acls.sh" --bootstrap-server "127.0.0.1:$adm" --add --allow-principal User:CN=verifier --operation Read --operation Describe --topic bitdx-v2-execution-btc
printf '%s\n' "$sec" > secure-port
printf 'BITDX_V2_NATIVE_TLS_FIXTURE_V1\n' > secure-test-fixture
cd "$repo"
BITDX_V2_SECURE_KAFKA_TEST_DIR="$base" GOPROXY=off go test ./internal/futuresv2wallet -run '^TestSecureKafkaNativeRoleSeparation$' -v -count=1
