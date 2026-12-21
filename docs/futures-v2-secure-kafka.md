# Futures V2 Kafka delivery candidate

This adapter is opt-in code only. Normal startup does not construct it or
mount V2. The legacy event bus and isolated plaintext Kafka fixture are unchanged.

## Independently approved deployment inputs

- Exact release, epoch, eligible contract, destination, cluster ID, all advertised
  DNS broker endpoints plus an approved bootstrap endpoint, minimum expected
  ISR, and pre-created dedicated single-partition topic
  (`bitdx-v2-execution-<scope>`). Never pass legacy Kafka environment settings.
- Dedicated broker CA; each endpoint must pass standard TLS hostname/chain
  checks with TLS 1.2 or later. Use mTLS or SCRAM-SHA-512 over verified TLS
  without mixing modes. Do not log or serialize credentials.
- Separate publisher (topic Write + Describe) and observer (Read + Describe)
  principals with no broader grants. The direct-offset observer does not use a
  Kafka consumer group. Role permissions, server topic replication and
  min.insync.replicas, preflight scope and deployed connection details require
  operator evidence. The client-side ISR check does not replace broker policy.
- Separate durable observer store, receipt-signing authority, approved public
  key, and authorized wallet importer. Broker RequireAll supplies a physical
  position, not a destination receipt. The observer checks read-committed exact
  bytes, retains its first logical receipt under replay, and signs only after
  storage. The producer cannot advance the publication cursor.
- A topology change, wrong DNS endpoint, mismatched cluster or insufficient ISR
  fails closed. Reconcile rather than falling back to a legacy transport. Lost
  acknowledgments can create duplicate physical offsets; consumers must
  deduplicate exact effects durably.

## Reproduce in isolation

With a checksum-verified Apache Kafka distribution, compatible JDK, Go and
OpenSSL, run `test/run-futures-v2-secure-kafka.sh /path/to/kafka`. It provisions
temporary numeric loopback listeners, synthetic role certificates and test
topic broker ACLs. It does not alter OS DNS, production Kafka or persistent
credentials. It verifies actual mTLS, broker identity, ACL separation and
signed-receipt behavior. This test uses a fixture receipt store; previous
isolated journal tests separately verify durable storage and restart.
SCRAM configuration tests do not prove an actual SCRAM broker login.

This candidate does not approve production registration, wallet custody,
broker/importer configuration, V1 reconciliation, enablement, or deployment.
