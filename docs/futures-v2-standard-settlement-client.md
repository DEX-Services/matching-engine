# Private standard Futures V2 settlement transport

This is an unregistered matcher client for the initial ordinary Isolated Limit
GTC settlement contract in the standard wallet. It does not register a market,
create or renew a lease, restore a wallet-backed Book, implement liquidation or
ADL, move collateral, or enable the standard matcher V2 startup flag.

- Only the exact scoped reserve, cancel or native-execution proof command can
  travel to the configured HTTPS wallet path. No incident/window, IOC, recovery,
  read, or financial-admin paths are accepted. The field order and optional
  fields must match the wallet's canonical JSON ABI.
- An explicit dedicated trust root and exact service certificate DNS/IP name
  are required. The verified TLS peer must also have the assigned wallet URI.
  The local writer certificate must bear the assigned writer URI. The wallet
  must map this certificate to the writer and check the exact contract lease
  inside its authoritative transaction, including for idempotent replay.
- The client does not read process tokens or use a shared V1 engine secret,
  follow redirect or proxy settings, use a lab or ordinary V1 fallback, or
  print the lease token. Configured keys are not serializable by this type.
- A receipt is accepted only for the exact request digest, identity, outcome,
  original proof references, and writer epoch. A verified current writer can
  recover an older immutable epoch only as an explicit exact replay. Unknown
  outcomes may retry once with identical canonical bytes, key, and proof.
  A rejection after an unknown attempt never proves the original did not commit.
  The caller must freeze/reconcile ambiguous exposure, not generate a new ID.
- A loopback server with disposable mTLS credentials exercises the actual Go
  HTTPS client. A fixture dropped the response and confirmed byte-identical
  replay. This is transport verification, not production certificate issuance,
  standard wallet posting, matched-order read models, or deployment approval.

### Private recovery snapshot

`Client.ReadRecovery` reuses the same pinned server/worker mTLS identity and
current exact contract lease but posts only to the private
`/internal/v2/futures/recovery/snapshot` endpoint. It requires separately
approved exact release/epoch, operator approval, checkpoint reference,
sequence, snapshot SHA-256 and Ed25519 verifier. It verifies signed exact
bytes, expiry, V1 drain, owned order and lot identities, lock/counter
invariants and one matching audited outbox record per included fill effect.
Stale, newer-unpinned, inconsistent, duplicate-field, crossed, partial or
unbounded responses yield no recovery snapshot. The returned outbox is
durable evidence, **not** confirmation of delivery.

The read path does not mount a matcher, admit orders, create a lease, or
authenticate authority for reserve/cancel or writes. To run the
cross-repository signed snapshot rehearsal on disposable PostgreSQL:

```sh
sh test/run-standard-wallet-recovery-native.sh /path/to/Dex-Backend
```

The script assembles an overlay on the backend's existing **test only**.
It exercises the actual private mTLS protocol with fixture certificates and
a partly filled owned order and position/outbox evidence, then proves a
cold PostgreSQL restart preserves the canceled order disposition. Neither
the backend checkout nor any deployment/configuration is changed.

## Individually approved publication reconciliation

The unmounted standard relay reconciles **references**, not market-data
payloads. Wallet recovery authorizes an exact signed checkpoint and exposes
the immutable effect ID, Trade ID, candidate digest and wallet command
digest together. Detached Book rows and callers' copies of the snapshot are
not delivery evidence; the relay uses only the private verification result.
The recovery outbox is a set. It is sorted by effect ID for comparison, not
to claim causal event or execution-time ordering.

A different publisher lease must explicitly approve that contract, release
epoch and exact checkpoint hash. A durable receiver must authenticate the current
grant and commit one reference keyed by both effect and Trade ID before providing
an exact, durable acknowledgment. Only after durable acknowledgments does a
separate, fenced compare-and-set advance the checkpoint cursor. Recovery sets
cannot lose or replace already confirmed effects. A restart, publication
generation change or lost reply does not change the economic reference ID.
An HTTP send, Kafka write acceptance or WebSocket write alone is not the
receiver contract.

The native recovery test also runs the actual matcher relay against a
disposable PostgreSQL receiver, which checks each reference against the
canonical audited wallet outbox. A receiver COMMIT precedes an intentional
relay process exit before ACK or cursor write. PostgreSQL restarts, an
independent replacement publication grant is bound to the next signed
checkpoint, and a fresh relay reconciles the original acceptance, denies the
old grant, and advances the cursor with exactly one logical fill reference.
The fixture schema and workload are synthetic. Standard startup remains
disabled; no actual broker, WebSocket delivery, approved operational receiver,
payload retrieval service, live writer/custody evidence or capacity/ordering
guarantee is established by this test.

## Private owned order admission and native opening proof

The separate private owned-authority client carries an independently issued
gateway ticket only on admission. It verifies the exact canonical reserve
receipt's order/effect, stored command digest and original writer generation;
an empty commitment or mixed response is unknown, not a funded admission.
RESTING/FILLED placement seals bind the exact deterministic owned order ID and
version. Opening preparation binds the actual native Book candidate, canonical
candidate bytes, the deterministic effect and derived evidence ID. Preparation
is not execution or a publish acknowledgement.

The payload's release epoch and the header's writer lease generation are
independent. The native fixture uses release epoch 11 with writer generation
14, then uses a replacement private endpoint and generation 15 to replay the
original generation-14 reserve. This is an isolated single-host test. An
independent canonical wallet procedure commits the precise Book-generated
effect after the matcher has stopped before accepting/publishing it, and only
then can the next owned call verify the final placement seal. Normal matcher
initialization still does not use these write clients: operator-issued gateway
capabilities, the complete canonical authority provider, live custody, signed
held-market migration, and the approved publication destination remain
separate prerequisites.

## Private publication attestation journal transport

The standard relay transport uses a dedicated, explicitly pinned publisher
mTLS identity and separate publisher headers. It is not configured by startup
and does not accept settlement credentials in that API. Each returned
opening event must match both exact journal bytes/digest and the signed
wallet snapshot's committed effect, trade, candidate and wallet command
digests. The cursor is scoped to the configured release and recipient; its
numbers describe intake/reconciliation, not market chronology.

The relay may preserve exact event bytes locally across interruption.
Reopening that archive requires a fresh signed and independently pinned wallet
checkpoint proving the same effect. Acknowledgment conveys only an existing
external attestation reference and digest. Only the separate destination
evidence authority can provision that record. A withheld reply is unknown,
not a successful delivery or proof of failure; a successor may replay exact
evidence using its own approved grant. The response proves the internal
journal recorded the attestation, not that this transport delivered a trade.

The native test keeps the initial refusal while destination evidence is absent,
then withholds the response after the independent attestation is recorded,
restarts PostgreSQL and the client, rotates the publisher grant and verifies the
original acknowledgment, recipient cursor and absence of a duplicate. It also
refuses a different recipient, old grant and revoked database capability.
Canonical wallet data, destination evidence and keys are synthetic fixtures.
No real broker, delivery verifier/importer, external WebSocket recipient,
production authority or active matcher lane is established.

## Actual isolated Kafka delivery and durable receipt

`test/run-isolated-kafka-publication-native.sh` takes a separately verified,
temporary Apache distribution, starts one numeric-loopback KRaft broker and
disposable PostgreSQL, and tears them down. No legacy bus or deployed Kafka
configuration participates. The sender accepts only a journal event already
bound to signed wallet evidence and writes the exact bytes with a stable
effect key and payload digest; synchronous RequireAll returns a physical
Kafka location, not a consumer attestation. The independent observer fetches
read-committed at the exact approved cluster/topic/partition/offset, checks
broker watermarks, key, headers and bytes, then uses an append-only durable
receipt store before signing. A separately pinned verifier key authenticates
the receipt before the native fixture imports it.

Two physical Kafka records may refer to the same effect: this is at-least-once
physical publication, with one logical PostgreSQL receipt per scope/effect.
The native test reads offsets 1 and 0 after broker restart and returns the
same original signed receipt after a Kafka and PostgreSQL restart. The
optional `BITDX_KAFKA_COMBINED_BACKEND` fixture starts from actual native
canonical owned BTC wallet settlement, uses the private journal, real
Kafka and a separate consumer database role, and reconciles one lost
acknowledgment after wallet PostgreSQL and grant restart. This is not a test
of normal public `/order`, deployed Kafka/ACLs, production custody,
multi-replica durability, capacity, or market activation. The transport
refuses nonloopback and legacy topics and is not mounted by standard startup.

For the stronger disposable composition set `BITDX_KAFKA_COMBINED_GATEWAY=1`
with `BITDX_KAFKA_COMBINED_BACKEND` pointing at an approved test checkout
that provides the native signed gateway handoff fixture. The test opens the
same internal `/order` authentication and held-market dispatcher on loopback,
but supplies a test-only, placement-only BTC Isolated Limit GTC lane.
It starts from an exact independently signed empty wallet Book and current
native fence. The request carries its own independently issued ticket; a
different account, ticket, or amount cannot reuse it. The native Book accepts
the crossing only after the private wallet committed the real receipt and
recorded the canonical outbox. The existing broker fixture takes that exact
trade through a separately verified consumer receipt and cold acknowledgment
reconciliation. This does not mount a production provider or public user
gateway, and tests no production credentials, balances or broker access.
