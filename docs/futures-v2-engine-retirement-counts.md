# Offline engine retirement counts (not a retirement or activation verdict)

This new source component is not mounted in normal matcher startup and never
finds a DSN in environment configuration, starts a service, changes the
database, supplies signing keys, retires the V1 writer, or opens V2. It can
only compare existing canonical records supplied through an already approved
dedicated mTLS/verify-full read connection. Scope is the engine projection
alone, distinct from the signed retirement verifier, wallet and queue
authorities. There is no operator-facing secret-handling path in this change.

## Inputs, isolation and head

Provide the independently pinned engine fence public proof key, independent
exact pin-file SHA256, and separately signed engine source fence. This binds
engine release/epoch, legacy generation, exact sorted ten contracts, approved
DB name/TLS identity/dedicated reader, current writer-stopped fence digest
and expiry, precise generation's tracking start/final flush, and previously
approved source count-projection digest. The collector does not mint or sign
any evidence. Expected head must be obtained from the preceding independent,
approved fenced audit, never recomputed from this returned report to bless
itself. The head binds counts and the exact durable flush identity; it is not
a content hash of the full database and does not establish a writer stop.

The two PostgreSQL observations use separate read-only repeatable-read
transactions with a hard overall deadline. They compare the exact approved
source projection and checkpoint rather than using a repeat in the same
snapshot as a moving-head check. Missing tables/permissions, wrong generation,
RLS/views on reviewed canonical tables, inherited ownership, broad write
privileges to those tables, changed head, expired or incomplete proof refuse
the entire result. A stable read is not proof that old credentials/processes
cannot write afterward or from another node; that must be an independently
enforced live fence and is not implemented here.

## Optional engine source signing adapter (not a retirement verdict)

`collectRetirementEngineSignedAggregate` is an explicit composition entry
point for an independently approved exact read pool, signed source fence and
authorized separate holder of the engine aggregate signing key. Its separate
approved signing-pin JSON binds the exact signed fence and fence pin digest,
source, expiry and public key. The expected pin digests must be obtained from
actual independent approval; the helper cannot establish that custody itself.
It neither generates keys nor discovers a signer, establishes grants or reads
runtime credentials. The injected signer must authenticate and independently
authorize the exact engine-source body, sign the existing aggregate domain,
and honor the bounded context. The returned signature is checked against the
approved distinct public key; an expired or uncertain result is refused.

The existing read-only two-snapshot collector must succeed first. Only complete
exact engine projection rows, with every named and unattributed counter zero
including the supplemental unresolved engine journal count, produce the
existing v1 engine-source envelope and retain the unsigned projection. The
body binds the matched generation, source-head, actual read-start observation
time (followed by the verified successful second snapshot before signing) and
independently signed engine stop assertion. That assertion is specific to
the engine source, not proof of persistent external fencing; the engine
source does not attest wallet, delivery, or other journal scopes. Do not
manufacture other sources, treat the engine envelope as a complete bundle,
or assume independence merely from separate keys. The later verifier requires
its own independently approved aggregate pins and all three actual signed
source envelopes. No normal startup or listener calls this adapter; there is
no live retirement, V2 enablement, signer implementation or deployment.

## Measured scope, conservative unknown, and privacy

- Exactly ten Futures rows: canonical open working orders and STOP/attached
  conditionals, open positions including pending liquidation. Contradictory
  metadata in open records is counted as unattributed, not silently ignored.
  The identical-symbol BI2X Spot is not counted when it is consistently Spot.
- Missing settled IDs, malformed/unscoped legacy journal metadata,
  pending/blocked local settlement intents and pending client idempotency
  reservations are explicitly included in the aggregate unattributed bucket.
  A pending reservation's schema cannot safely establish a specific contract,
  and the projection never substitutes an analytics trade lookup. Pending
  journal is a supplemental count, not a certificate for journal/delivery.
- Physical wallet holds, fee/liability/collateral ledgers, background deferred
  protection and funding, backend-sync retries, broker consumers/receipts and
  bot queues are **not proved by this output**. They need independent native
  coverage; the engine collector deliberately never queries those stores.
- PostgreSQL returns only numeric grouped counts, no account, order,
  trade ID, wallet or raw JSON records. Errors suppress native payloads.
  Output is always unsigned, engine-only, with explicit unresolved sources.
  It does not produce any e0571ca signed all-source verdict.

Native no-PG-independent pure guard tests and the Sydney-only native test
verify count stability, exact held reference, conditional orders, unknown
rather than zero, isolated verify-full least-privilege PostgreSQL and
unchanged same-symbol Spot exclusion. Use the separate disposable seed
fixture only in the approved isolated host, not in production.
