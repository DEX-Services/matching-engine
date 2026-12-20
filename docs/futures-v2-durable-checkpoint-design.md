# Durable Futures V2 checkpoint design

**Design only. Do not enable V2 on this basis.** Signed v3 paging solves the isolated HTTP response limit. It does not bound database restart work across unbounded history: the verified builder still compares historical order and lot generations, recomputes the per-market audit digest, and sends every receipt. Storing v3's response in a table would move the failure point, not clear it.

## Separate restart state from immutable audit

- Keep canonical command hashes, matching evidence, execution ownership, policy epochs, cash audit, terminal IDs and settlement receipts. Exact historical commands continue to replay through the existing trusted wallet route using their original effect IDs and payloads. If receipt lookup is needed, expose a scoped, operations-only lookup by exact effect ID, not a public history export.
- The restart projection needs live GTC orders, lot ownership and quantities, price/FIFO rank, valid versions, funded custody and actionable unresolved intents. It does not need every historical receipt. Prevent terminal ID reuse via durable uniqueness, not a map rebuilt from historical receipts. Preserve the separate V1/legacy grandfathering path.
- Use a new explicit protocol version. Its sealed manifest distinguishes symbol, epoch, checkpoint identity, owner fencing generation, active-state counts and digest, verified scope revision and prefix commitment, and the separately reconciled unresolved-intent count. Refuse silent fallback to an incomplete v3 response.

## Schema and authority for an opt-in migration

| Table | Required authority and purpose |
| --- | --- |
| **futures_v2_scope_head** | One row per market and schema epoch. The wallet writer locks it and verifies the active owner generation before appending an effect. Stores the last scope revision and current chain hash. |
| **futures_v2_scope_journal** | Append-only per-market revision and unique effect ID. Each prior/new hash commits to the canonical command, original receipt hash, proof claim and cash audit. Write this and the scope head in the same transaction as wallet effects. Do not use a global identity sequence as proof that a prefix is complete. |
| **futures_v2_checkpoint** | Immutable header keyed by market, epoch and base revision. Stores base chain hash, fence generation, rules/codec version, projection count/digest, and independently authorized checkpoint identity. |
| **futures_v2_checkpoint_active_orders/lots** | Immutable, normalized rows linked to the header, including order priority and owned position raw-amount generations. Keep projection retention separate from immutable financial audit. |

Runtime roles must not be able to write journal or checkpoint rows directly, truncate or replace them, or change their immutability. Match-evidence, incident and settlement writers either participate in the same sequencing contract or must be excluded by a verified fence for the checkpoint and readiness handoff. The current tagged test fixture intentionally permits direct synthetic evidence writes. Its active proof, cash, and custody checks cannot be dropped. Trusted owner roles, generation handoff and deployment grants require explicit operational approval.

## Atomic publication and bounded loading

1. Bootstrap from a fully verified history and actual wallet custody. Build from a fenced consistent view, then recheck the current head, epoch, unresolved work and custody under writer authority before atomically publishing the header and all constituent rows. Waiting for an advisory lock after taking a repeatable-read snapshot does not make that snapshot current. Retain original receipts and audit.
2. Restore in quarantine under a new exclusive fencing generation. Verify header version, completeness and digest and replay at most the configured tail plus one from the scoped revision lineage. Recheck current active row generations, wallet custody and unresolved proof before sealing. Treat missing, wrong-owner, damaged, cross-symbol or over-limit data as a fence; an older checkpoint is usable only when it still supplies a complete, checked tail within bounds.
3. Hand only the complete signed active projection to the matcher. Hold the same owner fence through the final seal and readiness; the seal itself proves one database instant, not a lease. Reject stale writer generations at the trusted wallet boundary.
4. Rotate by verified tail depth and measure bounded startup, active projection size and worst-case failover before considering production. Do not drop historical audit, present partial depth, silently skip legacy rows, or trap existing exposure to stay below a metric.

## Native acceptance required

- Bootstrap and rollover across real wallet partial fills, FIFO, cancellations, live lot reserves and legacy grandfathering. Compare an independent full verified replay to the checkpoint plus tail.
- Crash before checkpoint commit or after commit/ACK loss; two independent matcher restores; corrupt, deleted and swapped rows; wrong epoch, signer or market; oversized tail; stale writer attempts and denied direct inserts.
- Late lower global IDs, new unresolved incidents, custody changes, funding/rounding boundaries and historical exact-effect replay. No duplicate or changed cash, no missing lot-owned reserve and no partial Book.
- An ordinary profitable or losing exit across different entries needs an independently approved and funded clearing leg. Recovery, future unrealized P&L and a debtor's fee reserve are not a funding source.
