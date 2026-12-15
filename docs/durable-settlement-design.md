# Durable order idempotency and settlement recovery — design

Status: **design only, not implemented.** Nothing here is deployed. Crash
safety is not claimed by this document; each section states what is and is not
covered by tests.

## 1. Current source of truth (verified in code)

| State | Where it lives today | Durable? |
|---|---|---|
| Order book (resting orders, quantities) | `matching-engine` memory (`internal/orderbook`) | No |
| Ledger balances and locks | `matching-engine` memory (`internal/risk/ledger.go`) | No |
| Positions (futures) | `matching-engine` memory (`internal/settlement/futures.go`) | No |
| Reservations | Engine ledger locks, mirrored to backend via `LockIdempotent`/`UnlockIdempotent` | Partly (backend) |
| Settled balances | Backend Postgres (`Dex-Backend`), written by `/internal/balance/spot-settle` and `/internal/balance/credit` | Yes |
| Orders and trades | Engine persistence writer (`internal/persistence/writer.go`) into Postgres `orders`/`trades` | Yes, asynchronous |
| Order idempotency | Engine in-memory registry (`internal/idempotency`) | **No** |

Conclusion: the engine is **not** a durable source of truth. On restart the
engine's ledger is rebuilt from backend Postgres by `Backfill`
(`internal/backendclient/backendclient.go:353`). Backend Postgres is the durable
source for balances; the engine's in-memory state is a cache that must be
reconstructed.

## 2. Transaction boundaries (verified)

Settlement of one trade currently runs in this order:

1. Engine ledger changes (`risk.Txn`, held under `Ledger.mu`) — in memory.
2. Ledger commit (`Txn.Commit`) — in memory, not durable.
3. Backend write (`SettleSpot` / credit calls) — durable, **after** step 2.
4. Book update and events — in memory, then persistence writer (async).

Consequences:

- A process stop after step 2 and before step 3 leaves backend balances behind
  the engine ledger. On restart `Backfill` restores the **backend** balances,
  so the trade effect is lost, not doubled. This is a **lost fill**, and it is
  not tested.
- A backend failure at step 3 after commit leaves the in-memory ledger ahead of
  Postgres until restart. Current code logs and continues for fee routing.
- The `spot-settle` endpoint has **no idempotency key**
  (`Dex-Backend/internal/api/wallet.go:1215`). A retry of a trade that already
  applied would apply it again. The fee step is best-effort there.

Adding a unique key or an outbox alone does not fix these. The ordering of the
durable effect relative to the in-memory commit has to be defined, and each
effect must be idempotent under replay.

## 3. Durable records (target)

Required before any crash-safety claim.

- **Order record** (`orders`, Postgres): `id`, `account_id`, `client_order_id`,
  `request_fingerprint`, `status`, `created_at`. Unique on
  `(account_id, client_order_id)` where `client_order_id` is not null.
- **Settlement effect record** (new table, `settlement_effects`): unique on
  `(trade_id, effect_kind, account_id)`, where `effect_kind` is one of
  `buyer_debit`, `seller_credit`, `buyer_fee`, `seller_fee`, `position`. Holds
  the amount and state `pending|applied|failed`.
- **Trade record** (`trades`): unique on `trade_id`. Written only after all
  effects for the trade are `applied`.

## 4. Unique keys

- Orders: `(account_id, client_order_id)`.
- Settlement effects: `(trade_id, effect_kind, account_id)`.
- Backend settle calls: `Idempotency-Key = trade_id` plus effect kind, checked
  against `settlement_effects` in the same database transaction as the balance
  change.

## 5. State transitions

Order (durable): `accepted → (rested | filled | cancelled | rejected)`. A retry
with the same key returns the stored state. A retry with a different
fingerprint returns `409 Conflict`.

Effect: `pending → applied` (in the same DB transaction as the balance change)
or `pending → failed` (no balance change). `applied` is terminal and is never
re-applied.

## 6. Replay order

On restart the engine must:

1. Rebuild balances from backend Postgres (`Backfill`).
2. Load orders and trades that are not terminal.
3. For each trade with a `pending` effect, re-issue the effect with the same
   `Idempotency-Key`. The backend returns the stored result if already applied.
4. Rebuild the book from open orders only after effects are resolved.

## 7. Crash boundaries that must be tested

Each boundary needs a test that stops the process (or injects an error) and
checks ledger, positions, reservations, book and events after replay:

- B1: before ledger change.
- B2: after ledger change, before any durable write.
- B3: after backend write sent, before acknowledgement is read.
- B4: after backend acknowledgement, before book update.
- B5: after book update, before event publication.
- B6: after event publication, before persistence writer flush.

Status: **none of B1–B6 is tested.** Current in-memory tests cover ordering
inside one process only (see `internal/matching/fok_settlement_test.go` and
`internal/settlement/spot_batch_test.go`).

## 8. Client order ID policy

- Protected submissions require a stable `clientOrderId` (1–64 characters of
  `[A-Za-z0-9._:-]`, validated in `cmd/engine/submit.go`).
- A retry reuses the same ID. A different order under the same ID is a
  `409 Conflict`.
- Requests **without** an ID are **not protected**. They are processed as new
  orders on every submission. This must not be described as protected.

### Caller inventory (no caller sends `clientOrderId` today)

| Caller | Path | Sends ID today | Migration |
|---|---|---|---|
| Dex New Frontend | `src/lib/apiClient.ts` → backend → engine | No | Generate one ID per form submission; reuse on retry |
| Dex-Backend trade API | `internal/engineclient/trading.go:229` | No | Accept from frontend and pass through; generate if absent |
| Dex-Backend attached orders | `internal/engineclient/trading.go:65` | No | Same ID for parent and attached legs, with suffixes |
| Bots | `bots/internal/engine/client.go:252` | No | Generate per intended order; persist before submit |
| PropFirm live engine | `PropFirm Backend/internal/liveengine/liveengine.go` | No | Same as bots |
| Market makers (engine internal) | `cmd/engine/main.go` MM replace | Internal, not HTTP | Own key scheme; not covered by `/order` dedupe |
| Dex-Backend loadtest / qaharness | `cmd/loadtest`, `cmd/qaharness` | No | Test tooling; generate IDs |

Until every row above is migrated, the engine must report unprotected
submissions as such (log field `dedupe=none`), and the frontend and bots must
not be described as protected.

## 9. Implementation order

1. Backend: idempotency key on `spot-settle`, with fee routing as recorded
   effects (Dex-Backend). Tests for replay of the same key.
2. Backend: unique index on `orders(account_id, client_order_id)` and a
   fingerprint column; outcome lookup endpoint.
3. Engine: outcome lookup on restart; durable settlement journal.
4. Engine: B1–B6 crash tests.
5. Caller migration (section 8).

## 10. Remaining risks (current state)

- Dedupe is in-memory; a retry after restart or after 24h re-executes.
- No caller sends an ID; protection is inactive for all real traffic.
- Ledger commit precedes the durable write; lost fill possible on crash.
- Crash boundaries B1–B6 are untested.

## 11. Status update (2026-12-15)

Resolved since the first draft:

- `spot-settle` now carries `Idempotency-Key: spot-trade:<tradeID>`
  (engine commit `362ca56`). The backend side (`SettleSpotTradeIdempotent`,
  `9743970`) checks and records the key in the same transaction as the
  balance change, and fee routing is keyed and fail-closed. The backend
  tests were **not run**: they need a Postgres instance (`POSTGRES_SERVICE_URI`),
  and no isolated instance was available.

New finding: trade IDs are per-process UUIDs (`orderbook/book.go` `buildTrade`,
`tradeIDFunc`). The key therefore protects retries within one engine run. After
a restart, the same fill is re-matched with a new ID, so it is not protected.
Closing that gap requires the durable fill journal below, not the key alone.

Still open, in order:

1. Durable order record keyed by `(account_id, client_order_id)`, with the
   fingerprint stored. It must be written before matching starts. Until then,
   outcome lookup after restart is not possible.
2. Durable fill journal: each fill is recorded as intent before the ledger
   change, and marked applied after the backend acknowledges. Replay after a
   crash re-applies only entries that are not marked applied, using the stored
   trade ID as the backend key.
3. Multi-fill FOK across recovery: the journal stores the whole plan as one
   record. Replay either completes every fill in the plan or rolls back all
   of them. Partial replay of a FOK plan is not permitted.
4. Rebuild order: ledger and positions from the backend source of truth on
   startup, then book from open orders, then events re-emitted from the
   journal. Events are derived state and are never the source of truth.
5. Crash tests at B1–B6 need the durable store above, so they cannot run
   until a test database is available.

Limitations as of this update: no caller sends a client order ID; the
engine's journal and order store do not yet exist; crash safety is not
claimed.

## 12. Synchronous client-order reservation (implemented)

Source of truth for order idempotency: the `client_order_reservations` table in
PostgreSQL (`internal/clientorder/postgres.go`), keyed by
`(account_id, client_order_id)`. Each row stores the request fingerprint, state
(`pending` or `done`), the order ID, the HTTP status and the response JSON.

Flow on `/order` and `/attached-order` when a client ID is supplied:

1. Validate the ID (`^[A-Za-z0-9._:-]{1,64}$`) and compute the versioned
   fingerprint (`v1:<sha256>`, `internal/clientorder/fingerprint.go`). Numerics
   are fixed-point, so `1` and `1.000000` are equal. Every behavior-changing
   field is included, plus attached and TP/SL details.
2. `Reserve` runs `INSERT ... ON CONFLICT DO NOTHING` before matching. Only the
   claimant matches. A loser reads the row:
   - same fingerprint, `done`: replay the stored response;
   - same fingerprint, `pending`: 409 (in progress or crashed);
   - different fingerprint: 409 (conflict).
3. If the DB write fails or its result is uncertain, the order is not matched
   and the response is 503.
4. `Finalize` marks the row `done` after matching. If it fails, the response is
   500 and the row stays `pending`. The caller must not resubmit under a new ID.

Outcome replay: a finished reservation stores the original HTTP status, the
response body (`response_body`, the exact bytes returned, including attached TP/SL
results and trade IDs), the order snapshot and the error text. An identical retry
returns the stored status and bytes and never re-runs matching. A `done` row with no
stored body (legacy) returns 409 and is never resubmitted. A `pending` row is never
converted to success from an `orders` row alone. Its outcome is authoritative only
once `Finalize` has written it.

Restart recovery: `PendingReport` is read-only. It lists pending rows and whether
an `orders` row exists, but it never marks a row `done`. An `orders` row alone
is not an authoritative outcome; it can be partial or rejected, and it does not
hold the response. Pending rows stay pending until an operator reconciles them,
and retries get 409.

Fail-closed startup: if PostgreSQL is missing or `VerifySchema` fails, the
engine uses the `Unavailable` store. Requests with a client ID get 503 and are
never matched. Requests without an ID are unprotected and keep working.

Schema ownership: `VerifySchema` (replacing `EnsureSchema`) is read-only. It
checks that the `client_order_reservations` table exists with its primary key
and creates nothing. The table is created only by the reviewed migration
`Dex-Backend/docs/migrations/draft-client-order-reservations.sql`, which is not
applied to `dexdb`. A missing table therefore fails closed instead of being
created silently at startup.

Startup audit (verified 2026-12-15):
- `persistence.Migrate` runs at every engine start (`cmd/engine/main.go`). It
  executes `CREATE TABLE/INDEX IF NOT EXISTS`, `ALTER TABLE ... ADD COLUMN IF
  NOT EXISTS` on `orders`, `trades`, `pending_backend_sync`, and
  `CREATE UNIQUE INDEX IF NOT EXISTS events_symbol_seq`. Its error is discarded.
  This was an uncontrolled schema change on every restart.

Schema startup behavior (current):
- `ENGINE_APPLY_SCHEMA=1` is the only way `persistence.Migrate` runs. Without
  it, startup never executes DDL. This is an explicit, reviewed action.
- Without that flag, `persistence.VerifySchema` (`internal/persistence/verify.go`)
  runs read-only. It checks the required tables and columns
  (`orders`, `trades`, `events`, `pending_backend_sync`, `event_outbox`) and a
  valid unique index `events_symbol_seq`. Any failure is listed by name and the
  engine exits before serving traffic.
- `ENGINE_APPLY_SCHEMA=1` is set only for a deliberate, reviewed migration run.
  It is not a normal service setting.
- Tests (`PERSIST_PG_TEST=1`) cover: current schema passes; missing table
  fails without creating anything; dropped column is named in the error.
- Deploy risk: before restarting against `dexdb`, run the verify check
  read-only. A schema that fails verification stops the engine on purpose.
- The reservation store is set up only after `Migrate` returns. A `Migrate`
  failure does not stop startup.
- Real-binary check (Postgres unreachable, `POSTGRES_PORT` closed): the engine
  logs "postgres disabled", serves HTTP on :8080, and returns 503 for a
  protected `/order`. `/orders` for that account returns an empty list, so no
  order was created. A no-ID order is rejected by the risk check because no
  backend balances exist in that run.

Controlled migration plan (not applied):
1. Move every `Migrate` statement into reviewed, versioned migration files.
2. Run them as an explicit deploy step, with `schema_migrations` tracking, and
   fail the deploy on error.
3. Have the engine startup only verify required tables and fail closed.
4. Before applying any index, check for duplicate keys with a read-only query,
   and apply concurrent index builds outside a transaction with an
   `indisvalid` check afterwards.

Limits: trades are not replayed from the store, attached replays do not return
leg IDs, and attached legs have no separate idempotency key. The migration to
callers is not complete; requests without an ID are unprotected.
