# Standard matcher Futures V2 order router

**Local transition component only.** The matcher still refuses all non-disabled
values of BITDX_FUTURES_V2_LIVE_MODE before touching infrastructure. Standard
startup supplies no held contract and no V2 writer, so the existing V1 order,
cancel and status routes behave as before. This does not authorize deployment,
migration, new trading, capital transfers or BI2X changes.

- Future enrollment requires an immutable whole-contract legacy hold with an
  independently reconciled V1 book, locks, positions, and journal. A held
  contract never falls back to V1, even when its V2 recovery or gateway proof
  is unavailable. Do not stop/start a held book via a runtime flag.
- An exact canonical symbol and market are required when a contract is held.
  The server-private V2 lane accepts isolated Limit intents only. New orders
  require a stable client order identifier; a quote budget and quantity cannot
  both be positive. Cancel and status require exact account and order identity.
  A drain disables new exposure, retaining scoped cancel, status and supported
  funded reduce-only operations. Product tick/lot, fees, solvency, collateral
  and exact reduction availability remain wallet/Book decisions.
- The old service secret is not V2 user authorization. V2 needs a separate,
  verified gateway assertion tied to the exact request, account and release.
  An explicit V2 assertion on an unavailable or unrelated lane never becomes a
  V1 order. No gateway signer or production verifier is installed in this change.
- The adapter must restore a sealed book with an independently scoped standard
  wallet writer. Wallet/Book operations enforce the current generation and
  return a durable, request-bound outcome. The router checks current authority
  before and after dispatch; an uncertain result does not authorize a new
  identity or legacy retry. This is not a substitute for transactional wallet
  fencing or a fenced durable publication outbox.

For a fresh native owned isolated LIMIT GTC placement, the serialized
private Book checks the actual matching-order FIFO maker count before the
canonical reserve. The current backend held-opening response supports at
most 64 trade IDs. Reject a new crossing exceeding that existing transport
bound before any wallet write; a smaller order remains admissible even if
there are more than 64 crossing makers. The preview creates no trades or
economic plan, and exact persisted placement replay is checked first. A
post-submit mismatch holds the lane for reconciliation. Other order modes
remain unavailable through this standard contract: a planning fixture or
the permissive reserve envelope does not implement their wallet settlement
or release authority.

The focused tests use authenticated synthetic requests and a real native Book
for opening, partial execution, order-status lookup and owned cancel. The test
adapter simulates epoch handoff and rewrites a private temporary fixture file
for explicit receipt and order restoration. It demonstrates no duplicate Book
order on the same identity after the fixture drops an acknowledgement. The test
does not move funds, exercise a real standard V2 wallet, or qualify deployments.
A real rollout still requires scoped wallet/Treasury authority, a secure gateway
signer and matcher writer transport, coordinated legacy V1 drain/rollback,
operational mark/feed proof, authenticated read-side/events/schemes, a
fenced outbox and approved staging rehearsal of the exact release pair.

### Standard startup preparation boundary

The no-argument service still requests a **disabled** dispatcher. It does
not load a V2 runtime provider, change any V1 hold, or accept active mode.
Candidate preparation is an internal standard-code entry, not a deployment
switch or CLI that opens trading.

An eventual trusted operator loader must supply each contract's out-of-band
approved manifest checksum, signed candidate evidence and separately bound
custody export. The exact set must match both the approved held-inventory
export and the already-constructed immutable V1-held registry. The
canonical read/write provider must independently authenticate the same
release, authority, workload and held custody; match the signed writer,
opaque lease commitment, Book digest and receipt/outbox head; and recover
all exact Book orders under that fence. Pending liability, unresolved cash,
unpublished effects, stale/current-head mismatch or any unavailable contract
keeps the whole candidate unavailable. Nothing from a local lease file or
from Redis substitutes for canonical wallet authority.

Before returning any dispatcher, preparation rechecks every recovered
writer after the final Book is restored. An error cancels preparation and
closes every partially opened Book and transport. Held contracts keep a
deny route, never V1; non-enrolled contracts retain their prior V1 route.
Closing a prepared candidate also refuses new held requests. This lifecycle
was tested with signed disposable evidence and a separate fixture authority,
not production proofs. A read-only recovery snapshot can support the
eventual provider, but cannot replace authenticated gateway admission,
canonical reserve/cancel/placement and execution ownership proofs, or
authoritative outbox acknowledgement.
