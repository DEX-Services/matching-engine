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
