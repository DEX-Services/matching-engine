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
private Book observes the actual ordered FIFO maker identities, owners,
price, available quantity and expected fill quantity before the canonical
reserve. The current backend held-opening response supports at most 64
trade IDs. Reject a new crossing exceeding that existing transport bound
before any wallet write; a smaller order remains admissible even if there
are more than 64 crossing makers. The preview creates no trades or
economic plan, and exact persisted placement replay is checked first.
After submission, compare the actual committed Book trade sequence and
taker filled quantity to the observed sequence, not just the count. A
post-submit mismatch holds the lane with an unknown outcome for original
identity reconciliation. Keep the bounded actual returned reservation and
fill-receipt identities, and distinguish independently confirmed effects
from receipts whose confirmation is unresolved. Clear this lane-local
evidence only after exact canonical placement sealing and current-fence
verification. It is not a second durable store; the existing canonical
wallet/effect records remain the source across restart.

### Versioned extended owner-mode wire and mirror observation

The separately versioned V3 codec is shared with the backend. Version 2
commands and the ordinary private GTC route are unchanged. V3 binds the
same deterministic owner/client order namespace, exact scope, protected
policy/custody references, source/Book heads, maker versions and effect
identities, price-time ordered fills, and original V3 stored receipt bytes.
It distinguishes immediate IOC fill plus terminal remainder disposition,
FOK full execution or no-effect refusal, post-only rest or no-effect
crossing refusal, bounded market IOC with explicit protected directional
price bound and maximum price, and immediate reduce-only with an exact
opposite-side lot/version and no growth or flip. Resting reduce-only,
conditional triggers, Cross, BI2X and other products are not introduced
by this contract.

The protected private matcher can compare the candidate against the
actual serialized owned mirror, including the exact best opposing price
for post-only and the actual matchable quantity for an unfillable FOK.
A favorable SHORT price outside the approved maximum is not silently
skipped. This is an observation only: the mirror has no authoritative
wallet versions, head or lot/custody proof, and the observed plan can become
stale after the lane lock is released. Codec validation and matching the
mirror do not authenticate a policy or demonstrate any database commit.

The dedicated opening ledger now defines a separate original-outcome
reader. Its unsigned raw read links the immutable same-transaction original
outcome, original post-source and post-Book bytes, pre/post sequences and
hashes, and independently observed current heads. A separately admitted
recovery signer must sign the exact domain-separated version-3 manifest
and original read digest. The independently approved current checkpoint,
heads, writer/lease commitment, signer and expiry pin must not come from
that unsigned response. The protected recovery role must have custody
separate from actual owner, maker, policy and pre-checkpoint authorities;
a distinct key reference alone is not organizational independence. The matcher verifies the exact original opening
receipt membership, actual typed Book/custody/lot rows and source decision
and outbox membership; outbox identity is not broker delivery. The original
idempotency replay can be read-only after later activity, but cannot restore
an old image. Fresh private Book reconstruction requires the exact original
immediate-post image to still match the current separately approved head,
followed by the actual native price/FIFO/index readback and an unchanged
second exact native read before adoption. Cancellation and paired close
now use a distinct typed action/receipt and separate signed exit recovery
domain, binding original action/effect/plan and raw JSONB receipt bytes
to the independently approved current checkpoint and exact native
pre/post/current source and Book image. Native cancellation releases only
the actual canceled resting remainder, not earlier opening lots. Recovery
checks the canceled order absence and exact receipt/custody; preservation of
all earlier lots is enforced by native same-transaction SQL, not an
independent comparison with an enumerated pre-image. Whole/final
close requires the two consumed lots absent; a nonfinal partial close
requires actual active residual lot identity/version and exact stored
quantity/basis/risk/fee from the original native slice. In particular
the residual basis is never recomputed from entry price. Original exit
replay may return the immutable receipt under a new current independent
observation, but cannot adopt the historical image. No new exit role
transport, signer, order action or live handler is installed here.

No V3 mutation listener or executor is mounted. A real implementation
must admit the protected owner intent in the same V2/V3 idempotency
namespace, atomically revalidate all current independent heads, policy,
custody and exact lot/maker versions, persist reserve/fill/remainder
effects and original V3 outcome together, and return durable exact
receipts under the current fence without repeating partially observed
effects. No planning fixture, V2 receipt reconstruction or legacy
fallback provides this authority.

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

Before returning any dispatcher, preparation verifies the complete actual
restored private Book against the approved ordinary recovery projection:
both sides' price order, per-price FIFO CreatedNS/ID priority, exact order
and owner terms, filled/remaining quantity and status, closed membership
and both native reverse indexes. A partial, extra, malformed or reordered
mirror does not install a writer. This check does not infer wallet versions,
held balances or an authoritative current V3 source head, and cannot turn
the startup LIMIT_GTC snapshot into a post-commit V3 recovery.
Preparation rechecks every recovered writer after this final readback.
An error cancels preparation and
closes every partially opened Book and transport. Held contracts keep a
deny route, never V1; non-enrolled contracts retain their prior V1 route.
Closing a prepared candidate also refuses new held requests. This lifecycle
was tested with signed disposable evidence and a separate fixture authority,
not production proofs. A read-only recovery snapshot can support the
eventual provider, but cannot replace authenticated gateway admission,
canonical reserve/cancel/placement and execution ownership proofs, or
authoritative outbox acknowledgement.
