# V1 Futures retirement: held cutover and evidence review

**NO-GO for production activation.** This runbook and the read-only retirement preflight do not start a service, supply authority, retire V1, or enable V2. A stopped/restarted PID is not a zero-inventory export or a durable writer fence. No live user orders are test traffic.

Exact internal Futures contract keys, ASCII-sorted: ADA-BI2XUSD, AVAX-BI2XUSD, BI2X-BI2XUSD, BTC-BI2XUSD, DOGE-BI2XUSD, ETH-BI2XUSD, LINK-BI2XUSD, SOL-BI2XUSD, TAO-BI2XUSD, XRP-BI2XUSD. Every row is market type Futures. BI2X-BI2XUSD Spot has the same symbol and stays outside this migration. Preserve the existing platform feed; a BIUSDB label, demo endpoint or crypto index cannot substitute for the independently approved native BI2XUSD input.

## Release sequence

1. **Freeze legacy Futures, keep V2 public closed.** Establish collector-authority evidence of a persistent externally enforced V1 Futures fence plus one release/epoch and exact stopped legacy generation, with final durable flush and no in-flight writer/lease. Fence gateway and direct routes, backend/wallet permissions and writers, bot retries, liquidation/funding and queued conditional actions. Spot is outside this fence. The root-owned matcher hold is a useful additional floor, not enough by itself to protect a different or older binary.
2. **Collect and sign zero, don't assume it.** Owners obtain complete stable repeatable-read snapshots in each native source under the same already-enforced fence and before/after generation; pin each exact beginning/ending source head, raw export hash and official public key independently. Reconcile differences, delayed work and lookups until all rows are explicitly zero or hold/no-go. Do not cancel, flatten, unlock, replay, or transfer by inference. Any nonzero customer position requires an approved, rehearsed disposition or migration under its original economics; this candidate does not convert existing V1 lots and the retirement path requires verified terminal V1 state first. Missing tables, permissions, coverage, ambiguous market, unclassified states, or unequal heads are failures, not zero. Store raw evidence restricted to operators; this aggregate protocol exports no account, client, order, position IDs, secrets or signed raw records.
3. **Stage a pair at a time, never expose a subset.** Selectively use the held private recovery to compare exact signed wallet checkpoint, active writer generation, positive approved same-contract custody/limits, actual book reconstruction, expected mark and independently durable receipt/outbox. Record all-ten coverage for a single release/build/policy, not a mixture of demos or revisions. The BI2X lane needs same-ledger dedicated opening, cancel, funded supported close, recovery and publication plus its own real mark; read-only report is not an execution capability. Validate available supported exit for every new position and gate unsupported variants explicitly, rather than letting them fall to V1.
4. **Retire operational execution before public V2.** Preserve immutable V1 history, ledger/receipts, verified backup/checksums and exact prior held binary/config/restore inputs. Take a fresh aggregate and compare heads under the persistent fence. An independent, signed, monotonically advanced retirement decision must be enforced by ingress, engine and wallet so old Futures cannot match, fund, replay or silently reopen across a restart or binary rollback. Never drop tables, rewrite historical receipts, delete V1 records, or retire Spot. Prepare and health-check the explicit all-ten authenticated private/backend dispatch. Only after the full gate and authorized release is verified may one global public V2 dispatch change occur; no single-market public activation first. Verify routing and operator evidence without live orders; frontend publish stays separate.
5. **Abort vs recover.** Before a possible V2 write, only positive signed zero effects/wallet/outbox/held state permits stopping the candidate and restoring the prior *held* service. It does not itself clear the V1 fence. Any durable effect, unknown outcome, lost reply or absent proof is post-write: stop new exposure, retain holds, keep authorized cancels, funded reductions and receipt recovery for affected lanes, reconcile original IDs and restart forward from the latest verified checkpoint. No V1 handback or old binary may execute unless separately approved after fully reconciled V2 lots, order/fee/reserve/cash locks, liabilities, append-only receipt prefix and matching published/outbox cursors, and after revoking stale V2 writers. Old V1 remains operationally retired unless a separately reviewed handback explicitly changes that.

## Runtime configuration, independent authority and economic prerequisites

**Checked-in schemas are not deployed configuration or release authority.**
Keep public Futures V2 closed by default. The protected release anchor and
candidate bind the exact host, release/epoch, held contract roster and
independently approved candidate digest. Verify actual distinct least-privilege
wallet, journal, observer and gateway identities and grants, current wallet
writer generation/lease, signed recovery checkpoint sequence and snapshot
digest/signer, publisher lease, exact Kafka target, independent delivery/verifier
and close-policy pins. Production registration requires current nonce-bound
signed wallet/delivery evidence, signed recovery, caught-up journal and
verified fence. Healthy endpoints, a successful parse, local flags or fixture
proofs do not establish these facts. Verify actual deployment independently;
do not put credentials, signed raw records or account data into this runbook.

**Economics and initial Treasury custody.** Preserve approved normal fees and
account discounts, and require genuine supported, tested native settlement
before offering each exit mode. No general reduce-only behavior is implied by
a held private fixture. Ordinary clearing needs approved same-contract
noncustomer Treasury custody in BI2XUSD, not customer, Spot, unrelated
contract or insurance funds. First allocation requires independently reconciled
source and destination evidence, exact actor/contract/currency/release/epoch,
approved amount/cap and time window, exclusive empty receiving custody and
immutable atomic receipt. ABCD alone performs any actual Treasury funding
through the authorized Admin flow after the verified prerequisites; neither
this review, a migration nor an example creates funding or authority. First
allocation is not a top-up, reallocation or transfer-back capability. Missing,
insufficient or ambiguous funding/approval must refuse. Proposed/example
fee and limit values do not certify production settings.

**Release and rollback boundary.** Fresh QA of exact frozen integrated
artifacts using synthetic data and independent receipts is required. Prior
scoped PostgreSQL cold-close and matcher-restart tests are separate evidence,
not full canonical acceptance. Current-binary held rollback retains the
independently enforced durable writer fence and requires positive signed
no-write proof. Arbitrary older binaries cannot be assumed to enforce new
guards: external ingress/wallet/writer fencing must survive restart and
rollback. Durable or uncertain effects require hold and reconcile/recover
forward under the verified checkpoint. Do not authorize V1 execution, clear
the fence, retire Spot or publish frontend from this review.

See the existing protected matcher provision and registration sources and
the backend companion Treasury first-allocation and owned-opening binding
documentation for schema-level constraints; live configuration and funding
are separate evidence.

## Current-binary deny-only matcher checkpoint

If the separately protected sibling `/etc/bitdx/futures-v2-retirement`
exists, current matcher startup requires its root-owned `hold.json` to
decode to exactly the same complete typed hold as the primary
`/etc/bitdx/futures-v2/hold.json`. An absent, malformed, unprotected or
different primary with a retained checkpoint, or any invalid checkpoint,
refuses startup. The sibling cannot grant V2 authority, clear holds or
supply a generation/lease. No application path creates or updates either
file, and neither is provisioned by this change. Existing deployments with
no checkpoint retain their original primary-hold behavior; with both
directories absent the historical V1 default remains and live V2 stays
closed. Preserve the checkpoint independently throughout operations.

This is a current-binary additional denial floor, not monotonic generation
storage, not immunity to removing or rolling back both roots, and not
proof that older binaries enforce it. External durable ingress, wallet
and writer fencing remains mandatory across rollback.

## Sources and limits of the collector

- **Engine:** engine_state_orders (strictly scope Futures; open matchable and stop/attached conditionals), engine_state_positions (open and liquidation pending), engine_state_meta (final flush and generation), missing settled effects/engine_state_fills, client_order_reservations pending (link exact validated order market/contract or record unattributed). A mutable dashboard/cache is not a substitute.
- **Wallet:** canonical backend lock/effect/hold records, independently reconciled to engine reservations and pending ledger/liabilities using exact raw atom units. The existing engine_state_reservations and LockedBalances() shape are account+market+asset, **not contract attribution**. If they cannot prove split, only verified global V1 Futures zero allows those unallocated buckets to be zero; nonzero/unknown cannot be allocated to any symbol by guess. Never count V2 clearing custody or Spot as V1, or subtract one customer hold from another.
- **Journal/queues:** pending and blocked settlement_journal (scope from validated canonical payload or unattributed), non-done attachment_outbox (including deferred pending/installing/blocked), unsettled funding/protection, pending_backend_sync (no contract column), durable outbox/Kafka/consumers with unacknowledged business effects, pending bot/request retries. Applied history is preserved. Empty local outbox or an empty broker producer queue is not independent delivery/consumption evidence; prove all reviewers' horizons. The approved stopped fence must cover any background source not modeled by these local tables.

A cross-source direct production exporter is intentionally not provided: no reviewed shared generation fence, completeness mapping and independent native exporters are available in this candidate. In particular, three stand-alone SQL reads and an operator signature would not make inconsistent stores simultaneous. The interface below accepts independent already-produced proof; it cannot make it truthful or inspect current production head ahead of it.

## Local read-only verifier

`matching-engine --futures-v2-retirement-preflight --pins OPERATOR.json --pins-sha256 OUT_OF_BAND_APPROVED_SHA --bundle EXPORTS.json`

Pins bind release, epoch, positive legacy generation, persisted fence hash, fenced time, expiry, and ordered engine/wallet/journal pins (independent public key, exact source head and raw aggregate JSON SHA-256). Each base64 envelope body is canonical Go JSON for the typed aggregate and signed with Ed25519 over domain `BITDX_FUTURES_V2_RETIREMENT_AGGREGATE_V1\\n` followed by its exact raw body. Both independently pinned source heads and both generations must be equal before/after. All fixed keys explicitly present and zero, and all ten exact per-contract rows plus unattributed counters. Unknown/null/missing/duplicate fields, wildcard keys, incomplete evidence, substituted heads, signatures, or shared signing keys refuse. Sources observed after fence, no future timestamps, at most five minutes old at verification. Pin a new packet instead of editing it or calculating its expected digest alongside an untrusted bundle.

Exit 0 only prints a bounded aggregate review report with both retirementPerformed and v2ActivationPerformed false. Verify the current persistent fence separately before any deployment decision. Exit 1 refuses proof; exit 2 refuses arguments. No service or network initializes.

## Optional pinned engine projection correlation

The same offline command additionally accepts the pair `--engine-evidence FILE`
and `--engine-fence-pins-sha256 OUT_OF_BAND_APPROVED_SHA`. The evidence file
contains the canonical JSON encoding of `retirementEngineEvidence`: the
existing exact engine-fence pin bytes, signed fence and unsigned,
engine-source-only count export. Use independent fence pins distinct from
all three signed aggregate-source keys. The engine aggregate's pinned head
and observation time must match the signed fence and count projection, with
the same release, epoch, fence and legacy generation. All ten rows and
the unattributed row must be present and every count must be zero, including
the collector's supplemental unresolved engine journal count. No wallet,
delivery, pending protection/funding, or bot source is inferred from engine
counts. The packet cannot prove that a read happened, nor establish/advance
a writer fence; obtain it through the already approved engine read process.

The expected digests must be provided from genuine independent approval; the
command cannot establish their custody, and distinct verification keys alone
do not prove independent operators. The correlated status is a stronger
offline consistency review of the supplied pinned projection, not retirement
or activation. Both decision booleans stay
false. The original signed-only review remains available and does not imply
count correlation. Neither path authorizes a listener, wallet action, V1
handback or release; a real persistent current fence and independent source
operation evidence remain necessary.

## Exact remaining implementation and validation

1. Production-bound native aggregate exporters and persistent fence/orchestration with one stable legacy generation. The current new verifier is only an offline bounded readiness predicate.
2. Register the compatible normal matcher/backend all-ten protected composition: checked-in matcher 1232439 stages but never binds a V2 mutation listener; BI2X read-only recovery does not construct a full live lane. Checked-in normal wallet/backend d410e2d leaves the gateway provider nil and validates stock markets only. It rejects BI2X. Add explicit separate live-authorized role/config and exact receipt/readiness endpoints before allowing public routing. Do not substitute the lab keys, export, fixture producer or a bypass flag.
3. Separately receive real authoritative custody/limits, deliberate exact BI2X feed evidence, writer and lease, application grants/mTLS/receipt recipient and aligned release. Rehearse only the missing combined path on frozen binaries with synthetic data: one persistent fence across arbitrary restart, partial proof denies all ten, a new V1 attempt is blocked at ingress and wallet after restart, Spot still works, independent receipt proof plus no-write abort and ambiguous/post-write recover-forward. Do not repeat already passed standalone guards merely to imply live readiness.
