# Futures V2 release rehearsal

**Not authorized for production activation.** This is a narrow tagged rehearsal against the real standard-wallet schema and actual native matching Book, with disposable PostgreSQL and synthetic data. Normal engine and backend startup still exclude the rehearsal adapter/routes. Do not use this branch to switch on existing markets or to install migrations on live services.

## Reproduce

`./test/run-futures-v2-custody.sh -v`. Use the dedicated native PostgreSQL runner if testing only restart:
`./internal/futuresv2lab/run-native.sh -run TestNativeFuturesV2ReleaseRebuildAcrossMatcherProcesses -v`.

## What is intentionally implemented

- **Explicit admissions only.** Installing rehearsal tables or toggling the test endpoint does not allow a new reservation. A guarded same-transaction manifest requires exact account, fenced legacy generation, contract, canonical policy epoch, and unexpired approval. Open legacy orders/positions, blocked or in-flight effects, and unattributed locks are grandfathered rather than converted. Existing V2 reductions and exact replay do not depend on current intake approval.
- **Durable settlement-to-book journal.** Reserve, matched effect, cancellation and other receipts record their immutable effect in the same standard-wallet transaction. Recovery from populated pre-journal V2 state is explicitly not supported. A snapshot replays and checks current order/lot versions, custody, terminal states and missing/unresolved effects instead of treating the previous startup's counters as current.
- **Actual Book recovery.** Authenticated read-only snapshots restore only proved resting GTC, original/filled/remaining quantities, durable version and deterministic price/FIFO priority. IOC residue and crossed/corrupt/unresolved Book state fence the whole response. UTC audit timestamps are not used as the FIFO key. The controlled test uses a private fixture owner lock, withholds an HTTP 200 after the standard wallet durably commits a partial fill, SIGKILLs the matcher, and restores in two fresh matcher processes. The original effect and evidence IDs replay without double settlement; partial quantities, FIFO, cancellation and matched reduce-only close are verified. Restoration never fabricates a release of a working order, restores fees from a different lot, or skips orders still in the legacy Book. V1 and V2 are separate synthetic markets in this rehearsal; no compatibility claim for a mixed live Book.
- **Bounded signed recovery pages.** One repeatable-read standard-wallet snapshot fixes the order, lot, receipt counts and watermark. Loopback engine-service authentication and HMAC bind exact page bytes, market, a random per-fetch nonce, session ID, opaque offset and expiry. The seal checks that the latest per-market immutable journal count, highest sequence, ownership-state digest, unresolved evidence and wallet backing still agree. A lower sequence committed late or a mid-scan wallet write fences the entire fetch; the client never returns partial state. Native tests fix pages at three rows and inject an actual concurrent wallet cancellation. A separate synthetic HTTP fixture streams and seals more than 3.3 MB across bounded pages, crossing the old 2 MiB single-response cap. These tests are not production load or a distributed writer lease.
- **Drain and proof.** Verified old lots can still reduce and orders can cancel when new admission is denied. Terminal OFF preserves all committed receipts; it requires zero remaining V2 custody and proof the matching owner is quiesced. A missing or ambiguous proof never becomes a fake cancel/reject or a free-balance unlock.
- **Historical loss and later candidates.** Recovery stops considering new sources once fully covered and records actual cash sources. Unused escrow goes through a separate, effect-bound release with proof of its original owner, without paying a beneficiary again. A stale later proof cannot block already-funded earlier recovery or release itself without proof.

## Remains red before any deployment

1. **Funded nonzero-PnL exits.** V2 deliberately rejects nonzero-sum per-execution PnL without an authorized funded clearing source. A profitable or losing close against a fresh opener at a different entry is common; do not enable even new production positions until the complete exit path (including acceptable price movement, V1 cross-compatibility, funded proof and solvency controls) is approved and tested. No cash is minted, no other wallet principal/fee reserve is commandeered, and no global book is partitioned silently.
2. **Policy and capital authorization.** Confirm the ordinary liquidation fee basis/rounding/version, and who may authoritatively attest native execution, mark and ranked ADL eligibility, committed legacy fills, genuinely funded hold/pending profits, and approved funded treasury. Isolated platform funding fixtures do not prove that reserve funds or policy approvals exist live. A synthetic admin/cap audit can verify reads/edits without proving these authorities.
3. **Actual live migration/guarded ownership.** The tagged manifest reads an actual cloned legacy schema, but rollout still requires a real, independently verified quiescent generation and a multi-process exclusion/fence with migration/reconciliation for existing and in-flight positions. The fixture owner uses a local OS lock in a private directory; it does not distribute a production lease or retry an unproved historical intent.
4. **Scale and unsupported variants.** HTTP pagination closes the old single-response ceiling, but the gateway still materializes one verified snapshot (16 MiB maximum per cached session, four active sessions, 60-second expiry) and complete history replay caps at 100,000 events. The engine limits one fetch to 1,024 replies, 64 MiB and 60 seconds. Durable verified checkpoint compaction, measured production-scale restart/soak, and guarded failover with a real ownership fence remain required; the terminal seal attests a DB instant, not a continuing lease. Do not reject completed exits merely to stop growth. Market/Cross, resting reduce-only orders, arbitrary cross-entry PnL, unproved partly executed states and some raw-six-decimal dust fragments are outside this rehearsal.

### Read-only standard matcher preflight

Use the **normal** matching-engine binary on Linux or macOS:

```sh
matching-engine --futures-v2-preflight \
  --release "$APPROVED_RELEASE" --symbol BTC-BI2XUSD \
  --pins "$OPERATOR_PINS" --pins-sha256 "$OUT_OF_BAND_APPROVED_PINS_SHA256" \
  --holds "$EXPORTED_V1_HELD_INVENTORY" --custody "$SIGNED_WALLET_CUSTODY_EXPORT" \
  --evidence "$SIGNED_DURABLE_EVIDENCE_CHAIN"
```

Obtain these exports separately from the approved wallet, outbox and rollout
operators. Do not calculate the expected pins checksum from a file delivered
with the same unverified evidence bundle. This command is not an exporter,
installer, migration, or replacement for the operators' evidence gathering.

- The version-1 pins describe the reported single-host/single-matcher scope
  (`SINGLE_HOST_SINGLE_MATCHER`), host reference, held-inventory digest,
  independent custody approval, exact release, symbol, approval and durable
  chain anchor and head. The three public keys must be independently pinned
  and distinct. The raw pins checksum must match the out-of-band approval.
- The local held-inventory export names the exact explicitly held contracts
  and matches the pins. Legacy orders, positions, locks and unresolved effects
  must have reconciled in the signed chain. BI2X, display aliases and an omitted
  hold are not eligible.
- The separately signed custody digest binds the raw custody export to the
  latest wallet checkpoint. The report must identify the approved canonical
  wallet authority and allocation receipt, certify positive BI2XUSD funding
  in six-decimal atoms, separate ordinary custody from bankruptcy reserve,
  and attest that customer funds were not used. The CLI does not inspect a
  live wallet, move money, or decide whether that funding suffices under load.
- Feed the latest approved evidence chain and keep local files protected
  (`0600` recommended). Symlinks, shared-writable or oversized files, duplicate
  fields, invalid signatures, stale/truncated history, mismatched custody and
  wrong release fail closed. No .env, database, Redis or production config
  is read by the preflight.

Exit 0 means the specific local evidence verified; it does **not** approve
deployment, open V2, unhold V1, or assert the live host's state. Even a fully
reconciled rollback result only qualifies for human review. Exit 1 means
proof was refused; exit 2 means the invocation was invalid. Unknown switches
never fall through into normal matching startup. The no-argument service
continues to enforce its existing activation guard.

### Normal matcher startup registration boundary

The standard binary now goes through `registerStandardFuturesV2Runtime`.
Default startup supplies neither a release packet nor a runtime provider; V1 is
unchanged, held markets have no automatic fallback, and V2 activation is still
refused before infrastructure. There is no activation flag. A future protected
composer must explicitly supply exact signed release evidence and every held
contract's real runtime dependencies. Test fixtures are not startup inputs.

For each authorized held contract, the provider verifies the approved release,
market, custody and cash evidence, current writer lease and exact visible
outbox. It sends a fresh, nonce-bound startup challenge to private pinned wallet
mTLS `POST /internal/v2/futures/runtime-evidence`; the claimant does not
supply candidate signing keys. This read-only exchange returns exact runtime
statements independently signed by the configured wallet and delivery
authorities, including narrow funded-exit and durable-receiver capability.
The canonical evidence bytes are
`BITDX_FUTURES_V2_RUNTIME_V1/<wallet|delivery>\n` followed by the canonical Go
JSON struct. Recipient, cluster, topic, exact broker list/ISR digest and
independently pinned verifier public key are included. Wallet, delivery,
and verifier keys must be distinct. Expired, substituted or replayed
statements are refused. The wallet's distinct signed recovery endpoint is
then re-read and projected to the independently approved held Book digest.
Secure Kafka metadata must match the provisioned topology. Metadata is not
an ACL, signed receipt or proof of funds.

The production wallet does not yet serve this signed runtime challenge and
issue the necessary independent attestations; the complete canonical owned
Book authority and real durable delivery runner are also unmounted. The
lower-level standard order/cancel wrappers and partial SQL bindings do not
call a real cross-service sink. The exact stage is intentionally blocked
until the protected app-specific composer, receipt importer, on-commit
wallet fence, independently reconciled and funded custody, and funded
standard exit/recovery are verifiable. Do not weaken the gate or treat
a declaration in environment configuration as signed authority.

### Private held order transport

The candidate contains `POST /internal/v2/futures/held/order`, deliberately
not mounted on normal/public HTTP. A dedicated private mTLS listener must
verify the independent gateway client chain, exact URI and pinned leaf public
key; a legacy shared secret is not accepted as authority. Only a recovered
held contract with a pinned release/epoch and current authorization can be
dispatched. There is no V1 fallback or startup flag.

Exact JSON order fields:
`symbol, account, clientId, releaseRef, releaseEpoch, side, priceRaw, qtyRaw,
leverage`; fixed-point raw integers, `BUY` or `SELL`. The only product is
new Isolated Limit GTC, not close, Market or Cross. Through
`X-BitDx-V2-Gateway-Proof`, the independently issued opaque ticket is
transported to the pinned private wallet resolver, which supplies the
exact owner/account, canonical reserve command and digest. The subsequent
canonical `Admit` write checks the same ticket and transaction-time constraint
before adding the order to the Book. No ordinary unproved reserve is allowed
on this route. The result is returned only after a sealed durable placement;
an uncertain or closed/fenced response must be reconciled by original client
ID and must not be retried on V1. The response includes exact release, owner,
order and trade identifiers and raw quantities over the same TLS channel,
not a standalone settlement signature.

The normal startup registrar supplies this private action only when a real
runtime is independently established. Dedicated private listener/composer,
owned cancellation, funded normal exits, signed evidence/receiver and actual
live custody remain separate preconditions, not automatic effects of this
commit.

### Private held cancellation

The separate `POST /internal/v2/futures/held/cancel` route requires the same
independently pinned gateway client mTLS peer, an exact recovered held scope,
and independently staged owner/version consent. It accepts only the original
immutable cancellation command plus release, intent and consent/command
digests, never an opening ticket or legacy order ID.

The matcher checks the exact wallet intent and custody preview with the
dedicated read-only resolver, then uses the dedicated canonical cancel
executor. The matcher confirms the immutable terminal result a second time
before removing the identical remainder from its in-memory Book. A mismatch
or unknown write leaves the Book fenced and does not trigger another effect,
a local refund or V1 fallback. A terminal read for the same consent/effect
returns the original receipt and preserves fills, positions and wallet
principal. Production registration retains the exact current writer fence and
requires a funded exit and independent delivery; having this cancel code does
not mount a live listener or grant production credentials.

### Private independently approved paired close

The unmounted candidate adds `POST /internal/v2/futures/held/close-pair`,
behind the same independently pinned private gateway mTLS identity as held
open/cancel. It is not a public order-entry or reduce-only fallback.
Only an exact separately signed pair of distinct independently consented
full, unchanged lots of the same contract is allowed. The economic release
epoch and the writer generation remain separate. Only voluntary Isolated
Limit GTC with certified zero closing fee and no unrelated resting Book is
eligible. Partial/mixed close, nonzero fee, Cross, Market and BI2X V2 are not
accepted by this candidate.

The canonical wallet must positively prove exact effect absence before
any fresh Book match. Immutable prepared/in-flight effects are not absence
and must reconcile without rematching. The Book's actual crossing feeds the
dedicated canonical paired-close preparation, execution and confirmed
outbox/receipt lookup. A committed retry returns the original trade ID,
actual price/size and execution time and does not open a fresh Book or
execute a wallet command. Missing or different custody/outbox proof
halts the affected mirror for signed recovery. Confirm/prepare are distinct
from ordinary opening and neither may grant user or writer authority.
No private route is mounted by normal startup. Real approval/custody,
deployable runtime, live reconciliation and broader exits remain separate.

### Single-instance composition, exact Kafka receipt delivery and recovery direction

The standard matcher binary now includes `composeStandardV2Candidate`: it
prepares an independently signed and reconciled held scope, reads the exact
private signed wallet Book/current checkpoint, pins release epoch separately
from writer generation, checks the secure Kafka topic/cluster and independently
acknowledged canonical journal head, and constructs one separate mTLS listener.
Nothing is served before the complete candidate is built and explicitly bound.
Opening and cancellation use the pinned backend gateway; the exact signed
full-lot zero-fee close path requires its separately pinned close gateway.
The normal legacy HTTP router does not confer access to those private routes.
There is no ambient flag, generated approval, automatic funding, or default
activation; main still installs the disabled dispatcher.

For writes the matcher uses the dedicated scoped wallet interfaces and ignores
native Book publication. The same release candidate can reconcile one immutable
wallet journal dispatch using an independently supplied exact signed checkpoint,
an explicitly approved TLS Kafka producer, a separate pinned mTLS recipient
endpoint and its detached Ed25519 evidence. The exact recipient attestation
must independently exist in the canonical wallet journal before advancing its
cursor. Kafka ACK or a second physical offset alone is not receipt. The journal
supports audited opening and closing lineages with distinct effect/evidence
prefixes; any signed outbox/journal coverage mismatch is a hard error. No
payment/trade moves on a publication retry.

Drain stops new opening orders before waiting for already admitted requests.
Shutdown never removes a legacy hold; cancel, exact paired close and outbox
reconciliation have their own authority while draining. Reconstruct the new
process from the same externally protected held inventory: failed startup
leaves V1 held; only correctly signed state restores a V2 Book. **After the
first possible durable V2 effect, absence of proof does not mean V1 is safe.**
Do not start an earlier binary, clear the external hold, or infer that an empty
book is a handback. Keep held and recover forward unless independent checks
reconcile positions, holds, liabilities, journal receipts, and all old writers
before a separately approved handback.

The runtime now uses the private typed current-lease/current-checkpoint read,
exact owner/client/order state, independently sealed placement, native opening
proof and committed outbox confirmation. Explicit missing placement is a scoped
positive response, never inferred from a missing route or unknown request.

This candidate is not a GO: normal main still lacks protected release
provisioning, dual independent runtime statements, real importer service and
signed checkpoint refresh, and an externally enforced persistent V1 hold
across arbitrary deploys of other binaries.
The new client contract is `POST /internal/v2/futures/destination/receipt`;
it carries only exact immutable stream/effect/digest/dispatch/physical
locator, and expects detached evidence of durable logical import, not direct
credentials or unsigned truth. Real production principals/Treasury, broker/ACL
and same-build no-reopen rehearsal remain unverified. This explicitly bounded
candidate has no legacy or generic wallet fallback.

### Protected normal matcher startup (staging only)

Normal main reads no V2 configuration from CLI or .env. The fixed operator
directory is `/etc/bitdx/futures-v2`; a root-owned, non-writable
`/etc/bitdx` parent and release directory are required when present. Absence
of an unestablished directory is default V1. A provisioned directory with
a missing/malformed hold record is a startup failure, not permission to start
legacy. The service does not create, edit or remove either file.

- `hold.json` is a root-owned V1 hold floor with `Version`, `HostRef`,
  `Release`, exact sorted internal Futures `Symbols`, and optional
  `CandidateSHA256`. An empty digest is hold-only. Selected symbols are
  excluded from legacy construction before public routes or recovery run.
- `candidate.json` is read only when its exact SHA-256 is pinned in the
  root-owned hold. It must be root-owned, non-symlink, one link, not
  group-writable or world-readable. Service-group read (0640) is permitted.
  Versioned candidate contains the signed preflight documents and exact
  lane descriptors, plus separately pinned wallet, journal and recipient
  TLS identities/credentials, exact release and writer generations, broker
  pins, independently pinned recovery and proof keys, and an explicit
  private listener descriptor. Binary/PEM values in the wire file are base64.
  No keys, leases or raw protected documents are emitted to logs or status.
- After verified legacy startup with no unresolved shared locks or held-scope
  legacy positions/orders, main calls the **actual concrete** provider and
  private candidate constructor. Both independent runtime signatures,
  signed current canonical recovery, approved TLS Kafka metadata and an
  exact durable journal head still gate prepared state. No stage can fall back
  into the held V1 book. Account-wide legacy lock-release overrides and
  unscoped pending wallet replay are withheld during protected staging.
- Even a successfully prepared lane is staged only: main does not bind a
  V2 mutation listener, add V2 to public HTTP, grant real funding, or
  change routing semantics. Before any later enable, preserve the hold
  independently in deployment orchestration and never deploy an older
  binary that does not obey it. Removing this file is not a V1 handback.

The catalog check covers all ten listed Futures. Nine currently supported
candidate lanes can be staged/recovered with independent synthetic proofs,
and one failing recovery denies the whole proposed set (never partially
exposes it). BI2X is listed as platform-feed/runtime pending, retains its
existing platform feed/V1 behavior, and is **not** mapped onto external-USDT
feed approval. Before live activation it must acquire its own verified path.
Cross/Market/general exit coverage is not extended by this wiring.

### BI2X platform readiness is not wallet readiness

A protected staging hold may pin an optional separate root-owned
`platform-feed.json` by adding its exact digest as `PlatformFeedSHA256`.
The file contains the host/release reference, exact `BI2X-BI2XUSD`
contract, dedicated original `v2mark:BI2X` key, `bitdxfeed:BI2X` source,
`BI2XUSD` quote, and a named least-privilege Redis ACL reader with
explicit TLS server name, trusted CA and leaf public-key fingerprint.
The matcher performs a bounded read-only GETRANGE to that one key; no
fallback to `price:BI2X`, Binance, Coinbase or historical/cached values.
A source must publish the exact native decimal and its original millisecond
time, fresh within four seconds; neither the reader nor its test mocks an
economic conversion between labels. The currently checked-in BI2X feed
uses the legacy `BI2X/BIUSDB` label and is unchanged; the separate trusted
publisher deliberately refuses publishing that label as a `BI2XUSD` mark.

Even a valid native price only makes the feed dimension observed. BI2X
still does not have a separately approved **standard** wallet/lease,
signed recovery and secure publication scope, and this change doesn't add
it to any of those mutation whitelists. The standard ten-contract
readiness check therefore stays closed with nine candidate Books and a
valid synthetic BI2X feed. Production needs an independently approved
native quote publisher/read role and explicit BI2X canonical wallet plus
recovery scope. No V2 listener starts; the V1 BI2X market and its feed are
left as-is.

### Separate, native BI2X demo wallet evidence

The ten-contract isolated rehearsal can combine nine standard signed startup
fixtures and the positive BI2X feed test with the **separate demo-only**
wallet endpoint. The matcher verifies the exact loopback mTLS identity and
leaf pin, immutable signed checkpoint and one matching outbox receipt, and
rebuilds a read-only order mirror. The demo proof cannot construct a
standard BI2X wallet lease or enter the standard dispatch. Temporal freshness
of the exact native platform BI2XUSD mark is checked again at the staging
barrier. A mismatched signer, digest, scope, stale writer generation or lack
of the explicit demo marker denies that demo proof.

The paired native test runs two fresh matcher processes around a real
disposable PostgreSQL restart. Their signed snapshot and original receipt
must be identical, and the fixture must still have exactly three reserves,
one opening receipt and one outbox row. The nine standard proofs are
recovery fixtures, not a single live shared custody configuration. The
demo proof does not supply the tenth normal wallet/funding/recovery/receipt
authority. All-ten normal activation remains HOLD, with no V2 mutation
listener. The checked-in platform feed and live label remain unchanged.
