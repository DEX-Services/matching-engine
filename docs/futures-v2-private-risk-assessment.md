# Fresh V2 pure protected risk assessment

`internal/futuresv2risk.Evaluate` evaluates one exact bounded canonical snapshot at an explicit clock. The independent producer must authenticate and pin the whole current source before invoking this helper: signed mark/checkpoint and exact lease, complete current custody/lot/hold and incident/receipt roster, and the approved policy and funding references. A local digest match is not that producer, proof of actual operational role, signed native receipt, or permission. No actual runtime path, default rate, live admission, liquidation command, reserve payment, or order is mounted.

- Isolated: compare position risk margin plus mark P&L to maintenance inclusively. The fee escrow is separate and bankruptcy fee uses the original entry basis.
- Cross: use only a single same-lane custody account, with unreserved cash and actual Cross position risk/P&L. Maintenance is rounded once per same-symbol/side logical position. Trigger strictly below maintenance; choose lowest signed unrealized P&L first, symbol and lot ID as stable ties. Reobserve after every actual close.
- ADL: rank actual eligible opposite same-contract positions by positive current net profit / risk margin, then exact current marked notional / (risk margin + current unrealized net profit), then stable lot ID. Cross position equity must be independently attributed, never inferred from account cash. No input rate or cap is invented.
- The incident evaluator's cumulative cap is conservatively fixed against the independently proved incident-start lot quantity. Actual completed unique receipts consume it; projected selection does not. The immutable incident-start lot roster defines eligibility: newly observed profitable lots are skipped, not added. An absent expected start lot is refused unless actual unique under-cap receipts account for its complete original quantity; partial consumption or missing terminal lineage cannot establish absence. An asymmetric fixture uses debtor start 10, actual liquidation 7, remaining 3 versus candidate start 8 and a synthetic 50% cap: actual receipt 2 leaves exactly 1 unresolved, actual receipt 1 leaves zero, so the last unused cap atom is not proposed. This fixed-start interpretation still needs explicit policy confirmation before native use; it is not proof of deployed configuration. Unresolved quantity is reconciled with actual liquidation and ADL receipts. Reserve is considered only after no current eligible ADL quantity remains, toward independently proved actual trading deficit net of prior receipts, never unpaid fees, and only within separately proven funded capacity. No arithmetic output is a settlement receipt or new authority.

Nine synthetic pure tests cover inclusive/equality boundaries, signed deterministic order, explicit Cross allocation and exact pin, aggregate rounding, ADL rank/cap and sequential actual coverage, duplicate/overcap denial and reserve-last arithmetic. Native signed source production, actual transaction-time checks, forced settlement and real recovery are separate prerequisites. Preserve legacy/V1 and live-off behavior.

## V7 actual receipt projection and prospective cursor

The matcher mirrors the exact backend V7 original incident, paired atom
and prospective cursor verifier. The separate matcher review consumer
projects only complete independently verified actual committed receipt
chains into the existing risk incident fields. The liquidation-completion
receipt remains a distinct zero-quantity original. Actual unsettled
quantity, cumulative consumed cap, trading deficit, unpaid fee and reserve
receipts remain separate. No prospective quantity or profitable mark is
counted as an actual posting, receipt or cap consumption.

The prospective call reuses that same exact owned receipt chain and the
separately authenticated current rank, debtor, checkpoint, price/bounds
and price eligibility proof. It rejects a stale rank and uses the existing
V7 ordered cursor, not a second ranking algorithm. Missing actual-price
proof withholds the proposal; independently proven nonprofit at the exact
authorized price may skip without consuming cap; it cannot justify a
reserve before the verified exhaustion predicate. The resulting proposal
must be reverified at the actual current execution boundary, and the next
incident projection requires new independently verified committed original
receipts. The caller must obtain the actual independently authenticated
pins and use real current time; no source signer or new native authority is
created by this package.

This source is not an execution or cash application path. No protected
native forced mutator, actual role, independently signed current source,
deployed fee policy, funding or reserve provisioning is asserted. The
legacy risk evaluator's mark-based prospective list is not an alternative
V7 execution authorization.

### Funded original and terminal marker review

The dedicated V7 funded-original readback correlates the original
funded plan, willing consent, clearing and actual timing posting against
the independently authenticated complete receipt ledger. This is the
existing funded-pair, zero-new-deficit path, not a new funding source,
bridge or deferred-payable settlement. It never treats a proposal as an
actual loss, cash posting or cap consumption.

Terminal matching review requires the actual verified funded liquidation
originals in order and the separately authenticated complete terminal
matching and attempt roster. Preparing the marker does not advance the
incident; a separate native original readback must correlate the exact
marker, original matching proof, immutable prior receipts and the
same-transaction receipt/source witness before accepting completion. Neither
empty local orders nor a prospective match proves exhausted liquidity.
The native SQL remains installation-blocked; the actual independent
read role, source and no-effect terminal producer are not activated by
these review helpers.

### Deferred payable original readback and actual disbursement

The dedicated deferred payable reader and disbursement reader expose
immutable original claims and independently approved allocation originals,
with actual coverage, sink debit, beneficiary/clearing receipt bytes and
same-transaction source witnesses. The matcher consumer reconstructs the
current payable balances and revisions from zero-paid original claim
identities and the independently verified ordered native incident receipt
chain. The current raw roster must match those actual paid and outstanding
amounts, never a proposed allocation or locally inferred credit.

Beneficiary-first immediate cash and the separate clearing receivable
are retained as distinct nonspendable claims. A later allocation is the
explicit independently approved actual allocation, not inferred FIFO or
beneficiary priority. The original claim source identity includes its
original release/epoch and actual recipient funding/custody. Actual
positive coverage, exact sink debit, and exact per-claim native cash
postings must agree; the same owner's independently verified original
ADL debit/post-lot custody may be extended only by the actually committed
ordered same-transaction own-claim credit tail, never by rewriting or
netting the original receipt. Clearing collection uses actual separately
prefunded clearing principal/surplus and an exact original collection
receipt, not trading-wallet spendable cash.

The observed payable component can remain outstanding with zero debtor
quantity: for the synthetic L10 / D2 / C5 source, original claims are
3 beneficiary + 5 clearing, outstanding 8. Actual independently approved
coverage and collection of 2 against one exact original clearing claim
leaves outstanding 6 and does not alter either claim identity. The
independently authenticated receipt chain reconstructs the same result
after restart. No payable-status accessor authorizes retirement,
handback or new-epoch transfer; native actual handback requires actual
complete discharge or separately authorized same-claim recovery, plus all
other independent release gates.

The existing native claim reader does not supply the original deferred
funded-pair component and actual timing/physical cash posting bytes.
The matcher checks the signed admitted claim split and actual original
loss/debit/deficit receipts, but cannot certify the entire initial
beneficiary-credit/clearing timing settlement from claim arithmetic alone.
The independently verified supplemental original native read remains
required; no nonexistent cash, authority or source is fabricated. The
native producer remains hard installation stopped, no native role or live
settlement is asserted.

### Supplemental V7 exact original initial physical settlement

The dedicated supplemental original reader now has a concrete matcher
client for the exact backend `cc770e8` fixed 49-column native projection.
The private endpoint is `/internal/v7/futures/risk/deferred/original` and
accepts only the configured symbol, incident and effect. A separately
pinned independent mTLS read principal uses a canonical private IPv4
origin and exact server identity; it cannot be the native writer. The
current recovery lease **digest** is configuration evidence, not a raw
writer header. No writer token, authorization header, generic original
lookup, live connection or role is manufactured by this source.

The matcher correlates two exact protected original reads against the
independently authenticated complete current incident ledger, original
receipt/facts/same-transaction/source witness, original composition and
checkpoint roster, exact original signer/key/signature and clearing
funding proof pins. The raw native key digests and signatures alone are
not a cryptographic authority: the actual independent original signing
domains and issuer/provider remain prerequisites. This source does not
invent them. The original read is historical evidence under its own
current approved recovery scope, not current spendable cash or a new
execution authorization.

Actual original pre/post source and unchanged Book bytes, all-nine or
singleton native head witness, exact debtor and willing lot/custody,
physical cash posting originals, separate clearing timing posting and
actual physical fact/claim roster must agree. Only the exact approved
price/fee/entry atoms and actual original receipts are used. The
existing beneficiary-first split helper compares actual paid/credited
cash and the separate clearing receivable; it never reconstructs
available money from profit. Initial payable-balance source digests are
retained as native evidence, not reconstructed as current balances.
The stronger review entrypoint requires the verified initial physical
original for every deferred liquidation and exactly the same immutable
claim originals before applying the existing actual later allocations.

Synthetic L10 / D2 / C5 verifies actual initial beneficiary cash 2,
original beneficiary payable 3 and clearing receivable 5, no initial
clearing cash movement, then exact independently approved original
coverage/clearing credit 2 leaving outstanding 6 without claim identity
replacement. Wrong cash, omitted clearing claim, wrong signer and missing
initial proof are refused. The synthetic read-only transport checks the
fixed no-header request without a network socket. This does not certify
native SQL execution, current available clearing funds, live settlement,
handback or retirement. Native hard installation stops remain in place.

### Fixed complete V7 incident observation

The exact backend `621117d` native incident projection now has a concrete
matcher client and independently pinned original review. The independent
read-only TLS principal is distinct from the native writer and the
server key; the route `/internal/v7/futures/risk/incident/original` has
one fixed incident and current admitted scope, not a caller-selected
effect. No writer/lease-token headers are sent. Two identical bounded
responses must agree with the independently authenticated original read
proof, exact scope, complete ordered all-nine (or BI2X singleton) current
checkpoint manifest/signature proof roster, original head and complete
native receipt chain. The native response includes raw current target
source/Book and all-scope current signed heads, not raw other-symbol
Books. No other-symbol Book contents or executable V7 signature domains
are fabricated.

The stronger consumer binds each actual original settlement approval,
paired/operation or reserve coverage plan, composition and checkpoint
roster, same-XID witness, original target source/Book and outbox. It
correlates all-scope source/Book/dispatch progression, exact actual native
receipt ledger and current independently verified head. Ordinary funded
and balanced paired originals reuse the existing atom/conservation
validators and actual cash/lot source fact digests. An independently
verified deferred original must match the identical supplemental native
receipt, full original plan/proof/source/funded component and timing
posting digest, rather than accepting a thin original or calculated
credit. The actual immutable terminal matching original is checked
against the prior independently verified funded/deferred receipts,
then the actual reserve/coverage and any actual disbursements are
checked against the exact original coverage and recipient source rows,
including any separately verified same-XID own-claim credit tail.

The focused synthetic complete incident contains the actual-shaped
original L10/D2/C5 deferred pair, separate actual committed zero-effect
terminal matching marker, then actual reserve coverage of 2 and exact
clearing collection 2. The same original beneficiary3+clearing5 claims
remain identified; outstanding changes from 8 to 6. The current proof
cannot turn a historical receipt, unresolved liability or local Book
into a new execution authorization, spendable balance, retirement or
handback proof. These source and synthetic tests establish neither the
actual independent V7 signer/issuer provisioning nor native execution,
production activation, full QA or publication delivery.
