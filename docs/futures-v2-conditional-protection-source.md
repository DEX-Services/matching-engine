# Conditional protection V1, stock-isolated source contract

The established attached-order behavior remains unchanged: a take-profit
is a reduce-only resting LIMIT/GTC at its agreed target. A stop-loss is a
reduce-only stop-market order, triggered inclusively below its target for
a long or above its target for a short. The original strict directional,
tick and maximum price validation applies. V2 market execution additionally
requires an explicitly approved directional worst price, never an unbounded
market execution or a hardcoded economic default.

The separate stock V3 conditional source verifies an actual original
opening receipt and the exact independently signed current native
prestate. It arms only the actual opened quantity per immutable
parent/trade/owner/lot (including a maker's late fill), reduced only by the
actual current remaining lot, not requested order size. The independent
owner and policy grant includes exact original agreed entry reference,
target/bounds and immutable plan/outcome/fill receipt digests. For market
entry the originally approved reference must be independently pinned; it
is not the current mark. Group/leg references are deterministic proposals,
not fabricated native order IDs. The producer must persist the actual
native group/leg mapping and original signed grant.

A separately authenticated actual native conditional group state and
current source/lot/custody version must bind the exact proposed close.
The mark cannot convert TP into a market order; TP requires an actual
resting maker match at the agreed limit. SL requires the independently
signed exact protected mark tied to current head, original source
timestamp and existing strict four-second expiry and inclusive threshold.
The paired close is the existing native stock V3 plan, limited to the
actual current protected remaining quantity, no growth/flip and independently
approved clearing, counterpart and bounded execution. This source verifies
only plan arithmetic and custody identity, not actual clearing funding or
final native consent. The conditional plan grants no dispatch.

The proposed immutable intent binds the exact signed group state and
group revision, native winning order, sibling to cancel if still active,
approved exact paired close and mark (SL only), valid time and current
source head. A pending group blocks another proposal. A future native
writer must durably consume that exact digest and expected group revision
in the same transaction as actual paired close, sibling cancellation and
original receipt/outbox; the group signer cannot infer successful close
or cancellation from a proposal. Receipt verification requires independently
authenticated exact original group receipt and native same-XID proof,
the original independently signed native paired close, actual immediate
post source with residual lot, and actual sibling cancel receipt digest
if required. Native precise decision milliseconds must be captured, not
inferred from second-resolution original close receipt. First actual
partial/full fill cancels the sibling; the TP limit may retain only
the exact actual remainder, while SL market has no resting remainder and
does not re-arm. No original outcome is interpreted as conditional success
without the actual separately verified group receipt.

**Scope:** typed, positive synthetic source only, initially stock isolated
V3. No native conditional protective-group source, same-XID OCO writer,
protected mark/group producer, role, signer, current application mount or
dispatch exists yet. No existing V3/V4/V5 decoder is broadened, no Spot/V1
fallback, no funds/orders, no live mode activation. BI2X, fee and Cross
conditional support need actual separately scoped peer and native receipt
contracts. The verified pure source is an explicit integration boundary
for the native producer, not an operational test result.
