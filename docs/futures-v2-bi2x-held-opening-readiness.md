# Dedicated BI2X held opening readiness (unbound)

This is a read-only candidate, not a public route, production start, new order,
money hold, or a grant. It does not create a BI2X opening wallet. Existing
BI2X Spot, Futures V1 behavior, native feed and stock nine scopes remain
unchanged. There is no registration in standard main or all-ten live dispatch.

- Native snapshot: exact shared-ledger protected BI2X reader from the a931ab0
  lineage, with a single release/economic epoch, scoped writer generation,
  approved latest immutable checkpoint digest and original sequence. No stock/
  demo authority can supply it.
- Native mark: independently pinned Ed25519 source proof in the domain
  BITDX_FUTURES_V2_BI2X_HELD_OPENING_V1/native-mark, with separately protected
  matching Redis observation. Requires exact BI2X asset, BI2X-BI2XUSD contract,
  BI2XUSD quote, v2mark:BI2X, bitdxfeed:BI2X, same integer 10^8 raw price and
  original timestamp_ms, matching snapshot and writer lineage, maximum age up
  to four seconds. No price conversion or alias. Request owner consent uses a
  distinct pinned Ed25519 signer (different from recovery and mark), exact
  intent/account/client/size/price/side/leverage, signed native mark digest and
  same recovery scope. Early expiry or a stale source fails closed.
- Readiness scope: one strictly non-crossing Isolated Limit GTC order,
  <=50x, no Market/Cross, no self-trades or price equality on the opposite
  side, no existing order ID. It plans from the restored actual Book but
  never invokes mutable Book methods or reserves collateral. Different Book
  projections of one protected stage share a single atomic claim (used by
  the existing dedicated cancel and paired close as well); another candidate
  must use a freshly and independently approved checkpoint. This local guard
  is not distributed writer fencing across runtime/process replacement.
- Deployment architecture: the transport uses distinct pinned HTTPS mTLS
  identity and a scope-bound short writer token; only the fixed private
  read-only evidence paths exist on the client. False HTTP success, altered
  exact proof, missing/unknown/partial seal, response loss, wrong role, and
  unreachable or missing endpoint do not certify readiness or effect absence.

## Proposed backend read-only ABI (NOT a currently mounted server)

`POST /internal/v2/futures/bi2x/held/opening/inspect` and `.../confirm` use
existing exact native writer-lease headers and the lower-camel client struct
(BI2XHeldOpeningEvidenceRequest). The candidate digest is SHA-256 of
BITDX_FUTURES_V2_BI2X_HELD_RESTING_CANDIDATE_V1 followed by a newline and the
canonical typed JSON request with candidateDigest set to the empty string.
Request markDigest is the exact separately signed mark bytes' SHA-256, not
a current-price guess. A read-only `ready` is valid only on inspect and
carries no placement receipt. Immutable `committed` requires exact echoed
request, original sealed resting placement digest and positive version with
filled quantity zero. Record a later changed order separately; never change
or recompute the original placement. An absent, ambiguous or wrong-scope
entry is refused, never interpreted as permission to try another path.

The existing BI2X protected SQL dispatcher can issue canonical reserve,
prepare/opening settlement and seal separately. It requires SERIALIZABLE
READ WRITE even for its confirmation and therefore is not a read-only
application handler. Existing approval/admission/outcome rows do not
persist the exact new marked candidate digest and issued snapshot sequence.
A dedicated read-only scoped DB role and immutable exact linkage must be
reviewed first. The future retained canonical fresh path must verify the
same writer/consent/head/non-crossing evidence at transaction time, commit
reserve plus sealed resting placement as one transaction, and reread a new
signed checkpoint before updating a mirror or reporting placement. The
existing native paths do not provide this atomically. There is intentionally
no raw reserve, Book admission, generic dispatcher, or exposed private/public
route in this patch. To enable matching later, funded-crossing and general
exit authorities, persistent external V1 fencing, and all-ten release
permissions remain separate explicit blockers.
