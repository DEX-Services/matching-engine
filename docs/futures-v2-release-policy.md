# Isolated Futures V2 policy release gate

This gate is compiled only with `bitdx_isolated_lab`. It does not alter engine
startup, existing fee rules, standard wallet startup, any account balance, or
the V1 order path. The gate is **not authorization to activate production**.

## Contract and negative checks

| Check | Behavior |
|---|---|
| Default or existing legacy order | The new-admission gate does not select V2 without explicit opt-in; a legacy position cannot be moved to V2 by passing a flag. |
| New V2 exposure | Independently verified symbol/account/policy/revision; currently approved and fresh ordinary-liquidation fee-basis decision; execution, funding and treasury role provenance; Isolated Limit only; configured leverage below maintenance boundary. The policy reader is a trusted dependency, not a caller-supplied flag. |
| Draining | New admissions and existing owned reductions are different paths. Existing V2 reductions verify the lot owner, prior pinned policy/revision, compare-and-set version, opposite direction, remaining quantity, and absence of uncertainty. This check does not need the **new** admission switch or active pricing policy. Cancels/replays remain separate owned-wallet/receipt operations. |
| Wallet precision | Actual execution price × quantity must be representable at raw6. The already held risk, opening-fee and forced-reserve buckets must cover both the proposed opening fragment and the remaining order after upward rounding. Reject a dust fragment when the total would exceed any individual bucket. |
| PnL | The narrow matched-money path requires two-party conservation. Nonzero-sum, Market, Cross, and any unsupported clearing path are not release options. |
| Recovery | A trusted reader supplies the exact archived fill and owned, independent pending profit / treasury records, bound to the incident and its approved policy. Reused entitlements, caller budgets, self sources, stale/credited or non-owned funding are not proof. The cap applies only to verified pending positive profit; verified treasury covers the remainder last. The check cannot debit/credit or produce part of an unfunded payout. Settlement must revalidate atomically in the actual standard wallet and consume the proof once. |

Tagged coverage:
`GOTOOLCHAIN=local go test -race -tags bitdx_isolated_lab ./internal/futuresv2lab -run '^TestRelease'`.

For administration, the earlier native admin bridge checked service
authentication, authoritative admin role, immutable cap versions and actor audit.
That verification is for the isolated bridge. It does not authorize a live
policy publisher, market rollout or policy change, and is separate from the
synchronous standard-wallet revision check.

## Still required before real activation

- An approved ordinary-liquidation fee basis/rate decision where the feature
  will be offered, plus durable proof from the actual admin/policy publisher;
  syntax-valid IDs in a policy snapshot are not approvals by themselves.
- Real execution/funding writer and treasury appropriation authorities; a
  verified quarantine/reconciliation workflow for unresolved proofs; and
  demonstrated funded production treasury capacity. An empty treasury may
  cover no trading loss.
- Deployment review of startup and activation integration, live-price
  freshness/slippage caps and fee/lot/account state compatibility under the
  actual settlement transaction. This helper does not create those trusted
  integrations or do a production activation.
