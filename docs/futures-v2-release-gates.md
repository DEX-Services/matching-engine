# Futures V2 single-host release gates

**Current state: no live Futures V2 trading or Treasury mutation.** Do not
deploy the lab-tagged matcher/wallet or enable the existing test gateways.
The normal matcher recognizes only unset or `disabled` for
`BITDX_FUTURES_V2_LIVE_MODE`. Other values stop startup before it opens
PostgreSQL, starts worker goroutines, or binds a port. This is a guard, not
a runtime implementation or a rollout approval.

## Scope and dependencies

- Keep one matcher and the existing production/V1 order paths. BI2X's
  existing source is unchanged; BI2X V2 remains excluded until the owner
  updates the quote identity and it is verified with true source time.
- The proven order scope is **Isolated Limit**, not Market or Cross.
  Require an explicit contract allowlist. Nine crypto index candidates
  may use the approved USDT/BI2XUSD one-to-one mark basis, from the existing
  Price-Fetcher selector via Redis. Unknown, stale and replayed observations
  must not liquidate anything.
- Ordinary clearing is per contract, distinct from bankruptcy recovery.
  The proposed 100,000 is not cash, an automatic allocation or a per-contract
  limit. Production needs a separately authorized real Treasury source,
  confirmed available funds, exact allocations/limits, and a named operator.
  No amount moves before explicit approval; the operator performs the action.
- No second host, connection-pool / advisory-lock redesign, or capacity
  release claim in this phase. Ordinary settlement is per fill, not batch netting.

## Release order

1. **Stage visibility only.** Use a separately approved read-only projection
   and production admin identity. Fail closed if permissions, version,
   release reference or wallet invariants do not match. View creation is a
   reviewed database operation, not application startup behavior.
2. **Build the production execution path.** Supply a non-lab wallet
   principal, balance authority, separate scoped Treasury grants and
   immutable allocation/effect receipts. Wire exact V2 admission, marks,
   cancels, reductions and recovery into the standard matcher; V1 and V2
   may not both match or debit the same order. Merely removing a build tag
   or replacing a loopback origin is not acceptable.
3. **Rehearse the exact candidate binaries**, flags and reviewed schema with
   a production-shaped disposable database. Demonstrate dry boot with V2
   disabled; unauthorized/underfunded boot cannot enable; authorized scoped
   enable; real synthetic opens and closes; final-price liquidation;
   Treasury insufficiency and ACK-loss replay; pre-existing V1 positions
   unchanged; restart with both pending liability and resting orders;
   and rollback after funded and unsettled effects. Inspect all receipts,
   reserve, clearing, open interest and event IDs, not only HTTP status.
4. **Rollback stops admissions first.** Keep cancels and proven funded
   reductions for the enrolled scope. Keep outstanding liabilities, wallet
   locks, immutable receipts and the source checkpoint until reconciled.
   Do not return an enrolled account or contract to V1 if live lots, locks,
   incident claims or unreconciled events remain. If reconciliation cannot
   finish, leave the affected V2 scope halted and the incompatible deployment
   change unapplied; preserve working V1 outside that scope.
5. **Get the next explicit live approval** for the tested artifact,
   contract/order scope, production wallet configuration and rollback owner.
   No production test trades, automatic Treasury transfers, or live BI2X
   feed modification are part of this engineering rehearsal.

Existing isolated coverage is evidence for the model and restart primitives,
not completion of steps 2–4 for the normal release binaries.
