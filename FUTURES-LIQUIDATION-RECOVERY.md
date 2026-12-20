# Futures liquidation and recovery

A liquidation uses a generation-bound reduce-only IOC against real market
liquidity within 1% of a fresh mark. Its event reports only completed trades.
`markPrice` is the risk reference; `executionPrice` is the matched average.
An unmatched remainder stays open and shows `liquidationPending` on the Futures
position. Pending isolated positions cannot grow. A pending cross portfolio
also blocks fresh exposure that would spend its quote collateral. A proven
reduction remains available unless settlement itself is quarantined.

A fresh healthy risk check can clear an illiquidity hold. An isolated forced
close cannot use unrelated free funds for a loss and liquidation fee that exceed
the released isolated margin. A crossed loss and fee can use available
shared collateral, not funds reserved for unrelated orders. This change does
not introduce an insurance fund, debt write-off, discretionary close, or
authorization to liquidate at a modeled price. Uncovered deficits remain held.

A matched forced fill writes its exact journal intent first. It waits for the
atomic wallet operation and durable applied marker before publishing a trade or
committing the local position change. When either outcome is uncertain, the fill
does not publish, the transient local change rolls back, and both accounts stay
held. A live admin replay cannot lift that hold: normal controlled engine
startup replays the same key before wallet backfill, repairs post-fill position
and order state from the existing journal, and opens only after verification.
Do not override recovery to force a blocked liquidation through.

Synthetic local tests cover thin or empty books, partial long and short fills,
stale assessments and cross equity, actual execution price and penalty,
unrelated reserved funds, held resting entries, and reopening checks. The
wallet lost-acknowledgement test requires an explicitly disposable PostgreSQL
database and a loopback wallet stub. With no disposable database configured,
that test is skipped. A full process interruption and combined wallet/engine
restart remain staging checks.

### Standard matcher cutover and ordinary fill barrier

The standard build includes a pre-apply Book settlement component, but
startup intentionally has no active V2 order lane. The live-mode guard
continues to reject activation. This is not a deployment or transfer tool.

- Initial cutover requires independently reconciled V1 orders, positions,
  order locks, cash locks and unresolved effects all to be zero for the
  exact contract. A sealed custody checkpoint must match the recovered
  Book digest and the approved release, product and writer. BI2X stays
  outside this candidate. The scoped component is Isolated Limit GTC,
  without Market, Cross, budget orders, liquidation or restricted recovery.
- The candidate binds each owned order's identity, account, limit, quantity,
  leverage and pre-fill counter. The wallet authority must independently
  validate and persist that proof. Within one release, the same pair of
  owned order versions uses one stable economic effect ID even if a matcher
  restarts or a candidate's price, quantity or local trade ID changes;
  changes to the exact digest are a conflict, not another settlement.
- A wallet response alone is insufficient. The gate also checks the same
  active fence and the authority's immutable effect/outbox after commit.
  On ambiguity, it halts without applying or publishing a local fill.
  A committed cash effect must then be recovered by its original identity,
  not placed again or routed through V1. Only the durable outbox may
  publish externally.
- Canonical proof/recovery, standard reserve/cancel, the actual live
  settlement procedures and one production outbox publisher must be
  integrated and rehearsed together before removing the startup guard.
  The private SQL and Book fixtures demonstrate the contract only; their
  test credentials, custody and snapshots must never become live inputs.

The signed cutover/drain/rollback rehearsal is verification-only. It needs
an independently pinned release, current evidence head, three distinct
wallet/outbox/operator authority keys, and an exact V1 hold. After restart
it revalidates the full evidence chain, including retained receipt history,
writer generations and durable publication cursors. An open order, position,
lock, advance, outstanding liability or ambiguous effect prevents rollback
review, as does an active V2 writer or missing final custody reconciliation.
Even a fully reconciled verdict never unholds V1 or opens V2. Local keys,
proofs and recovered registries in tests are not operator authorization.
