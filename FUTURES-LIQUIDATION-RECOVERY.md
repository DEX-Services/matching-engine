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
