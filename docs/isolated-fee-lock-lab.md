# Isolated Futures fee-lock and loss-recovery lab

**This is a local candidate, not an enabled trade rule.** Normal matching-engine startup, the gateway, live risk triggers, existing positions and account balances do not import the lab. Keeping the feature inactive is a release constraint, not a secret flag that an ordinary client can pass. This lab is bounded to synthetic Isolated Limit tickets; Cross, unbounded Market orders, and existing positions are intentionally excluded.

Reproduce: `./test/run-isolated-margin-lab.sh -v` (Go local toolchain and native PostgreSQL required; set `BITDX_LAB_PG_BIN` as needed). The harness creates a private temporary Unix socket with no TCP listener, starts a uniquely named temporary test DB, runs packages sequentially because the journal test actually crashes and restarts the database, then removes the test cluster. It never uses developer or production connection settings.

| Test gate | Model or native coverage |
| --- | --- |
| Disjoint risk margin, opening fee, forced-close reserve | Budget fit and executable quantity step; side-specific price bounds; loss-bearing risk margin is the leverage denominator; paid normal fee ledger at confirmed fill, once. |
| Fee schedule and risk | Account discount once for all fee rates; risk excludes dedicated reserve, maintenance-only; bankruptcy excludes fees, reserve, and maintenance. 50x arithmetic checked without changing any leverage cap. |
| Close/recovery fees | Regular closes charge ordinary fee and release reserve; normal forced closes only charge the explicitly chosen forced rule; bankrupt sides only pay entry-based bankruptcy fee from lock; solvent ADL side does not get a second closing fee. |
| ADL and recovery | Normal fill records are immutable fixtures from trusted lab source; same-contract ranked ADL consumes only proven remaining quantities and debits both positions atomically; historical trading deficit recomputed from original close quantities and entry basis. Fresh independent executed, funded, pending-credit gain uses frozen capped policy, with treasury funding last; no extra closes just to collect. |
| Journal | Fenced PostgreSQL double-entry custody; funding checks reference opening balances; globally single-use execution/cash proof identifiers; exact replay, anti-stale writes, crash restart, rollback on partial transfer failure. |
| Admin | Lab bootstrap is the only enable control and defaults off; enabled config rate defaults 20%; authenticated config edits use a version check, exact decimals and durable actor/time/old/new audit. Incident snapshots never change retroactively. |

## Before production could be considered

1. Trace each authorized trade/fee role and match proof from the real matching queue, wallet bridge and PostgreSQL journal. Replace synthetic proof/escrow seeding with proven durable funds plus matching authorization. An execution/ticker hint is not executable-book proof. Verify account race, out-of-order market events, fees at actual market/config volumes, and some outcomes requiring manual fence. Coarser actual price ticks, inconsistent unsettled credits, and unqualified older positions must stay fail-closed. Sizing of shorts requires a verified execution-price ceiling.
2. Add safe migration/version governance for real position lots, assets' precisions, queued orders, subaccount/reduce-only/funding paths, and the real production account settlement and treasury funding reserve. Do not migrate or liquidate existing positions implicitly. End-to-end tests against real orders, wallets, recovery and browser flow are independent of this synthetic proof; keep all customer-visible activation off.
3. Select approved ordinary liquidation fee basis/version with operators. The lab supports an explicitly supplied rule; it does not invent or declare the ordinary live rate or basis. Even in lab an actual fee beyond its segregated collateral fails safely. Existing live paths are unchanged.
4. Match lifecycle audit and privacy requirements with operator approval. No reserve allocation, live treasury use, Git push or production deployment is part of the lab.
