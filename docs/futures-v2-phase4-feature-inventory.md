# BitDx Futures V2 Phase #4 current feature inventory
Base matcher 201a9e7, backend gateway 7698578, independent BI2X wallet fixture dd57bab.

| Flow | Other nine (ADA, AVAX, BTC, DOGE, ETH, LINK, SOL, TAO, XRP) | BI2X |
| ---- | ---- | ---- |
| Public order, cancel, status/trading | Held-only public routing, no functional live V2 Book | Held-only; dedicated feed/recovery lane, no functional live V2 Book |
| Isolated Limit GTC opening | Private authenticated test model and selected-market native wallet proofs; no all-nine economic composition | Private native resting/held opening evidence; no general crossing path on public runtime |
| Cancel | Fixture-owned immutable cancel; cannot generalize selected native tests to every market | Independently approved held native cancel/replay; unmounted |
| Full paired close | Private exact paired, isolated zero-fee (BTC/ETH-related evidence), no arbitrary close | Native controlled fixture / narrow private proof, no public route |
| Partial + residual final close | Not proven, and not integrated in standard runtime | dd57bab synthetic native PostgreSQL + real Kafka, independently signed exact-divisible zero closing fee; no public route or other market proof |
| Market / Cross / IOC / FOK / post-only | Not supported in the standard owned V2 admission; cannot proxy to V1 | Same, and separate BI2X opening is resting-only |
| Conditional attach / TP/SL / futures amend / arbitrary reduce-only | No integrated authoritative V2 lifecycle | Same |
| Risk controls | Legacy Futures is gated by exact hold. V2 liquidation/ADL, periodic funding, and V2 valuation/position read lifecycle aren't certified as normal end-to-end product flows | Same |
