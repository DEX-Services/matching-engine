# Fee-aware isolated liquidation candidate

This local candidate compares isolated position equity to maintenance
margin plus the estimated liquidation fee on mark notional. It takes the
existing account-effective liquidation fee (after the engine's existing
tier discount) and uses the same assessed fee rate for the resulting
forced IOC. A healthy check does not debit or reserve the fee. Settlement
still charges only the liquidation penalty on the forced side, using
actual matched notional; the counterparty's treatment is unchanged.
Cross and the existing/default isolated trigger are unchanged.

The candidate is **intentionally not enabled** in service startup. The
private selector is used by local tests only, not exposed to runtime
settings, API callers, or the frontend. Do not deploy this as an active
risk policy without approved durable eligibility for new positions,
preservation of existing positions, entry/fill guards, and an
authenticated estimate using the same engine terms. Do not expose an
account's discounted rates in public ticker or market metadata.

Example (theory before lot/wallet rounding): with 100 quote wallet,
10x, entry 100, and 0.045% effective opening fee, maximum notional is
100/(0.1+0.00045) = 995.52015928. Initial margin is 99.55201593 and
the opening fee is 0.44798407. At 0.5% maintenance plus 2% assumed
liquidation rate, the isolated long's boundary is 92.3076923. If the
effective liquidation rate is already discounted to 1%, the boundary
is 91.37055838. Neither mark is an assured fill price. If the entire
position were closed at 92.3076923 with no additional costs and residual
equity returned, the illustrative wallet credit is about 4.5947.

Entry compatibility is mandatory: at an unchanged mark, 10,000
notional needs strictly more than 250 position equity at the 2.5%
combined requirement. At 40x the margin is 250 (at the candidate
boundary); at 50x it is 200 (already inside it). Verify per-market and
per-account applied terms and existing exposure. This is not a
recommended leverage cap. Funding, a mark gap, execution slippage,
rounding and liquidation liquidity are distinct from this math.

## Connected ticket pricing

The private GET /trade/futures-fees route derives the account from the
gateway's verified session and sends only that account and symbol over
the already service-authenticated engine route. It does not mutate fees,
tier membership, orders or wallets. It reads fresh symbol/fee/subscription
snapshots; unbacked, stale or malformed terms cannot masquerade as a
zero fee. The active wire policy remains maintenance-only, so the
production candidate is not enabled even if this read-only fee quote
feature is used. Both frontend copies use effective opening rates for
the quote-budget estimate, label the forced-close rate separately,
recheck terms before opening, and refuse a stale or wrong-session quote.
Existing engine margin/fee checks remain authoritative, and reduction
is not disabled by missing quote data.

Keep rollout ordered engine → gateway → frontends if the private
quote feature is released separately. Turning on fee-aware liquidation
is a different rollout and must await durable eligibility/entry safeguards
and reconciliation of already-open positions; the quote route must not
announce fee-aware as the active policy before those are in place.
