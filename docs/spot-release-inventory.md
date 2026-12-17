# Offline Spot FOK release inventory

The command only aggregates a redacted inventory on stdin. It has no wallet,
database, or network connection and does not create proof, schedule a replay,
migrate a balance, or unlock any funds.

From the matching-engine repository:

```
go run ./cmd/spot-release-inventory < authorized-redacted-snapshot.json
```

Supply an independently authorized offline snapshot or a synthetic fixture.
The exporter must identify the correct source and cutoff, select the complete
scope, verify evidence independently in the source records, and redact before
creating this file. Do not pass account names, actual order IDs, assets, raw
amounts, credentials, or database addresses. Use snapshot-local unique opaque
references to detect duplicated rows; keep no identity mapping in this file.
A checksum or matching historical acquisition receipt is not proof of
remaining ownership.

Input schema:

- `schema`: `spot-release-inventory/v1`
- `source`: `synthetic` or `authorized-offline`
- `complete`: `true` only for a complete inventory at the common cutoff. Leave
  false if a source is unavailable, the scope is truncated, or the evidence
  snapshots cannot be aligned.
- `cutoff_utc`: ISO 8601 UTC timestamp ending with `Z`
- `engine_revision`, `wallet_revision`: full lowercase Git revision hashes
- `effects`: explicit array of rows; each Spot FOK rejection row has
  `snapshot_ref`, `kind` (`spot_fok_rejection`), `state` (`pending`,
  `blocked`, `applied`, or `aborted`), and the evidence fields below.

For unresolved rows, use `owned_proof` = `exact` only after checking that
the wallet's durable order-owned reservation matches the order, account,
Spot market, asset, and remaining amount. Otherwise use `absent`, `mismatch`,
or `unknown`. Use the same negative options for `legacy_receipt` and
`matching` only for an independently matched acquisition receipt. Missing
evidence fields count as unknown, not absent. A missing owned row by itself
does not make a case legacy.

The output contains only provenance and aggregate pending/blocked counts:

- **Exact owned:** exact owned proof and a confirmed absent legacy receipt.
- **Legacy receipt only:** confirmed absent owned proof and a matching
  historical acquisition. This does not prove remaining ownership.
- **Conflicting:** any mismatch, or both exact owned and matching historical
  acquisition evidence, which need manual provenance review.
- **Unknown:** any other unresolved combination.

Applied, aborted, and non-Spot-FOK-rejection rows are excluded. Use the exact
JSON field names above. Repeat fields are invalid in the top-level snapshot
and in effect rows, even when their values are identical. Alternate case
spellings and unexpected nested objects are also invalid. Duplicate Spot FOK
references, malformed metadata, and unsupported target states are errors. An absent, null, or incomplete snapshot returns no totals.
Only an explicitly empty complete snapshot can establish a zero count.
The command cannot independently prove that the exporter captured every
record. Preserve the cutoff and revisions when reporting counts.

For any held case, require independently complete order-level accounting
and wallet evidence of the exact remaining reservation before an authorized
operator considers a separate corrective action. Do not infer ownership from
pooled funds or a legacy acquisition receipt. These aggregates are an
inventory, not authorization or a release-readiness finding.
