# Private standard Futures V2 settlement transport

This is an unregistered matcher client for the initial ordinary Isolated Limit
GTC settlement contract in the standard wallet. It does not register a market,
create or renew a lease, restore a wallet-backed Book, implement liquidation or
ADL, move collateral, or enable the standard matcher V2 startup flag.

- Only the exact scoped reserve, cancel or native-execution proof command can
  travel to the configured HTTPS wallet path. No incident/window, IOC, recovery,
  read, or financial-admin paths are accepted. The field order and optional
  fields must match the wallet's canonical JSON ABI.
- An explicit dedicated trust root and exact service certificate DNS/IP name
  are required. The verified TLS peer must also have the assigned wallet URI.
  The local writer certificate must bear the assigned writer URI. The wallet
  must map this certificate to the writer and check the exact contract lease
  inside its authoritative transaction, including for idempotent replay.
- The client does not read process tokens or use a shared V1 engine secret,
  follow redirect or proxy settings, use a lab or ordinary V1 fallback, or
  print the lease token. Configured keys are not serializable by this type.
- A receipt is accepted only for the exact request digest, identity, outcome,
  original proof references, and writer epoch. A verified current writer can
  recover an older immutable epoch only as an explicit exact replay. Unknown
  outcomes may retry once with identical canonical bytes, key, and proof.
  A rejection after an unknown attempt never proves the original did not commit.
  The caller must freeze/reconcile ambiguous exposure, not generate a new ID.
- A loopback server with disposable mTLS credentials exercises the actual Go
  HTTPS client. A fixture dropped the response and confirmed byte-identical
  replay. This is transport verification, not production certificate issuance,
  standard wallet posting, matched-order read models, or deployment approval.

### Private recovery snapshot

`Client.ReadRecovery` reuses the same pinned server/worker mTLS identity and
current exact contract lease but posts only to the private
`/internal/v2/futures/recovery/snapshot` endpoint. It requires separately
approved exact release/epoch, operator approval, checkpoint reference,
sequence, snapshot SHA-256 and Ed25519 verifier. It verifies signed exact
bytes, expiry, V1 drain, owned order and lot identities, lock/counter
invariants and one matching audited outbox record per included fill effect.
Stale, newer-unpinned, inconsistent, duplicate-field, crossed, partial or
unbounded responses yield no recovery snapshot. The returned outbox is
durable evidence, **not** confirmation of delivery.

The read path does not mount a matcher, admit orders, create a lease, or
authenticate authority for reserve/cancel or writes. To run the
cross-repository signed snapshot rehearsal on disposable PostgreSQL:

```sh
sh test/run-standard-wallet-recovery-native.sh /path/to/Dex-Backend
```

The script assembles an overlay on the backend's existing **test only**.
It exercises the actual private mTLS protocol with fixture certificates and
a partly filled owned order and position/outbox evidence, then proves a
cold PostgreSQL restart preserves the canceled order disposition. Neither
the backend checkout nor any deployment/configuration is changed.
