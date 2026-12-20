# Trusted mark feed: tagged isolated candidate only

The existing market-data service computes a local mark from the book midpoint and the most recent trade. Its last-trade timestamp is not a feed identity or durable publisher sequence. The trusted reader does not use that mark, call a public ticker, or substitute a mark if admission fails.

## Publisher contract

A separate publisher, provisioned by risk/operations, exposes only the required authenticated HTTPS route: `GET /internal/v1/futures/mark?symbol=BI2X-BI2XUSD`. The example uses a synthetic symbol fixture; it confers no authority to the live contract.

```json
{"symbol":"BI2X-BI2XUSD","issuer":"synthetic-mark-fixture","epoch":"test-epoch-1","sequence":9,"markPrice":"85.12345678","observedAt":"2026-01-02T03:04:05.123456Z"}
```

- TLS 1.3, explicit service name checked against its server certificate, dedicated configured trust roots, and a client certificate for publisher-side mTLS verification. No proxy lookup, redirects, OS trust fallback, caller-supplied TLS bypass, or plaintext. Do not give this client key to browsers or the publisher server.
- Each instance is scoped to one exact approved symbol, issuer, and epoch. The publisher must advance an independently durable, positive, non-wrapping sequence (gaps allowed) and never refresh the actual observation timestamp just because a transport is still connected. Nondecreasing observation times, microsecond precision, no future timestamps, and a configured age strictly no greater than 30 seconds. Expiry is computed by the reader, not supplied by the publisher. Timestamps use the actual observation, not an HTTP request or signing time.
- Exact decimal string mark (up to eight places), capped response size, strict matching schema; unknown and duplicate keys rejected. The publisher's certificate authenticates the issuer assigned to that instance. A dedicated trust root/name must not identify a shared endpoint allowed to impersonate other publishers.

## Journal and caller

- The separate SQL file is deliberately not a migration or startup hook. The reader only updates a pre-provisioned active row that matches all three scope fields, atomically advancing a larger sequence with a nondecreasing observation time. Inactive/missing authority, missing journal, stale/future marks, replay, ambiguous commit and cancellation all deny an actionable mark. No mark is returned until confirmed synchronous commit. Crash after commit can consume the mark without using it; a later position-risk decision needs a newer observation.
- One active epoch per contract is enforced. A separate provisioner owns schema and authorization setup. The runtime role receives EXECUTE only on a guarded SECURITY DEFINER cursor function, with no raw journal read/write privileges. The provisioned row must explicitly name the connecting PostgreSQL login. The login is still trusted as part of the authenticated feed connector: it must be inaccessible to general-purpose callers, because the database checks transport-independent scope and ordering, not mTLS itself. Serialize risk actions in the contract's existing exclusive coordinator, and check the returned expiry immediately before matching or settlement permission. Mark admission is not a matching writer lock, fill price, execution proof, insurance, or a balance mutation.
- An epoch transition must be an explicit authorized transaction. Keep previous rows; never recycle IDs/reactivate an old epoch. Freeze automation throughout database restore or publisher/matcher failover; prove the new primary's durable high-water or coordinate a new named epoch before recovery. There is no guarantee across a restore to an older independent journal. Do not point separate matching coordinators at the same journal as a substitute for fencing.
- The matcher and PostgreSQL clocks must be synchronized. Too much skew, stale data, and feed loss must stop signed decisions without falling back to public/local prices. Use telemetry outside the generic denial for operational diagnosis without printing credentials.

## Rehearsal and release gates

Run `./internal/futuresv2lab/trusted_mark_feed_native.sh -v` (native PostgreSQL directory override supported via `BITDX_LAB_PG_BIN`). It creates disposable synthetic certificates, a loopback HTTPS server, and a private PostgreSQL Unix socket. No signing keys are persisted or printed. This proves configured transport, scope and ordering; it does not qualify the source or its economic methodology.

No normal engine/gateway routes, migrations, config, binary startup or live provider are added by this component. Launch still needs an approved real publisher/failover and mark methodology, independently managed credentials/rotation, production-grade independent audit/monitoring and rollback rules, and proven capital/settlement authorization. A real authority, market designation, funded insurance and jurisdiction/product approval cannot be supplied by synthetic tests.
