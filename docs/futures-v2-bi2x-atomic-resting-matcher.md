# Dedicated held BI2X atomic RESTING matcher interop

This candidate is unmounted. Standard startup opens no BI2X mutation
listener or public order route, no V1 fallback, no stock mutation and no
changes to the live BI2X price feed. Any new open still needs separate
production authority and an explicit future release. The sole modeled
place operation is non-crossing BI2X-BI2XUSD Isolated Limit GTC for one exact
independently signed owner intent, with current native BI2X mark and
approved scoped checkpoint. It does not claim crossing, Market, Cross,
broader product support or permission to use a different hold.

The native a113025 writer atomically holds collateral and seals the same
version-one, zero-fill RESTING order with an immutable placement digest.
Matcher-specific mTLS addresses only the fixed dedicated private place
path. The request binds the original candidate, exact authorization
signing bytes, independently provided gateway ticket digest and canonical
reserve bytes. A different scope, exact digest, command, owner, or candidate
is rejected. Neither a read-only inspect response nor a trusted mTLS
session on its own permits a write. The matcher creates no wallet command,
hold, idempotency or execution evidence and cannot choose a different wallet
or matcher.

One protected snapshot cannot be claimed by another opening or exit
projection in the same staged process. The first send is one-shot, with
no network retries or immediate local Book mutation. An ambiguous attempt
must retain the original envelope/identity. The explicitly late/cold path
re-sends only that original signed body after expiry; the native wallet
uses its own authoritative commit clock to refuse a fresh placement and
can return the already durable original result under a still-approved
same writer. A later conflict is not proof the original did not commit.

A committed response does not supply native priority timestamp or current
inventory. Only a newer independently signed recovered checkpoint can
project the exact still-resting version-one, unfilled order with positive
hold, original native CreatedNS, and exact durable reserve effect. It must
not be locally invented, copied from the request or promoted to public
execution. Subsequent state with other versions/fills needs a separately
verified recovery and remains held.

The disposable matcher probe can use a real native isolated wallet HTTPS
fixture with generated independently pinned placement certificate; warm and
real PostgreSQL cold runs must return identical immutable RESTING output.
A lost warm response is deliberately reconciled after expiration. For an
optional verified recovered phase the wallet fixture supplies unmodified
native signed bytes from its later PostgreSQL checkpoint; the matcher reads
them through its real pinned TLS/recovery client over a test-only loopback
relay. That relay does not prove a production/native recovery listener,
live Redis mark/route, actual funding/identities, broader opening settlement,
or all-ten cutover. No routes are mounted by this matcher candidate.
