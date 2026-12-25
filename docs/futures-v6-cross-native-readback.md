# V6 Cross native readback and original reservation/cancellation

The exact reviewed shared Cross custody witness and transition validator are
mirrored from the native backend source. This component implements only
readback correlation for the committed stock-nine V6 RESERVED_ONLY native
reservation/safety cancellation source, not a matchable order, clearing
operation or close. BI2X is not admitted through this stock reader.

The native `read_atomic_cross_v1_current` fixed checkpoint-reader role
returns the exact account roster and ordered nine source/Book heads as
separate original JSONB text byte strings. The matcher separately needs the
independently verified complete canonical witness and role-bound current
checkpoint, policy or release-only authority, and actual protected mark
proofs when required. An independently configured scope and opaque separate
V6 read lease select the exact account and symbol. The readback compares
all native roster keys and nested actual held components, all nine heads,
exact source/Book hashes/sequence and lease identity to that witness. It
never re-marshals PostgreSQL output to claim a native digest, or asserts
trust from a self-computed digest. Spending or reserve risk evaluation uses
only the explicitly admitted reserve purpose; normal and historical safety
cancellation are mark-free and grant no new trading or reserve authority.

The fixed matcher role binding requires a genuinely injected protected
reader with the native current read contract. It verifies the independently
pinned expected target before read, then two exact current roster/head reads
within the witness/lease expiry. An unknown, expired, changed or incomplete
read refuses; no private matching Book is constructed from source head hashes.
The actual native role/API/signature provider is not provisioned here.

The exact original transaction read returns original receipt and native
before/after roster/head byte strings. The separate transition verifier
requires exact independently verified before and after witnesses at the
valid proof time, existing immutable original receipt and transition scope,
all-nine source sequence increments exactly once, target Book exactly once,
and unrelated Book identity unchanged. This is evidence correlation, not a
current-state assertion from stale historical output or a pending checkpoint
acknowledgment. The native same-transaction/pending-role guards remain in
place; a new effect cannot proceed until separately approved current signed
checkpoints and source are available. Synthetic tests cover complete stock
scope, actual source projections, one-atom disagreement, reused/changed
heads, stale proof and release-only separation; no native transaction or
protected transport ran.

## Dedicated current and original private read transports

Separate fixed CURRENT and ORIGINAL private clients mirror the exact
backend V6 read-only wire. Their configured canonical private IPv4 TLS
origin, peer URI/SPKI, independent account/custody scope, symbol and writer
are fixed; the opaque native lease stays in the one requested role. The
ORIGINAL client also pins exactly one action and plan digest. Both use
bounded canonical requests and typed base64 responses containing the exact
original native bytes (never generated JSON for the underlying roster).
There is no generic original lookup, mixed role or submission endpoint.

The current response still needs an independently authenticated complete
account witness and two exact native reads to be useful as current
evidence. The original consumer separately checks the admitted current
witness/read role, both independently pinned original before/after
witnesses, exact plan and original receipt, and two identical bounded
original reads. Only original verified receipt bytes can be returned.
Historical before/after heads cannot substitute for the admitted current
lease, current source or checkpoint, and the existing proof horizons are
not extended for historical replay. No checkpoint ACK, matchable Book,
reserve/cancel execution, native signer or independent pin is created.

These source-only clients require actual external protected role and
witness provisioning. The native V6 source hard stop remains. Synthetic
transport tests use no socket or native database.
