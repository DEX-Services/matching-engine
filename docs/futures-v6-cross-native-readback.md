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
