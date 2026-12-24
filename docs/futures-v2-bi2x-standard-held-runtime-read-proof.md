# Normal matcher: protected BI2X held runtime read proof

The standard matcher can now construct dedicated BI2X transport capability
from an optional protected `bi2x-held-runtime.json` anchored by the exact
`BI2XHeldRuntimeSHA256` SHA-256 in the existing root-owned `hold.json`.
An established anchor declaring this file refuses a missing, changed,
group/world-writable, world-readable, linked or malformed file. No env fallback or new CLI
switch is provided; old held-only provisioning stays held when this optional
proof is not configured. The ordinary public dispatcher is unchanged.

Required out-of-band root provision: host and exact shared release/epoch,
already protected nine stock lanes and BI2X wallet+Redis mark, independently
signed latest BI2X canonical recovery checkpoint, separate placement signer,
native mark and owner-intent pins, exact matching generation and scoped
placement workload, separate publication policy signer and dedicated pinned
journal, broker and independently scoped observer. Raw tokens/keys reside
only in the protected configuration, not in logs. The atomic placement client
is constructed purely to check its provisioned identity/shape, then closed
without sending any request or retaining a mutation interface. Setup alone
does not prove actual writer grants or any live order authorization.

Only after the existing legacy recovery gate is verified, all nine exact
stock lanes and independent BI2X signed recovery are recreated, a current
native mark is observed, and the immutable registry fences all ten Futures
while leaving BI2X Spot alone can the normal main report the new read-proof
result. The BI2X read-only mirror can verify prior canonical cancel and close
history under the configured dedicated recovery role; it never mutates the
normal matching registry or owns an executable exit. It checks exact same
release, wallet writer generation, checkpoint/sequence/digest, and that the
dedicated canonical journal already covers the entire verified outbox without
a pending next event, then checks pinned Kafka metadata. An observer's server
URI/SPKI and independent verifier key are pinned but this check does not call
the receiver, obtain a delivery receipt, publish, ACK, configure ACLs, or test
a real broker grant. This intentionally uses no producer Step. The original source timestamp must
still be strictly fresh after the bounded journal/broker read and at the final
staging log; an expired sample withholds the read proof and staged coverage.
No additional source read, timestamp output or mark substitution occurs.

Potential output values: `NOT_CONFIGURED`, `HELD_RUNTIME_PROOF_WITHHELD`,
or `HELD_RECOVERY_AND_JOURNAL_BROKER_READ_PROVED`. These are subordinate to
existing held staging; even the last one is **not** a readiness, retirement
or deployment verdict. No new private or public matcher listener is bound,
no legacy fallback is introduced, no money moves, and there is no V1 handback.
A separately reviewed standard backend-to-matcher lifecycle, authoritative
live retirement/fence/custody evidence, a live independently verified
receiver, complete all-market behavior, and exact cutover proof remain
required. This change does not modify any production packet, price feed,
backend, grant, or service.

