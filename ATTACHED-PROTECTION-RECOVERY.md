# Attached protection recovery

With the durable engine database enabled, all TP/SL work is queued in the same
journal transaction as its parent fill. Futures work covers only newly opened
exposure and carries that position's generation. Attached Spot settlements
retain their exact per-trade wallet and fee payloads for idempotent replay.
Unrelated Spot orders continue through their existing settlement path.

An accepted entry can show pending protection even when it has filled. Only a
settlement marked applied can make a protection intent eligible for activation.
One worker claims each intent before reserving or placing anything. The intent
and both leg IDs are deterministic for the parent and fill. A success receipt
is recorded only after the matching state has been flushed.

On restart, never-claimed work is safe to run. A claim with a lost receipt
can be completed without another placement only when the requested live
legs and the wallet or position evidence agree. For uncertain partial
installation, mismatched proof, or an unproven lock, the engine never
submits a fresh group. Startup holds the affected account for the existing
audited cancel-account workflow; in-process uncertainty halts the symbol.
An operator must reconcile the account rather than reset the claim to pending.

The engine verifies the attachment outbox schema on startup. Apply its embedded
journal migration only in a reviewed maintenance or disposable test environment
using the existing ENGINE_APPLY_SCHEMA flag. A configured wallet cannot accept
attached entries if the durable outbox is unavailable.
