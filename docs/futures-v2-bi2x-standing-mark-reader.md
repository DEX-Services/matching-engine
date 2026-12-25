# Dedicated BI2X standing mark reader

The separately built `cmd/bi2x-mark-reader` binary is off with no arguments.
It is not started by the normal matcher. It has no public or private listening
socket, write command, order/settlement/publisher interaction, legacy routing,
web access, or Market/quote fallback. It never logs raw prices, configuration,
lease bytes, endpoint details or authentication secrets. It displays only
verified original source timestamps and current reader generation, never
an authorization or deployment decision.

An operator may independently provision an exact protected, canonical
`/etc/bitdx/bi2x-mark-reader/policy.json`, companion signed `lease.json`,
private holder directory `/var/lib/bitdx/bi2x-mark-reader`, and a one-time,
owner-only `observer-floor.json` bound to the exact same approved policy
digest. `--observe --policy-sha256 <independently pinned exact SHA256>` is the
only run command, as the dedicated non-root workload. No CLI resets or seeds
durable observation state; the initial canonical state is
`{"version":1,"policySha256":"<exact approved digest>","leaseGeneration":0,"leaseExpiresUnixMs":0,"markUnixMs":0,"markDigest":"","wallUnixMs":0,"revoked":false}`.
It is safe to create that initial record only for a new independently approved
policy namespace, never in an existing or restored one. Missing, altered,
group-readable, symlinked or wrongly owned floor/lease state is denied. The
workload's owner-only state, directory and file lock must not be deleted or
rolled back by operators or older artifacts.

The immutable bootstrap pins private IP, TLS name, SHA256 SPKI, trusted CA,
dedicated Redis read-only ACL credentials, one independent signature issuer,
initial generation, host/release and the exact BI2X contract/quote/source/key.
No lease may change them. Lease JSON is the canonical shared standing-mark
envelope, reader role only, with exact scope, bounded times and monotonic durable
generation. An expired generation is never revived by clock rewind. Authenticated
revocation is sticky across restart even if the signed notice is older than its
own bounded expiry. The reader checks a live lease before any TCP request and
again before use, discards a sample crossed by a renewal, and cannot reissue
an old observation as new.

Only AUTH and one GETRANGE on `v2mark:BI2X` are sent to the pinned Redis peer
over private verified TLS 1.3. One extra byte detects truncation. The reader
accepts only the exact nine-field native BI2X / BI2XUSD / bitdxfeed:BI2X frame,
original timestamp strictly newer for a new emission, no future/stale frame,
and no same-time content change. A byte-identical repeat is silent. A separate
fsynced owner-only observation watermark persists timestamp and exact frame
digest, not the raw price. Every observer test uses disposable endpoints,
short-lived issuer keys and synthetic prices. This does not install a producer,
reader role, ACL, wallet, signed production policy or deployment.

The same guarded implementation now lives in the private
`internal/bi2xstandingreader` package; the separate CLI retains its exact
system paths, flags, polling period and redacted output. The only production
constructor opens those same owner-protected paths and session lock. A copied
opaque handle refers to the same serialized core: it cannot create a second
floor or lease owner. Existing fixture tests retain their names, with the
test package entry point now `./internal/bi2xstandingreader`. The historical
native interop receipt remains attached to its earlier exact code; future
native QA must use the new package and is not asserted here.

A private typed observation now carries the exact parsed fixed-point price,
original source timestamp, original frame digest and actual checked policy,
host/release, reader generation/window and final checked observation time.
It exists only on the same successful monotonic durable floor save and
unchanged final lease/freshness check; a duplicate, canceled, changed lease
or refusal emits no typed sample. The CLI still exposes only its existing
redacted timestamp/generation status. No new I/O, listener, exchange feed,
fallback or public price is introduced.

The separate `BI2XAtomicPlanV1` codec binds that exact observation to the
independently signed singleton BI2X native mark and a separate custody lane.
Stock-nine V3 public plan/receipt APIs remain strict and do not accept that
inner version or BI2X. The matcher can compare a signed plan only against
the same fresh captured observation from this actual protected reader; it
does not fetch a replacement sample after signing. Mark correlation is not
owner consent, a current native checkpoint, segregated collateral, policy or
an independently admitted wallet executor. No new runtime path is mounted.

## Dedicated BI2X native original recovery

The dedicated backend opening ledger source (`7b9ba5a0866027619d8a36d09ee615549e721aae`) returns original version-four `BI2X_ONLY` read evidence from `read_bi2x_atomic_v4_outcome_v1`, under the separate `bitdx_futures_bi2x_atomic_recovery_reader` role. The raw read is not authority. `VerifyBI2XAtomicRecoveryV1` separately requires an independently protected current scope and exact checkpoint/head pin, exact original outer plan and outcome bytes, original independently pinned mark signer/host/reader policy and signature, and a detached current recovery signature over the ordered version-four manifest under `BITDX_FUTURES_BI2X_ATOMIC_RECOVERY_V1` followed by LF. It rejects stock scope, wrong custody lane, source/Book sequence/hash mismatch, unsigned/stale authority and role-key overlap at the checked interface. The original reader's signed lease bytes are not returned by the native read, so recovery does not reconstruct them or claim independent proof of that original lease; actual native enforcement and independently established key custody remain required. A historical original replay may preserve the exact previous decision, but is not a new mark or a current Book.

The private BI2X recovery attempt uses a separate opaque BI2X-only supplied lease (the stock constructor still rejects BI2X), two exact bounded native-role reads, strict current expiry and original-byte equality, and existing native Book restoration/readback only after immediate current-post-image equality. No current Book is adopted from a stale read or startup GTC snapshot. The restored mirror cannot settle; no new order, hold, source or custody data is inferred or re-applied. This is opening-only source, not a deployed role, signer, transport, close/reduce-only path, automatic order execution or actual Redis/DB/Kafka verification. All live/default-off gates remain unchanged.

## Exact native reader lease envelope

The native BI2X marked opening proof requires the original already-verified standing reader lease envelope, not reconstructed claims or a second later file read. The private single reader can now return the exact bounded (8192-byte maximum) original signed lease bytes from its existing three checks only after the usual durable monotonic floor and final unchanged lease/source-age check. Native capture additionally compares the exact envelope bytes at each check; a change or refusal yields no native sample. The earlier claims-only API and redacted CLI retain their existing semantics and output. The native handle and lease are not JSON/log output. The engine claims one captured mark and exact original lease at most once; no replacement sample or duplicate effect after an unknown acknowledgement. The actual backend still verifies its independently pinned mark and reader issuer signatures, exact native mark row, current custody/authority and transaction-time expiry. This is source-only, not a second reader, live transport or new approval.

## Dedicated BI2X V4 private opening transport

The separate `AtomicBI2XV4Client` uses only the exact BI2X private `/internal/v4/futures/bi2x/atomic/open`, `/open/original` and `/open/observation` wire paths. Explicit canonical private IPv4/port mTLS, approved server IP SAN/URI and SPKI, distinct checkpoint/current-recovery/original-mark/reader-issuer keys and fixed BI2X-only lease are required. No stock client, stock collateral or legacy endpoint is substituted. The marked opening requires exact original signed outer plan, signed V4 pre-checkpoint, original reader lease envelope from one actual standing-reader claim, and native owner/policy/maker consent. The matcher checks actual complete verified current BI2X source/Book head and exact price/FIFO mirror, then consumes the private view on the one unresolved dispatch; no local effect or automatic retry, stale mark replacement or unsigned outcome success. Native authority must recheck actual current source, independently enrolled mark row, lease, policy, owner/maker consent and expiry.

Only the independently signed current-observation response and existing repeated exact native read verification can resolve the original outcome. A historical valid original remains read-only; no current Book can be restored from a stale image. For restart, use the exact original durable plan and actual current approved checkpoint; never reconstruct original mark/reader lease or issue another one for the same plan. The private role is not mounted, the backend must implement the exact separate endpoint/read/signer roles and independently provision actual custody/authority. Opening-only; no BI2X cancel/close, stock V3, fee-aware or automatic risk executor is enabled by this source. The first independently signed complete native startup image remains required before any new dispatch.

## Dedicated BI2X V4 exit original recovery

The separate BI2X V1 outer/V4 inner `BI2XAtomicExitPlanV1` preserves a genuine mark-free safety cancellation with explicit null mark, empty mark digest and null mark signature. Price-sensitive whole, partial and final paired close requires the exact independently signed original BI2X mark; a future actual new native close can claim the same single protected reader sample once under its current four-second bound. No fresh marker is required for a historical original close replay, and no mark is inferred or requested for cancellation. The original exact V4/BI2X_ONLY native receipt and independently signed current checkpoint/source/Book manifest use the separate `BITDX_FUTURES_BI2X_ATOMIC_EXIT_RECOVERY_V1` domain. The original receipt binds the action, effect, kind, original outer plan, source and custody lineage. The verifier validates exact native partial residual/whole consumed lot evidence and original final stored atom carry without rederiving basis from price. Cancellation verifies cancelled remainder absence and native receipt/custody evidence, not all pre-existing lots independently; their preservation remains a same-transaction native obligation.

The private exit recovery seam accepts only the dedicated BI2X recovery read interface and opaque BI2X lease, not the stock or opening reader interface. It checks the signed scope/current pin, two exact bounded original reads, freshness at both boundaries, then uses the existing private Book restore/readback only for the exact immediate current post image. Later original exit reads are read-only and cannot adopt an old Book or repeat a payment. Native exit SQL remains under independent installation review-stop; no dedicated exit transport/role, deployed signer/custody or live path is mounted by this source.
