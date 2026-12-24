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
