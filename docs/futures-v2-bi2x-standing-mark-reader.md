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
