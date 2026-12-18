# Production market-data WebSocket origin

The public browser entry point is `wss://api.bitdx.me/engine/ws`. Caddy strips
`/engine` and proxies the upgrade to the matching engine's `/ws` with the public
Host and browser Origin. REST CORS (`CORS_ORIGIN`) is independent; a successful
ticker request does not establish that the WebSocket works.

## Reviewed setting (not applied)

Set the following in the **dex-engine** service's production environment, not
the frontend or Dex-Backend. For the current systemd setup, use a dedicated
`dex-engine.service.d/zzzzz-websocket-origins.conf` drop-in rather than editing
an existing override or a file containing secrets:

```ini
[Service]
Environment="WS_ALLOWED_ORIGINS=https://www.bitdx.me,https://api.bitdx.me"
```

- `https://www.bitdx.me` is the deployed trading frontend and observed browser
  Origin. The bare site redirects to it, so do not add the bare site, non-HTTPS
  variants, custom ports, localhost, preview deployments, or wildcards.
- `https://api.bitdx.me` is the public engine hostname; listing it explicitly
  preserves same-origin browser upgrades. A nonempty allowlist **replaces** the
  implicit default, and its entries must match the complete Origin exactly.
- Requests with no Origin header currently pass the empty-list branch but
  **will get 403** after applying this setting. Before rollout, check gateway
  access logs and established/direct connections for legitimate non-browser
  clients; investigate any unexplained consumers. A WebSocket can be missing
  from completed-request logs while its connection is still open. If a
  legitimate no-Origin consumer depends on the service, do not proceed until it
  is identified and has a separately verified client migration. Do not widen
  the list or disable origin checking to get around this.
- No application code change, binary swap, database migration, backend or bot
  restart, Caddy reload, or order submission is required for this setting.

## Isolated verification

From matching-engine:

```sh
DEX_WS_E2E=1 go test ./cmd/engine -run '^TestWebSocketPublicOriginConfiguration$' -count=1 -v
```

The test builds the real engine, uses only a temporary environment and loopback
reverse proxy, and upgrades the public path with the expected public Host. The
two allowed HTTPS Origins receive HTTP 101 and an actual engine `TICKER` frame;
all other Origins (including absent, unrelated, lookalike, insecure, and
different-port Origins) receive HTTP 403. It also reproduces the empty-list
browser failure for comparison. No production services, credentials, databases,
or trade requests are used. The test's Go proxy mirrors the deployed route,
but it is not a production Caddy/TLS test.

## Later rollout gates (requires separate approval)

1. Verify the active production target, effective service/drop-in order,
   readiness and verified recovery, unsettled work and user writes. Confirm
   which WS consumers need access, keep the existing service settings, and
   prepare removal of only this new drop-in as the rollback. Stop if any gate
   is unknown or degraded.
2. Plan a maintenance window and use the established graceful engine
   shutdown/restart procedure. Confirm durable-state flush before bringing
   it back; do not force kill, restart unrelated services, or bypass recovery.
   Reload systemd's unit definitions after installing the drop-in. This setting
   is cached on the process's first WebSocket request, so the **matching
   engine restart** is necessary.
3. Verify the expected effective env without dumping secrets, engine readiness
   and recovery, order/reservation reconciliation, and production gateway
   routing. From the public WebSocket endpoint, test the frontend and API
   Origins (101 plus a data frame) and unlisted/absent Origins (403).
   Browser-smoke-test live depth refresh without submitting or modifying an
   order. If recovery fails or either policy test is wrong, use the established
   rollback procedure; remove only the new drop-in, reload systemd, restart
   gracefully and verify the prior service state.
