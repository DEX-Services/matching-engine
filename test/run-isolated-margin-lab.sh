#!/bin/sh
# Disposable PostgreSQL only; cannot attach to an existing DB/socket.
set -eu
umask 077
cd "$(dirname "$0")/.."
pg=${BITDX_LAB_PG_BIN:-/Library/PostgreSQL/18/bin}
test -x "$pg/initdb" && test -x "$pg/pg_ctl" && test -x "$pg/createdb" || {
  printf '%s\n' "Set BITDX_LAB_PG_BIN to an installed PostgreSQL bin directory." >&2
  exit 1
}
unset PGHOST PGHOSTADDR PGPORT PGUSER PGPASSWORD PGDATABASE PGSERVICE PGSERVICEFILE PGOPTIONS PGDATA PGSSLMODE DEX_TEMP_PG_URL DEX_E2E
work=$(mktemp -d /tmp/bitdx-isolated-lab-XXXXXXXX)
finish() {
  if [ -f "$work/data/postmaster.pid" ]; then
    "$pg/pg_ctl" -D "$work/data" -m immediate -w stop >/dev/null 2>&1 || return 1
  fi
  rm -rf "$work"
}
trap finish EXIT
trap 'exit 1' INT TERM HUP
"$pg/initdb" -D "$work/data" -U bitdx_lab_owner --auth=trust --no-locale -E UTF8 >/dev/null
printf "\nlisten_addresses = ''\nunix_socket_directories = '%s'\nport=55473\n" "$work" >> "$work/data/postgresql.conf"
"$pg/pg_ctl" -D "$work/data" -l "$work/pg.log" -w start
"$pg/createdb" -h "$work" -p 55473 -U bitdx_lab_owner bitdx_isolated_lab_flow
export DEX_ISOLATED_LAB_PG_URL="host=$work port=55473 dbname=bitdx_isolated_lab_flow user=bitdx_lab_owner sslmode=disable"
if [ "${BITDX_LAB_BROWSER_RUN:-}" = "1" ]; then
  printf '%s\n' "Browser fixture will appear at $work/browser-fixture.json"
fi
export DEX_ISOLATED_LAB_TEST_PGCTL="$pg/pg_ctl"
if [ -f "../Dex-Backend/go.mod" ]; then
  export BITDX_LAB_BACKEND_CHECKOUT="$(cd "../Dex-Backend" && pwd)"
fi
GOTOOLCHAIN=local go test -p 1 -race -count=1 "$@" ./internal/isolatedlab ./internal/isolatedlabadmin ./internal/isolatedlabflow ./internal/isolatedlabstore ./internal/isolatedlabhttp
