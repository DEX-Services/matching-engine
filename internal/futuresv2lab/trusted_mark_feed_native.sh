#!/bin/sh
# Real mTLS (loopback) plus disposable native PostgreSQL (private Unix socket).
# No service indicators in this file point to production and no checkout .env
# is loaded. The PG crash/restart in the test only addresses this temp dir.
set -eu
umask 077
cd "$(dirname "$0")/../.."
pg=${BITDX_LAB_PG_BIN:-/Library/PostgreSQL/18/bin}
test -x "$pg/initdb" && test -x "$pg/pg_ctl" && test -x "$pg/createdb" || {
  printf '%s\n' 'Set BITDX_LAB_PG_BIN to a native PostgreSQL bin directory.' >&2
  exit 1
}
work=$(mktemp -d /tmp/bitdx-trusted-mark-XXXXXXXX)
cleanup() {
  if [ -f "$work/data/postmaster.pid" ]; then
    "$pg/pg_ctl" -D "$work/data" -m immediate -w stop >/dev/null || return 1
  fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
unset POSTGRES_SERVICE_URI PGHOST PGHOSTADDR PGPORT PGUSER PGPASSWORD PGDATABASE PGSERVICE PGSERVICEFILE PGOPTIONS PGDATA PGSSLMODE
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
"$pg/initdb" -D "$work/data" -U trusted_mark_fixture --auth=trust --no-locale -E UTF8 >/dev/null
printf "\nlisten_addresses = ''\nunix_socket_directories = '%s'\nport=55484\n" "$work" >> "$work/data/postgresql.conf"
"$pg/pg_ctl" -D "$work/data" -l "$work/pg.log" -w start
"$pg/createdb" -h "$work" -p 55484 -U trusted_mark_fixture trusted_mark_lab
export BITDX_TRUSTED_MARK_TEST_DIR="$work" BITDX_TRUSTED_MARK_TEST_PGCTL="$pg/pg_ctl"
export BITDX_TRUSTED_MARK_TEST_DSN="host=$work port=55484 dbname=trusted_mark_lab user=trusted_mark_fixture sslmode=disable"
GOTOOLCHAIN=local go test -race -tags bitdx_isolated_lab -count=1 -run '^TestTrustedMark' "$@" ./internal/futuresv2lab
