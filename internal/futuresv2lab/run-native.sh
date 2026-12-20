#!/bin/sh
# Standard Dex-Backend V2 fixture, no checkout .env, no production connections.
set -eu
umask 077
cd "$(dirname "$0")/../.."
engine=$(pwd)
backend=$(cd ../Dex-Backend && pwd)
pg=${BITDX_LAB_PG_BIN:-/Library/PostgreSQL/18/bin}
test -x "$pg/initdb" && test -x "$pg/pg_ctl" && test -x "$pg/createdb" || {
  printf '%s\n' "Set BITDX_LAB_PG_BIN to a native PostgreSQL bin directory." >&2
  exit 1
}
work=$(mktemp -d /tmp/bitdx-wallet-v2-XXXXXXXX)
cleanup() {
  if [ -f "$work/data/postmaster.pid" ]; then
    "$pg/pg_ctl" -D "$work/data" -m immediate -w stop >/dev/null 2>&1 || return 1
  fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
unset POSTGRES_SERVICE_URI PGHOST PGHOSTADDR PGPORT PGUSER PGPASSWORD PGDATABASE PGSERVICE PGSERVICEFILE PGOPTIONS PGDATA PGSSLMODE
unset DEX_E2E DEX_TEMP_PG_URL DEX_BACKEND_URL DEX_BACKEND_ENGINE_SECRET ENGINE_SHARED_SECRET MATCHING_ENGINE_URL KAFKA_SERVICE_URI REDIS_SERVICE_URI HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
"$pg/initdb" -D "$work/data" -U bitdx_wallet_v2 --auth=trust --no-locale -E UTF8 >/dev/null
printf "\nlisten_addresses = ''\nunix_socket_directories = '%s'\nport=55473\n" "$work" >> "$work/data/postgresql.conf"
"$pg/pg_ctl" -D "$work/data" -l "$work/pg.log" -w start
"$pg/createdb" -h "$work" -p 55473 -U bitdx_wallet_v2 bitdx_wallet_v2_engine
(cd "$backend" && GOTOOLCHAIN=local go test -race -tags bitdx_isolated_lab -c -o "$work/wallet.test" ./internal/api)
export BITDX_V2_WALLET_DSN="host=$work port=55473 dbname=bitdx_wallet_v2_engine user=bitdx_wallet_v2 sslmode=disable" BITDX_V2_WALLET_DIR="$work" BITDX_V2_WALLET_HELPER="$work/wallet.test" BITDX_V2_WALLET_PGCTL="$pg/pg_ctl"
BITDX_V2_WALLET_SECRET=$(python3 -c 'import secrets;print(secrets.token_hex(24))')
export BITDX_V2_WALLET_SECRET
cd "$engine"
GOTOOLCHAIN=local go test -race -tags bitdx_isolated_lab -count=1 "$@" ./internal/futuresv2lab
