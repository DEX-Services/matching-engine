#!/bin/sh
# Tagged standard-wallet V2 assurance suite. No existing database is accepted.
set -eu
umask 077
cd "$(dirname "$0")/.."
engine=$(pwd)
backend=$(cd ../Dex-Backend && pwd)
pg=${BITDX_LAB_PG_BIN:-/Library/PostgreSQL/18/bin}
test -x "$pg/initdb" && test -x "$pg/pg_ctl" && test -x "$pg/createdb" || {
  printf '%s\n' "Set BITDX_LAB_PG_BIN to a native PostgreSQL installation." >&2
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
unset POSTGRES_SERVICE_URI DEX_TEMP_PG_URL DEX_E2E PGHOST PGHOSTADDR PGPORT PGUSER PGPASSWORD PGDATABASE PGSERVICE PGSERVICEFILE PGOPTIONS PGDATA PGSSLMODE
unset DEX_FUTURES_V2_LAB_PG_URL BITDX_V2_WALLET_DSN BITDX_V2_WALLET_SECRET BITDX_V2_WALLET_HELPER BITDX_V2_WALLET_DIR
"$pg/initdb" -D "$work/data" -U bitdx_wallet_v2 --auth=trust --no-locale -E UTF8 >/dev/null
printf "\nlisten_addresses = ''\nunix_socket_directories = '%s'\nport=55473\n" "$work" >> "$work/data/postgresql.conf"
"$pg/pg_ctl" -D "$work/data" -l "$work/pg.log" -w start
"$pg/createdb" -h "$work" -p 55473 -U bitdx_wallet_v2 bitdx_wallet_v2_contract
export DEX_FUTURES_V2_LAB_PG_URL="host=$work port=55473 dbname=bitdx_wallet_v2_contract user=bitdx_wallet_v2 sslmode=disable"
(cd "$backend" && GOTOOLCHAIN=local go test -race -p 1 -tags bitdx_isolated_lab -count=1 "$@" ./internal/repo ./internal/api -run 'FuturesV2')
unset DEX_FUTURES_V2_LAB_PG_URL
(cd "$backend" && GOTOOLCHAIN=local go test -race -tags bitdx_isolated_lab -count=1 "$@" ./internal/futuresv2wire)
cd "$engine"
./internal/futuresv2lab/run-native.sh "$@"
