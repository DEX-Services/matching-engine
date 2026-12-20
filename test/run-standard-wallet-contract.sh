#!/bin/sh
# Existing standard binaries, private native database and no checkout .env.
set -eu
umask 077
cd "$(dirname "$0")/.."
engine=$(pwd)
backend=$(cd ../Dex-Backend && pwd)
pg=${BITDX_LAB_PG_BIN:-/Library/PostgreSQL/18/bin}
test -x "$pg/initdb" && test -x "$pg/pg_ctl" || {
  printf '%s\n' "Set BITDX_LAB_PG_BIN to an installed PostgreSQL bin directory." >&2
  exit 1
}
work=$(mktemp -d /tmp/bitdx-wallet-contract-XXXXXXXX)
cleanup() {
  if [ -f "$work/data/postmaster.pid" ]; then
    "$pg/pg_ctl" -D "$work/data" -m immediate -w stop >/dev/null 2>&1 || return 1
  fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
unset POSTGRES_SERVICE_URI PGHOST PGHOSTADDR PGPORT PGUSER PGPASSWORD PGDATABASE PGSERVICE PGSERVICEFILE PGOPTIONS PGDATA PGSSLMODE
unset DEX_E2E DEX_TEMP_PG_URL DEX_E2E_ENGINE_BIN DEX_E2E_BACKEND_BIN DEX_BACKEND_URL DEX_BACKEND_ENGINE_SECRET ENGINE_SHARED_SECRET MATCHING_ENGINE_URL KAFKA_SERVICE_URI REDIS_SERVICE_URI
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
pass=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
printf '%s\n' "$pass" > "$work/pw"
"$pg/initdb" -D "$work/data" -U bitdx_wallet_lab --pwfile="$work/pw" --auth=scram-sha-256 --no-locale -E UTF8 >/dev/null
rm "$work/pw"
printf "\nlisten_addresses = '127.0.0.1'\nunix_socket_directories = '%s'\nport=%s\nmax_connections=40\n" "$work" "$port" >> "$work/data/postgresql.conf"
"$pg/pg_ctl" -D "$work/data" -l "$work/pg.log" -w start
(cd "$backend" && GOTOOLCHAIN=local go build -o "$work/standard-backend" ./cmd/server)
(cd "$engine" && GOTOOLCHAIN=local go build -o "$work/standard-engine" ./cmd/engine && GOTOOLCHAIN=local go test -c -o "$work/standard-engine.test" ./cmd/engine)
mkdir "$work/empty"
cd "$work/empty"
test ! -e .env
export DEX_TEMP_PG_URL="postgres://bitdx_wallet_lab:$pass@127.0.0.1:$port/postgres?sslmode=disable"
export DEX_E2E=1 DEX_E2E_ENGINE_BIN="$work/standard-engine" DEX_E2E_BACKEND_BIN="$work/standard-backend"
"$work/standard-engine.test" -test.timeout=3m -test.v -test.run '^(TestE2E_StandardWalletFuturesFeeLockContract|TestE2E_OfficialMarketMakerFeeReservesSettlementAndRestart|TestE2E_TradeReduceOnlyFillAndAuthenticatedTerms|TestE2E_TradeIsolatedLiquidationCollectsActualPenalty|TestE2E_TradeLiquidationLostAcknowledgementDoesNotChargeTwice)$'
