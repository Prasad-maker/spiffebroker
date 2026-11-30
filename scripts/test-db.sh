#!/usr/bin/env bash
# Starts (or resets) a disposable PostgreSQL for integration tests and
# bootstraps the SpiffeBroker roles. Only Docker is required.
#
#   scripts/test-db.sh            # start/reset, then print the DSNs
#   scripts/test-db.sh --remove   # remove the container
set -euo pipefail

NAME="${SPIFFEBROKER_TEST_PG_NAME:-spiffebroker-pg-test}"
PORT="${SPIFFEBROKER_TEST_PG_PORT:-55433}"
IMAGE="${SPIFFEBROKER_TEST_PG_IMAGE:-postgres:18.7}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ "${1:-}" == "--remove" ]]; then
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  exit 0
fi

if ! docker container inspect "$NAME" >/dev/null 2>&1; then
  docker run -d --name "$NAME" -p "127.0.0.1:${PORT}:5432" \
    -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=postgres \
    "$IMAGE" -c max_connections=200 >/dev/null
fi
docker start "$NAME" >/dev/null

for _ in $(seq 1 60); do
  if docker exec "$NAME" pg_isready -U postgres -q 2>/dev/null; then break; fi
  sleep 0.5
done
# pg_isready can succeed while the entrypoint still runs its temporary server.
for _ in $(seq 1 60); do
  if docker exec "$NAME" psql -U postgres -Atqc 'select 1' >/dev/null 2>&1; then break; fi
  sleep 0.5
done

psql() { docker exec -i "$NAME" psql -v ON_ERROR_STOP=1 -U postgres -q "$@"; }

psql -d postgres -c 'DROP DATABASE IF EXISTS spiffebroker WITH (FORCE)'
psql -d postgres -c 'CREATE DATABASE spiffebroker'
psql -d spiffebroker -v owner_password=owner -v broker_password=broker \
  < "$ROOT/deploy/sql/bootstrap-roles.sql"

cat <<EOF
export SPIFFEBROKER_TEST_OWNER_DSN='postgres://spiffebroker_owner:owner@127.0.0.1:${PORT}/spiffebroker?sslmode=disable'
export SPIFFEBROKER_TEST_BROKER_DSN='postgres://spiffebroker_broker:broker@127.0.0.1:${PORT}/spiffebroker?sslmode=disable'
EOF
