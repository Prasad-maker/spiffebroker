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

# On first start the entrypoint initialises the database with a temporary
# server that listens on the Unix socket only, then restarts. Only the final
# server accepts TCP connections, so wait for TCP and talk TCP.
ready=
for _ in $(seq 1 120); do
  if docker exec "$NAME" pg_isready -h 127.0.0.1 -U postgres -q 2>/dev/null; then ready=1; break; fi
  sleep 0.5
done
if [[ -z $ready ]]; then
  echo "test-db.sh: PostgreSQL did not become ready" >&2
  docker logs --tail 30 "$NAME" >&2
  exit 1
fi

psql() { docker exec -i -e PGPASSWORD=postgres "$NAME" psql -h 127.0.0.1 -v ON_ERROR_STOP=1 -U postgres -q "$@"; }

psql -d postgres -c 'DROP DATABASE IF EXISTS spiffebroker WITH (FORCE)'
psql -d postgres -c 'CREATE DATABASE spiffebroker'
psql -d spiffebroker -v owner_password=owner -v broker_password=broker \
  < "$ROOT/deploy/sql/bootstrap-roles.sql"

cat <<EOF
export SPIFFEBROKER_TEST_OWNER_DSN='postgres://spiffebroker_owner:owner@127.0.0.1:${PORT}/spiffebroker?sslmode=disable'
export SPIFFEBROKER_TEST_BROKER_DSN='postgres://spiffebroker_broker:broker@127.0.0.1:${PORT}/spiffebroker?sslmode=disable'
EOF
