#!/bin/sh
# Runs once, when the compose PostgreSQL volume is first initialised: creates
# the SpiffeBroker roles with the passwords from the container environment.
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v owner_password="$SPIFFEBROKER_OWNER_PASSWORD" \
  -v broker_password="$SPIFFEBROKER_BROKER_PASSWORD" \
  -f /spiffebroker/bootstrap-roles.sql
