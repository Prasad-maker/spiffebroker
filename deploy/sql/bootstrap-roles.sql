-- Bootstraps the SpiffeBroker database roles. Run once per cluster as a
-- superuser (or a role with CREATEROLE) connected to the spiffebroker
-- database:
--
--   psql -v ON_ERROR_STOP=1 \
--        -v owner_password="$SPIFFEBROKER_OWNER_PASSWORD" \
--        -v broker_password="$SPIFFEBROKER_BROKER_PASSWORD" \
--        -f deploy/sql/bootstrap-roles.sql
--
-- Roles (all NOSUPERUSER NOBYPASSRLS, the PostgreSQL defaults):
--   spiffebroker_owner   owns the schema and runs migrations. Row-level
--                        security is enabled but not forced, so it does not
--                        apply to the owner.
--   spiffebroker_app     NOLOGIN group that receives the broker's privileges.
--   spiffebroker_broker  LOGIN role of the broker (member of spiffebroker_app).
--
-- The script is idempotent; existing roles are left untouched.

SELECT format('CREATE ROLE spiffebroker_owner LOGIN PASSWORD %L', :'owner_password')
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'spiffebroker_owner') \gexec

SELECT 'CREATE ROLE spiffebroker_app NOLOGIN'
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'spiffebroker_app') \gexec

SELECT format('CREATE ROLE spiffebroker_broker LOGIN PASSWORD %L IN ROLE spiffebroker_app', :'broker_password')
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'spiffebroker_broker') \gexec

SELECT format('GRANT CONNECT, CREATE ON DATABASE %I TO spiffebroker_owner', current_database()) \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO spiffebroker_app', current_database()) \gexec

GRANT USAGE, CREATE ON SCHEMA public TO spiffebroker_owner;
GRANT USAGE ON SCHEMA public TO spiffebroker_app;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
