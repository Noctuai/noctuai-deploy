#!/usr/bin/env bash
# Noctuai PostgreSQL 16.16-alpine Least-Privilege Database Bootstrap (`/docker-entrypoint-initdb.d/initdb.sh`, `v2.2.0`)
# Enforces strict DDL vs. DML separation: migration role (`flyway_user`, or `postgres` fallback) owns `nctintegration`
# and `nctreporting` with schema `CREATE`, while runtime `app_user` (`integrator`) receives strictly `CONNECT`,
# `USAGE` on `schema public`, and `SELECT, INSERT, UPDATE, DELETE` + sequence `USAGE, SELECT` (zero `OWNER`, zero `CREATE`).
# Supports both standard env vars (`APP_PASSWORD`, `FLYWAY_PASSWORD`) and `0400` file-backed secrets (`APP_PASSWORD_FILE`, `FLYWAY_PASSWORD_FILE`).
set -euo pipefail

PG_SUPER="${POSTGRES_USER:-postgres}"
APP_USER="${APP_USER:-integrator}"
APP_DB="${APP_DB:-nctintegration}"
REPORTING_DB="${REPORTING_DB:-nctreporting}"

if [[ -n "${APP_PASSWORD_FILE:-}" && -r "${APP_PASSWORD_FILE}" ]]; then
  APP_PASSWORD="$(tr -d '\r\n' < "${APP_PASSWORD_FILE}")"
fi
APP_PASSWORD="${APP_PASSWORD:?APP_PASSWORD or APP_PASSWORD_FILE is required}"

if [[ -n "${FLYWAY_PASSWORD_FILE:-}" && -r "${FLYWAY_PASSWORD_FILE}" ]]; then
  FLYWAY_PASSWORD="$(tr -d '\r\n' < "${FLYWAY_PASSWORD_FILE}")"
fi

DB_OWNER="$PG_SUPER"
if [[ -n "${FLYWAY_USER:-}" && -n "${FLYWAY_PASSWORD:-}" ]]; then
  DB_OWNER="$FLYWAY_USER"
  psql -v ON_ERROR_STOP=1 --username "$PG_SUPER" --dbname "${POSTGRES_DB:-noctuai}" \
    -v flyway_user="$FLYWAY_USER" \
    -v flyway_password="$FLYWAY_PASSWORD" <<-'EOSQL'
    SELECT format('CREATE ROLE %I LOGIN PASSWORD %L NOCREATEDB NOSUPERUSER NOCREATEROLE', :'flyway_user', :'flyway_password')
    WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'flyway_user') \gexec
EOSQL
fi

psql -v ON_ERROR_STOP=1 --username "$PG_SUPER" --dbname "${POSTGRES_DB:-noctuai}" \
  -v app_user="$APP_USER" \
  -v app_password="$APP_PASSWORD" \
  -v db_owner="$DB_OWNER" \
  -v app_db="$APP_DB" \
  -v reporting_db="$REPORTING_DB" <<-'EOSQL'
  SELECT format('CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE', :'app_user', :'app_password')
  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_user') \gexec

  SELECT format('CREATE DATABASE %I OWNER %I', :'app_db', :'db_owner')
  WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'app_db') \gexec

  SELECT format('CREATE DATABASE %I OWNER %I', :'reporting_db', :'db_owner')
  WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'reporting_db') \gexec

  SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', :'app_db') \gexec
  SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', :'reporting_db') \gexec
  SELECT format('GRANT CONNECT ON DATABASE %I TO %I', :'app_db', :'app_user') \gexec
  SELECT format('GRANT CONNECT ON DATABASE %I TO %I', :'reporting_db', :'app_user') \gexec
  SELECT format('GRANT ALL PRIVILEGES ON DATABASE %I TO %I', :'app_db', :'db_owner') \gexec
  SELECT format('GRANT ALL PRIVILEGES ON DATABASE %I TO %I', :'reporting_db', :'db_owner') \gexec
EOSQL

for db in "$APP_DB" "$REPORTING_DB"; do
  psql -v ON_ERROR_STOP=1 --username "$PG_SUPER" --dbname "$db" \
    -v db_owner="$DB_OWNER" \
    -v app_user="$APP_USER" <<-'EOSQL'
    REVOKE ALL ON SCHEMA public FROM PUBLIC;
    SELECT format('ALTER SCHEMA public OWNER TO %I', :'db_owner') \gexec
    SELECT format('GRANT USAGE, CREATE ON SCHEMA public TO %I', :'db_owner') \gexec
    SELECT format('GRANT USAGE ON SCHEMA public TO %I', :'app_user') \gexec
    SELECT format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I', :'db_owner', :'app_user') \gexec
    SELECT format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO %I', :'db_owner', :'app_user') \gexec
    SELECT format('ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I', :'app_user') \gexec
    SELECT format('ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO %I', :'app_user') \gexec
EOSQL
done
