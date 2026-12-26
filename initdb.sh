#!/usr/bin/env bash
# Noctuai PostgreSQL 16.16-alpine Least-Privilege Database Bootstrap (`/docker-entrypoint-initdb.d/initdb.sh`, `v2.2.0`)
# Supports both standard env vars (`APP_PASSWORD`, `FLYWAY_PASSWORD`) and `0400` file-backed secrets (`APP_PASSWORD_FILE`, `FLYWAY_PASSWORD_FILE`).
set -euo pipefail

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

psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER:-postgres}" --dbname "${POSTGRES_DB:-noctuai}" \
  -v app_user="$APP_USER" \
  -v app_password="$APP_PASSWORD" \
  -v app_db="$APP_DB" \
  -v reporting_db="$REPORTING_DB" <<-'EOSQL'
  SELECT format('CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE', :'app_user', :'app_password')
  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_user') \gexec

  SELECT format('CREATE DATABASE %I OWNER %I', :'app_db', :'app_user')
  WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'app_db') \gexec

  SELECT format('CREATE DATABASE %I OWNER %I', :'reporting_db', :'app_user')
  WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'reporting_db') \gexec
EOSQL

if [[ -n "${FLYWAY_USER:-}" && -n "${FLYWAY_PASSWORD:-}" ]]; then
  psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER:-postgres}" --dbname "${POSTGRES_DB:-noctuai}" \
    -v flyway_user="$FLYWAY_USER" \
    -v flyway_password="$FLYWAY_PASSWORD" \
    -v app_db="$APP_DB" \
    -v reporting_db="$REPORTING_DB" <<-'EOSQL'
    SELECT format('CREATE ROLE %I LOGIN PASSWORD %L NOCREATEDB NOSUPERUSER NOCREATEROLE', :'flyway_user', :'flyway_password')
    WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'flyway_user') \gexec

    SELECT format('GRANT ALL PRIVILEGES ON DATABASE %I TO %I', :'app_db', :'flyway_user') \gexec
    SELECT format('GRANT ALL PRIVILEGES ON DATABASE %I TO %I', :'reporting_db', :'flyway_user') \gexec
EOSQL
fi

for db in "$APP_DB" "$REPORTING_DB"; do
  psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER:-postgres}" --dbname "$db" -v app_user="$APP_USER" <<-'EOSQL'
    REVOKE ALL ON SCHEMA public FROM PUBLIC;
    SELECT format('GRANT USAGE, CREATE ON SCHEMA public TO %I', :'app_user') \gexec
EOSQL
  if [[ -n "${FLYWAY_USER:-}" && -n "${FLYWAY_PASSWORD:-}" ]]; then
    psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER:-postgres}" --dbname "$db" -v flyway_user="$FLYWAY_USER" -v app_user="$APP_USER" <<-'EOSQL'
      SELECT format('GRANT USAGE, CREATE ON SCHEMA public TO %I', :'flyway_user') \gexec
      SELECT format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I', :'flyway_user', :'app_user') \gexec
EOSQL
  fi
done
