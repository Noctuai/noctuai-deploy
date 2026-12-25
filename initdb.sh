#!/usr/bin/env bash
# Noctuai PostgreSQL 16.16-alpine3.24 Least-Privilege Database Bootstrap (`/docker-entrypoint-initdb.d/initdb.sh`)
set -euo pipefail

APP_USER="${APP_USER:-integrator}"
APP_DB="${APP_DB:-nctintegration}"
REPORTING_DB="${REPORTING_DB:-nctreporting}"
APP_PASSWORD="${APP_PASSWORD:?APP_PASSWORD is required}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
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

for db in "$APP_DB" "$REPORTING_DB"; do
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$db" -v app_user="$APP_USER" <<-'EOSQL'
    REVOKE ALL ON SCHEMA public FROM PUBLIC;
    SELECT format('GRANT USAGE, CREATE ON SCHEMA public TO %I', :'app_user') \gexec
EOSQL
done
