#!/bin/sh
set -eu

# Initialize least-privilege database roles and target database using mounted Docker secrets.
# Executed automatically by postgres:18 only on initial empty data directory creation.

boot_pw=$(tr -d '\r\n' < /run/secrets/postgres_bootstrap_password)
app_pw=$(tr -d '\r\n' < /run/secrets/postgres_app_password)
backup_pw=$(tr -d '\r\n' < /run/secrets/postgres_backup_password)
pitr_pw=$(tr -d '\r\n' < /run/secrets/postgres_pitr_password)

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "postgres" \
  -v boot_pw="$boot_pw" \
  -v app_pw="$app_pw" \
  -v backup_pw="$backup_pw" \
  -v pitr_pw="$pitr_pw" <<'EOSQL'
CREATE ROLE project072_bootstrap WITH LOGIN PASSWORD :'boot_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE ROLE project072_app WITH LOGIN PASSWORD :'app_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE ROLE p072_backup_ro WITH LOGIN PASSWORD :'backup_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION INHERIT;
CREATE ROLE p072_pitr_repl WITH LOGIN PASSWORD :'pitr_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE REPLICATION;

CREATE DATABASE project072 OWNER project072_bootstrap;

GRANT CONNECT ON DATABASE project072 TO project072_app, p072_backup_ro;
GRANT pg_read_all_data TO p072_backup_ro;
EOSQL

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "project072" <<'EOSQL'
GRANT USAGE ON SCHEMA public TO project072_app;
ALTER DEFAULT PRIVILEGES FOR ROLE project072_bootstrap IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO project072_app;
ALTER DEFAULT PRIVILEGES FOR ROLE project072_bootstrap IN SCHEMA public
  GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO project072_app;
EOSQL

printf '\nhostssl replication p072_pitr_repl all scram-sha-256\n' >> "$PGDATA/pg_hba.conf"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "postgres" -c "SELECT pg_reload_conf();"
