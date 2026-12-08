#!/bin/sh
# Creates the demo targets' database and least-privilege roles. Runs on the first start of the
# postgres container (docker-entrypoint-initdb.d) and in CI.
#
#   shop_owner  owns the `shop` schema and runs the migrations (DDL, seed data, policies)
#   shop_vuln   the vulnerable target: reads every customer and order (the planted flaw)
#   shop_hard   the hardened target: row-level security limits it to the signed-in customer
# The scanner itself needs no database.
set -eu

: "${SHOP_OWNER_PASSWORD:?}" "${SHOP_VULN_DB_PASSWORD:?}" "${SHOP_HARD_DB_PASSWORD:?}"

psql_admin() { psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" "$@"; }

psql_admin -d postgres \
  -v owner_pw="$SHOP_OWNER_PASSWORD" -v vuln_pw="$SHOP_VULN_DB_PASSWORD" -v hard_pw="$SHOP_HARD_DB_PASSWORD" <<'SQL'
SELECT format('CREATE ROLE shop_owner LOGIN PASSWORD %L', :'owner_pw')
  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'shop_owner') \gexec
SELECT format('CREATE ROLE shop_vuln LOGIN PASSWORD %L', :'vuln_pw')
  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'shop_vuln') \gexec
SELECT format('CREATE ROLE shop_hard LOGIN PASSWORD %L', :'hard_pw')
  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'shop_hard') \gexec
SQL

for db in shop ${SHOP_EXTRA_DATABASES:-}; do
  psql_admin -d postgres -tc "SELECT 1 FROM pg_database WHERE datname = '$db'" | grep -q 1 \
    || psql_admin -d postgres -c "CREATE DATABASE \"$db\""
  psql_admin -d "$db" \
    -c "REVOKE ALL ON DATABASE \"$db\" FROM PUBLIC" \
    -c "REVOKE ALL ON SCHEMA public FROM PUBLIC" \
    -c "GRANT CONNECT ON DATABASE \"$db\" TO shop_owner, shop_vuln, shop_hard" \
    -c "CREATE SCHEMA IF NOT EXISTS shop AUTHORIZATION shop_owner" \
    -c "GRANT USAGE ON SCHEMA shop TO shop_vuln, shop_hard"
  for role in shop_owner shop_vuln shop_hard; do
    psql_admin -d "$db" -c "ALTER ROLE $role IN DATABASE \"$db\" SET search_path = shop"
  done
done
psql_admin -d postgres -c "ALTER ROLE shop_vuln SET statement_timeout = '10s'" \
  -c "ALTER ROLE shop_hard SET statement_timeout = '10s'"
