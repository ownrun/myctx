#!/usr/bin/env bash
# Only for a fresh, disposable CI service. Creating the owner must succeed first.
set -euo pipefail
export PGHOST=127.0.0.1 PGUSER=postgres PGPASSWORD=postgres PGPORT=5432
export DATABASE_URL=postgresql://context:context@127.0.0.1:5432/context
cli=./target/debug/myctx
admin() {
  psql -X -v ON_ERROR_STOP=1 -d context "$@"
}
expect_failure() {
  local output
  if output=$("$cli" db check 2>&1); then
    echo "Expected myctx db check to fail with $1" >&2
    exit 1
  fi
  grep -qF "$1" <<< "$output" || { echo "$output" >&2; exit 1; }
  grep -qF 'Database check failed' <<< "$output"
  echo "Confirmed expected check failure for $1"
}

psql -X -v ON_ERROR_STOP=1 -d postgres <<'SQL'
CREATE ROLE context LOGIN PASSWORD 'context';
CREATE DATABASE context OWNER context;
SQL
admin <<'SQL'
CREATE EXTENSION pg_trgm;
CREATE EXTENSION unaccent;
SQL

expect_failure 'missing table context.users'
"$cli" db migrate
status=$("$cli" db status)
# Compare the old top-level spelling with the grouped command against the same database.
test "$status" = "$("$cli" status)"
echo "$status"
migrations=(postgres/migrations/*.up.sql)
test "$(grep -c '^applied ' <<< "$status")" -eq "${#migrations[@]}"

# Verify migration before role bootstrap, rollback, and bootstrap idempotence.
{ echo 'BEGIN;'; "$cli" db roles-sql; echo 'ROLLBACK;'; } | admin
expect_failure 'MISSING ['
"$cli" db roles-sql | admin
"$cli" db roles-sql | admin
"$cli" db check

admin -c 'ALTER VIEW mcp.users_ro RENAME TO missing_users_ro'
expect_failure 'missing view mcp.users_ro'
admin -c 'ALTER VIEW mcp.missing_users_ro RENAME TO users_ro'
"$cli" db check
