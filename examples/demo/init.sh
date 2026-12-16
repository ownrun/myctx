#!/usr/bin/env bash
set -euo pipefail
cd /demo
export PGDATABASE=context
psql -X -q -v ON_ERROR_STOP=1 -f roles.sql
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
CREATE EXTENSION pg_trgm;
CREATE EXTENSION unaccent;
CREATE EXTENSION vector WITH SCHEMA public;
ALTER DATABASE context OWNER TO context;
ALTER ROLE context SET search_path = public;
ALTER ROLE lifecontext_mcp PASSWORD 'demo-runtime';
SQL
for migration in migrations/*.up.sql; do
  PGOPTIONS='-c client_min_messages=warning' psql -X -q -v ON_ERROR_STOP=1 -1 -U context -f "$migration"
done
psql -X -v ON_ERROR_STOP=1 -1 -U postgres -f seed.sql
