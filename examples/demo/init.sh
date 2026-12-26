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
ALTER ROLE myctx_mcp PASSWORD 'demo-runtime';
SQL
# The server starts only on exactly its own migrations and rules. Record them as `myctx db migrate` would.
psql -X -q -v ON_ERROR_STOP=1 -U context -c 'CREATE TABLE public._sqlx_migrations (
  version bigint PRIMARY KEY, description text NOT NULL, installed_on timestamptz NOT NULL DEFAULT now(),
  success boolean NOT NULL, checksum bytea NOT NULL, execution_time bigint NOT NULL)'
for migration in migrations/*.up.sql; do
  name=$(basename "$migration" .up.sql)
  checksum=$(sha384sum "$migration" | cut -d ' ' -f 1)
  PGOPTIONS='-c client_min_messages=warning' psql -X -q -v ON_ERROR_STOP=1 -1 -U context -f "$migration" \
    -c "INSERT INTO public._sqlx_migrations VALUES (${name%%_*}, '${name#*_}', now(), true, '\\x$checksum', 0)"
done
cat rules/*.sql | psql -X -q -v ON_ERROR_STOP=1 -1 -U context -f - \
  -c "COMMENT ON SCHEMA context IS 'access rules $(cat rules/*.sql | sha256sum | cut -d ' ' -f 1)'"
psql -X -v ON_ERROR_STOP=1 -1 -U postgres -f seed.sql
