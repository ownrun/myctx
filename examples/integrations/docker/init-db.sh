#!/usr/bin/env bash
set -euo pipefail

psql -v ON_ERROR_STOP=1 \
  -v owner_pw="$CONTEXT_OWNER_PASSWORD" \
  -v mcp_pw="$LIFECONTEXT_MCP_PASSWORD" \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" <<'SQL'
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS unaccent;
ALTER DATABASE context OWNER TO context;
ALTER ROLE context         PASSWORD :'owner_pw';
ALTER ROLE context         SET search_path = public;
ALTER ROLE lifecontext_mcp PASSWORD :'mcp_pw';
SQL
