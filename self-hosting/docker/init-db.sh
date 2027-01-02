#!/usr/bin/env bash
set -euo pipefail

psql -v ON_ERROR_STOP=1 \
  -v owner_pw="$CONTEXT_OWNER_PASSWORD" \
  -v mcp_pw="$MYCTX_MCP_PASSWORD" \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" <<'SQL'
ALTER ROLE myctx_owner PASSWORD :'owner_pw';
ALTER ROLE myctx_runtime PASSWORD :'mcp_pw';
SQL
