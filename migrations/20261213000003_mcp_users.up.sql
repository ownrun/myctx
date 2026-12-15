-- Database-backed OAuth subject -> PostgreSQL role allowlist for lifecontext-mcp.
-- Zero changes to context.* or vault.* schemas.
-- lifecontext_mcp receives SELECT ONLY on mcp.users; per-user and space_* roles receive ZERO grants.

CREATE TABLE mcp.users (
  rauthy_sub TEXT PRIMARY KEY CHECK (btrim(rauthy_sub) <> '' AND rauthy_sub = btrim(rauthy_sub)),
  db_role    TEXT NOT NULL UNIQUE CHECK (
    db_role ~ '^[a-z][a-z0-9_]*$'
    AND db_role NOT IN ('postgres', 'context', 'lifecontext_mcp')
    AND db_role NOT LIKE 'space_%'
  ),
  enabled    BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE mcp.users IS
  'Authoritative Rauthy subject UUID -> PostgreSQL user role allowlist for lifecontext-mcp. lifecontext_mcp has SELECT ONLY; set enabled = FALSE for instant <1ms revocation.';

CREATE INDEX idx_mcp_users_enabled_role ON mcp.users (db_role) WHERE enabled;
