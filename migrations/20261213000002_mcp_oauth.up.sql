-- Isolated OAuth 2.1 broker refresh-token storage for lifecontext-mcp.
-- Zero changes to context.* or vault.* schemas.
-- Only lifecontext_mcp receives grants on schema mcp; per-user and space_* roles receive ZERO grants.

CREATE SCHEMA IF NOT EXISTS mcp;
REVOKE ALL ON SCHEMA mcp FROM PUBLIC;

CREATE TABLE mcp.refresh_tokens (
  token_hash   BYTEA PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  family_id    UUID NOT NULL,
  rauthy_sub   TEXT NOT NULL,
  db_role      TEXT NOT NULL,
  client_id    TEXT NOT NULL,
  scope        TEXT NOT NULL,
  expires_at   TIMESTAMPTZ NOT NULL,
  replaced_by  BYTEA CHECK (replaced_by IS NULL OR octet_length(replaced_by) = 32),
  replaced_at  TIMESTAMPTZ,
  revoked_at   TIMESTAMPTZ,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_used_at TIMESTAMPTZ
);

COMMENT ON TABLE mcp.refresh_tokens IS
  'SHA-256 hashed rotating OAuth 2.1 refresh tokens for lifecontext-mcp. Accessed solely by lifecontext_mcp; never granted to per-user or space_* roles.';

CREATE INDEX idx_mcp_refresh_family      ON mcp.refresh_tokens (family_id);
CREATE INDEX idx_mcp_refresh_active_role ON mcp.refresh_tokens (db_role) WHERE revoked_at IS NULL;
CREATE INDEX idx_mcp_refresh_expires     ON mcp.refresh_tokens (expires_at);
