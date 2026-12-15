-- Dynamic OAuth 2.1 client registration (RFC 7591) for lifecontext-mcp.
-- Zero changes to context.* or vault.* schemas.
-- Only lifecontext_mcp receives grants on mcp.oauth_clients; per-user and space_* roles receive ZERO grants.

CREATE TABLE mcp.oauth_clients (
  client_id     TEXT PRIMARY KEY CHECK (btrim(client_id) <> '' AND client_id = btrim(client_id)),
  client_name   TEXT NOT NULL DEFAULT '',
  redirect_uris TEXT[] NOT NULL CHECK (cardinality(redirect_uris) BETWEEN 1 AND 8),
  actor         TEXT NOT NULL DEFAULT 'mcp-remote' CHECK (btrim(actor) <> ''),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_used_at  TIMESTAMPTZ
);

COMMENT ON TABLE mcp.oauth_clients IS
  'RFC 7591 dynamically registered public PKCE OAuth 2.1 clients for lifecontext-mcp. Accessed solely by lifecontext_mcp; stale rows pruned after 90 days.';

CREATE INDEX idx_mcp_oauth_clients_activity
  ON mcp.oauth_clients (COALESCE(last_used_at, created_at));
