ALTER TABLE mcp.auth_transactions
ALTER COLUMN invite_token_hash TYPE bytea,
ALTER COLUMN state_hash TYPE bytea,
ALTER COLUMN tx_hash TYPE bytea,
ADD CONSTRAINT auth_transactions_invite_token_hash_check CHECK (
  invite_token_hash IS NULL OR octet_length(invite_token_hash) = 32
),
ADD CONSTRAINT auth_transactions_state_hash_check CHECK (octet_length(state_hash) = 32),
ADD CONSTRAINT auth_transactions_tx_hash_check CHECK (octet_length(tx_hash) = 32);
ALTER TABLE mcp.blob_uploads
ALTER COLUMN capability_token_hash TYPE bytea,
ADD CONSTRAINT blob_uploads_capability_token_hash_check CHECK (
  capability_token_hash IS NULL OR octet_length(capability_token_hash) = 32
);
ALTER TABLE mcp.file_links
ALTER COLUMN digest TYPE bytea,
ADD CONSTRAINT file_links_digest_check CHECK (octet_length(digest) = 32);
ALTER TABLE mcp.setup_drafts
ALTER COLUMN digest TYPE bytea,
ADD CONSTRAINT setup_drafts_digest_check CHECK (octet_length(digest) = 32);
ALTER TABLE mcp.user_invites
ALTER COLUMN token_hash TYPE bytea,
ADD CONSTRAINT user_invites_token_hash_check CHECK (octet_length(token_hash) = 32);
ALTER TABLE mcp.web_sessions
ALTER COLUMN token_hash TYPE bytea,
ADD CONSTRAINT web_sessions_token_hash_check CHECK (octet_length(token_hash) = 32);
DROP DOMAIN context.token_hash;

-- A new column type drops the statistics of the column, and autovacuum does not collect them again.
ANALYZE
mcp.auth_transactions,
mcp.blob_uploads,
mcp.file_links,
mcp.setup_drafts,
mcp.user_invites,
mcp.web_sessions;
