-- One type for the hashes of tokens. Every column had the same rule already.
CREATE DOMAIN context.token_hash AS bytea CHECK (octet_length(value) = 32);

ALTER TABLE mcp.auth_transactions
DROP CONSTRAINT auth_transactions_invite_token_hash_check,
DROP CONSTRAINT auth_transactions_state_hash_check,
DROP CONSTRAINT auth_transactions_tx_hash_check,
ALTER COLUMN invite_token_hash TYPE context.token_hash,
ALTER COLUMN state_hash TYPE context.token_hash,
ALTER COLUMN tx_hash TYPE context.token_hash;
ALTER TABLE mcp.blob_uploads
DROP CONSTRAINT blob_uploads_capability_token_hash_check,
ALTER COLUMN capability_token_hash TYPE context.token_hash;
ALTER TABLE mcp.file_links
DROP CONSTRAINT file_links_digest_check,
ALTER COLUMN digest TYPE context.token_hash;
ALTER TABLE mcp.setup_drafts
DROP CONSTRAINT setup_drafts_digest_check,
ALTER COLUMN digest TYPE context.token_hash;
ALTER TABLE mcp.user_invites
DROP CONSTRAINT user_invites_token_hash_check,
ALTER COLUMN token_hash TYPE context.token_hash;
ALTER TABLE mcp.web_sessions
DROP CONSTRAINT web_sessions_token_hash_check,
ALTER COLUMN token_hash TYPE context.token_hash;

-- A new column type drops the statistics of the column, and autovacuum does not collect them again.
ANALYZE
mcp.auth_transactions,
mcp.blob_uploads,
mcp.file_links,
mcp.setup_drafts,
mcp.user_invites,
mcp.web_sessions;
