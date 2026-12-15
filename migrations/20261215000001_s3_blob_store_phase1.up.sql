-- RFC 0006 Phase 1: Persist plaintext size for external/S3 blobs on `vault.files`
-- and expose `external_size_bytes` on `vault.active_files` while preserving
-- existing column order, `security_invoker = true`, and static role grants.

ALTER TABLE vault.files
  ADD COLUMN external_size_bytes BIGINT
    CHECK (external_size_bytes IS NULL OR external_size_bytes >= 0);

COMMENT ON COLUMN vault.files.external_size_bytes IS
  'Plaintext byte length for externally stored blobs (blob:sha256/* and store:<name>/v1/*); NULL for inline BYTEA or pre-migration external rows.';

CREATE OR REPLACE VIEW vault.active_files
WITH (security_invoker = true) AS
SELECT
  id, item_id, filename, description, mime_type, external_uri,
  (data IS NOT NULL) AS has_data,
  size_bytes, checksum, created_by, created_at,
  external_size_bytes
FROM vault.files
WHERE archived_at IS NULL;

-- Re-apply static role grants when Migration 12+ and static roles are already present.
DO $$
BEGIN
  IF to_regprocedure('context.grant_static_roles()') IS NOT NULL
     AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_mcp') THEN
    PERFORM context.grant_static_roles();
  END IF;
END
$$;
