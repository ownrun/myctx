-- Revert RFC 0006 Phase 1: restore `vault.active_files` without `external_size_bytes`,
-- drop `vault.files.external_size_bytes`, and re-apply static role grants.

DROP VIEW IF EXISTS vault.active_files;

CREATE VIEW vault.active_files
WITH (security_invoker = true) AS
SELECT
  id, item_id, filename, description, mime_type, external_uri,
  (data IS NOT NULL) AS has_data,
  size_bytes, checksum, created_by, created_at
FROM vault.files
WHERE archived_at IS NULL;

ALTER TABLE vault.files
  DROP COLUMN IF EXISTS external_size_bytes;

-- Re-apply static role grants when Migration 12+ and static roles are already present.
DO $$
BEGIN
  IF to_regprocedure('context.grant_static_roles()') IS NOT NULL
     AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_mcp') THEN
    PERFORM context.grant_static_roles();
  END IF;
END
$$;
