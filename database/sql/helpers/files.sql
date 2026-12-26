-- All versions of all files that the caller can see, as one list. Only tests need it.
CREATE TEMP VIEW files WITH (security_invoker = true) AS
SELECT
  f.id,
  f.entry_id,
  e.document_id,
  f.revision,
  f.filename,
  f.description,
  f.mime_type,
  f.external_uri,
  f.size_bytes,
  f.checksum,
  f.created_by,
  e.is_secret,
  coalesce(f.replaced_at, e.archived_at) AS archived_at
FROM vault.file_versions f JOIN vault.entries e ON e.id = f.entry_id;
GRANT SELECT ON files TO myctx_user;
