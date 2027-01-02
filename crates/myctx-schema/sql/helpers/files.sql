-- All versions of all files that the caller can see, as one list. Only tests need it.
CREATE TEMP VIEW files WITH (security_invoker = true) AS
SELECT
  v.id,
  v.record_id,
  l.from_id AS document_id,
  v.version,
  v.title AS filename,
  v.mime_type,
  v.external_uri,
  v.size_bytes,
  v.checksum,
  v.created_by,
  r.sensitive,
  coalesce(v.replaced_at, r.archived_at) AS archived_at
FROM context.record_versions v JOIN context.records r ON r.id = v.record_id
LEFT JOIN context.record_links l ON l.to_id = r.id AND l.relation = 'attachment'
WHERE r.kind = 'file';
GRANT SELECT ON files TO myctx_request;
