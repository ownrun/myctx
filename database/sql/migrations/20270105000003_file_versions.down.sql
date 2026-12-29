-- The old version looks for a version with the reserved ID, and deletes the contents if there is none.
UPDATE mcp.blob_uploads SET status = 'published', encrypted_dek = null
WHERE status = 'object_committed' AND published_version_id IS NOT null;
DO $$
BEGIN
  IF EXISTS (SELECT FROM context.record_versions
             WHERE kind = 'file' AND replaced_at IS NOT NULL AND (cardinality(tags) > 0 OR num_nonnulls(starts_on, ends_on) > 0)) THEN
    RAISE feature_not_supported USING MESSAGE =
      'Earlier versions of files have tags or dates, and the old version cannot keep them. Restore the backup from before the upgrade';
  ELSIF EXISTS (SELECT FROM mcp.blob_uploads WHERE status NOT IN ('published', 'aborted')
               AND (details <> '{}' OR char_length(description) > 500 OR description ~ '[[:cntrl:]]')) THEN
    RAISE feature_not_supported USING MESSAGE =
      'Files with a title, tags, dates or a long description are being uploaded. Finish or cancel these uploads first';
  END IF;
END $$;
-- Finished uploads only need their description as long as somebody can ask for the result.
UPDATE mcp.blob_uploads SET description = ''
WHERE char_length(description) > 500 OR description ~ '[[:cntrl:]]';
ALTER TABLE mcp.blob_uploads DROP COLUMN details, DROP COLUMN published_version_id,
ALTER COLUMN description TYPE context.short_description;

-- Each version of a file counts for the person who made it, and its title and text do not.
CREATE TEMP TABLE added ON COMMIT DROP AS
SELECT
  q.user_id,
  octet_length(r.title)::bigint + octet_length(t.body) + coalesce(octet_length(t.sealed) - 49, 0) AS bytes
FROM context.quota_objects q JOIN context.records r ON r.id = q.object_id AND r.kind = 'file'
JOIN context.record_texts t ON t.record_id = r.id
WHERE q.kind = 'content_bytes';
DELETE FROM context.quota_objects q USING context.records r
WHERE q.kind = 'content_bytes' AND r.id = q.object_id AND r.kind = 'file';
CREATE TEMP TABLE uncounted ON COMMIT DROP AS
SELECT
  v.id,
  coalesce(v.created_by, c.user_id) AS user_id,
  coalesce(v.size_bytes, 0) AS bytes
FROM context.record_versions v JOIN LATERAL (
  SELECT q.user_id FROM context.record_versions x
  JOIN context.quota_objects q ON q.kind = 'file_bytes' AND q.object_id = x.id
  WHERE x.record_id = v.record_id AND coalesce(x.checksum, x.external_uri) = coalesce(v.checksum, v.external_uri)
  ORDER BY x.version LIMIT 1
) c ON true
LEFT JOIN context.quota_objects own ON own.kind = 'file_bytes' AND own.object_id = v.id
WHERE v.kind = 'file' AND own.object_id IS null;
INSERT INTO context.quota_objects (kind, object_id, user_id)
SELECT
  'file_bytes',
  id,
  user_id
FROM uncounted;
-- The row without a user counts for the whole server.
UPDATE context.quota_usage u SET used = u.used - gone.used
FROM (
  SELECT
    CASE WHEN NOT p.everybody THEN a.user_id END AS user_id,
    n.resource,
    sum(n.used) AS used
  FROM added a
  CROSS JOIN LATERAL (VALUES ('documents', 1::bigint), ('content_bytes', a.bytes)) n (resource, used)
  JOIN (VALUES (true), (false)) p (everybody) ON p.everybody OR a.user_id IS NOT null
  GROUP BY CASE WHEN NOT p.everybody THEN a.user_id END, n.resource
) gone
WHERE u.resource = gone.resource AND u.user_id IS NOT DISTINCT FROM gone.user_id;
INSERT INTO context.quota_usage AS u (user_id, resource, used)
SELECT
  CASE WHEN NOT p.everybody THEN x.user_id END AS user_id,
  'file_bytes' AS resource,
  sum(x.bytes)
FROM uncounted x JOIN (VALUES (true), (false)) p (everybody) ON p.everybody OR x.user_id IS NOT null
GROUP BY CASE WHEN NOT p.everybody THEN x.user_id END
ON CONFLICT (user_id, resource) DO UPDATE SET used = u.used + excluded.used;

ALTER TABLE context.record_versions DROP CONSTRAINT record_versions_contents, DROP CONSTRAINT record_versions_details;
UPDATE context.record_versions SET tags = null, starts_on = null, ends_on = null
WHERE kind = 'file' AND tags IS NOT null;
ALTER TABLE context.record_versions ADD CONSTRAINT record_versions_contents CHECK (
  CASE kind
    WHEN 'document' THEN tags IS NOT null AND num_nonnulls(checksum, external_uri, mime_type, size_bytes) = 0
    ELSE
      mime_type IS NOT null AND num_nonnulls(checksum, external_uri) > 0
      AND num_nonnulls(tags, starts_on, ends_on) = 0
  END
);
