-- Every saved change of a file makes a version, as for a document, and a file counts in the quota like a document.

-- 1. The newest version of each file holds the present state of the file.
ALTER TABLE context.record_versions DROP CONSTRAINT record_versions_contents;
-- Only new contents made a version. So the title or the text can be newer than the newest version.
CREATE TEMP TABLE changed_files ON COMMIT DROP AS
SELECT
  r.id AS record_id,
  v.id AS old_id,
  uuidv7() AS new_id,
  -- From the first change on, the old title and text were not current any more. Who got access later may not see them.
  coalesce((
    SELECT min(l.changed_at) FROM context.audit_log l
    WHERE
      l.record_id = r.id AND l.changed_at >= v.created_at AND l.version_id IS null
      AND l.action = 'UPDATE' AND l.changed_fields && '{title,body}'
  ), v.created_at) AS replaced_at
FROM context.records r
JOIN context.record_versions v ON v.record_id = r.id AND v.replaced_at IS null
JOIN context.record_texts t ON t.record_id = r.id
WHERE
  r.kind = 'file'
  AND (v.title, v.body, v.sealed::bytea) IS DISTINCT FROM (r.title::text, t.body::text, t.sealed::bytea);
UPDATE context.record_versions v SET replaced_at = c.replaced_at FROM changed_files c
WHERE v.id = c.old_id;
INSERT INTO
  context.record_versions (
    id, record_id, kind, version, title, body, sealed, tags, starts_on, ends_on,
    mime_type, checksum, external_uri, size_bytes, created_by, actor_app, change_reason, created_at
  )
SELECT
  c.new_id,
  r.id,
  'file',
  v.version + 1,
  r.title,
  t.body,
  t.sealed,
  r.tags,
  r.starts_on,
  r.ends_on,
  v.mime_type,
  v.checksum,
  v.external_uri,
  v.size_bytes,
  CASE WHEN l.id IS null THEN r.updated_by ELSE l.changed_by END,
  l.actor_app,
  l.change_reason,
  coalesce(l.changed_at, r.updated_at)
FROM changed_files c
JOIN context.records r ON r.id = c.record_id
JOIN context.record_texts t ON t.record_id = r.id
JOIN context.record_versions v ON v.id = c.old_id
LEFT JOIN LATERAL (
  SELECT a.* FROM context.audit_log a
  WHERE
    a.record_id = r.id AND a.changed_at >= v.created_at AND a.version_id IS null AND a.action = 'UPDATE'
    AND a.changed_fields && '{title,body,tags,starts_on,ends_on}'
  ORDER BY a.changed_at DESC, a.id DESC LIMIT 1
) l ON true;
-- The contents are the same, so what was read from them and its vectors go along.
UPDATE context.record_chunks x SET version_id = c.new_id FROM changed_files c
WHERE x.version_id = c.old_id;
UPDATE context.record_pages x SET version_id = c.new_id FROM changed_files c
WHERE x.version_id = c.old_id;
UPDATE context.record_versions v SET tags = r.tags, starts_on = r.starts_on, ends_on = r.ends_on
FROM context.records r
WHERE r.id = v.record_id AND v.kind = 'file' AND v.replaced_at IS null AND v.tags IS null;
ALTER TABLE context.record_versions
ADD CONSTRAINT record_versions_contents CHECK (
  CASE kind
    WHEN 'document' THEN num_nonnulls(checksum, external_uri, mime_type, size_bytes) = 0
    ELSE mime_type IS NOT null AND num_nonnulls(checksum, external_uri) > 0
  END
),
ADD CONSTRAINT record_versions_details CHECK (
  tags IS NOT null OR kind = 'file' AND replaced_at IS NOT null AND num_nonnulls(starts_on, ends_on) = 0
);

-- 2. The quota. The same contents in several versions of a file count once, for the person who added them first.
CREATE TEMP TABLE counted ON COMMIT DROP AS
SELECT
  q.object_id,
  q.user_id,
  v.record_id,
  v.version,
  coalesce(v.size_bytes, 0) AS bytes,
  row_number() OVER (
    PARTITION BY v.record_id, coalesce(v.checksum, v.external_uri) ORDER BY v.size_bytes DESC NULLS LAST, v.version
  ) AS place
FROM context.quota_objects q JOIN context.record_versions v ON v.id = q.object_id
WHERE q.kind = 'file_bytes';
DELETE FROM context.quota_objects q USING counted c
WHERE q.kind = 'file_bytes' AND q.object_id = c.object_id AND c.place > 1;
-- The row without a user counts for the whole server.
UPDATE context.quota_usage u SET used = u.used - twice.bytes
FROM (
  SELECT
    CASE WHEN NOT p.everybody THEN c.user_id END AS user_id,
    sum(c.bytes) AS bytes
  FROM counted c JOIN (VALUES (true), (false)) p (everybody) ON p.everybody OR c.user_id IS NOT null
  WHERE c.place > 1
  GROUP BY CASE WHEN NOT p.everybody THEN c.user_id END
) twice
WHERE u.resource = 'file_bytes' AND u.user_id IS NOT DISTINCT FROM twice.user_id;
-- A file counts as a record, with its title and text, for the person who added it. If nobody knows who that was, it is
-- the one who pays for the first contents. Nobody checks the limits here.
CREATE TEMP TABLE added ON COMMIT DROP AS
WITH payers AS (
  SELECT DISTINCT ON (record_id)
    record_id,
    user_id
  FROM counted
  ORDER BY record_id, version
)

SELECT
  r.id,
  coalesce(r.created_by, c.user_id) AS user_id,
  octet_length(r.title)::bigint + octet_length(t.body) + coalesce(octet_length(t.sealed) - 49, 0) AS bytes
FROM context.records r JOIN context.record_texts t ON t.record_id = r.id
LEFT JOIN payers c ON c.record_id = r.id
WHERE r.kind = 'file';
INSERT INTO context.quota_objects (kind, object_id, user_id)
SELECT
  'content_bytes',
  id,
  user_id
FROM added;
INSERT INTO context.quota_usage AS u (user_id, resource, used)
SELECT
  CASE WHEN NOT p.everybody THEN a.user_id END AS user_id,
  n.resource,
  sum(n.used)
FROM added a
CROSS JOIN LATERAL (VALUES ('documents', 1::bigint), ('content_bytes', a.bytes)) n (resource, used)
JOIN (VALUES (true), (false)) p (everybody) ON p.everybody OR a.user_id IS NOT null
GROUP BY CASE WHEN NOT p.everybody THEN a.user_id END, n.resource
ON CONFLICT (user_id, resource) DO UPDATE SET used = u.used + excluded.used;

-- 3. A new file takes the same details as a new document, also when it is uploaded in parts.
ALTER TABLE mcp.blob_uploads
ADD COLUMN details jsonb DEFAULT '{}' NOT NULL,
ADD COLUMN published_version_id uuid,
ALTER COLUMN description TYPE context.document_body;
