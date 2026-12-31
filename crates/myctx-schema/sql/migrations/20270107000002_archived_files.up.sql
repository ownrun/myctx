-- From now on an archived file opens for everybody who has access to it, as an archived document does. If a sensitive
-- one would open for somebody new through a circle, stop sharing it with that circle, as its owner could do. The
-- changelog has a query that lists these files before the upgrade. Files in the trash stay as they are, because before
-- the upgrade they opened for everybody too when their owner restored them.
CREATE TEMP TABLE stopped ON COMMIT DROP AS
SELECT
  l.record_id,
  l.circle,
  l.access,
  l.added_by,
  l.added_at
FROM context.records r
JOIN context.record_circles l ON l.record_id = r.id
JOIN context.circles c ON c.name = l.circle AND c.archived_at IS null
WHERE r.kind = 'file' AND r.sensitive AND r.archived_at IS NOT null AND r.deleted_at IS null AND EXISTS (
  SELECT FROM context.circle_members m
  -- Whom an owner gave the file directly keeps it.
  WHERE
    m.circle = l.circle
    AND NOT EXISTS (
      SELECT FROM context.record_members d
      WHERE d.record_id = r.id AND d.user_id = m.user_id
    )
    AND r.archived_at < (
      SELECT min(greatest(o.added_at, p.joined_at))
      FROM context.record_circles o
      JOIN context.circles a ON a.name = o.circle AND a.archived_at IS null
      JOIN context.circle_members p ON p.circle = o.circle AND p.user_id = m.user_id
      WHERE o.record_id = r.id
    )
);

DELETE FROM context.record_circles l USING stopped s
WHERE l.record_id = s.record_id AND l.circle = s.circle;
INSERT INTO context.audit_log (table_name, action, record_id, space, change_reason, changed_fields, old_data)
SELECT
  'context.record_circles',
  'DELETE',
  s.record_id,
  s.circle,
  'Upgrade: it was archived before somebody got access through this circle',
  '{access,added_at,added_by,circle,record_id}',
  to_jsonb(s)
FROM stopped s;

-- A file cannot stay in the space of a circle that it is not shared with.
WITH homes AS (
  SELECT
    r.id,
    r.space,
    coalesce(
      (
        SELECT min(l.circle) FROM context.record_circles l
        JOIN context.circles c ON c.name = l.circle AND c.archived_at IS null
        WHERE l.record_id = r.id
      ),
      (
        SELECT u.username FROM context.record_members m JOIN context.users u ON u.id = m.user_id
        WHERE m.record_id = r.id AND m.role = 'owner'
        ORDER BY u.id IS NOT DISTINCT FROM r.created_by DESC, u.username LIMIT 1
      )
    ) AS home
  FROM context.records r JOIN stopped s ON s.record_id = r.id AND s.circle = r.space
),

moved AS (
  UPDATE context.records r
  SET space = h.home, revision = r.revision + 1, updated_by = null, updated_at = now()
  FROM homes h
  WHERE r.id = h.id AND h.home IS NOT null
  RETURNING r.id, r.revision, h.space AS old_space, r.space
)

INSERT INTO context.audit_log (table_name, action, record_id, revision, space, changed_fields, old_data, new_data)
SELECT
  'context.records',
  'UPDATE',
  id,
  revision,
  space,
  '{space}',
  jsonb_build_object('space', old_space),
  jsonb_build_object('space', space)
FROM moved;

-- An assistant no longer asks for a restore, so the server cannot read these requests, also after a denial.
DELETE FROM context.action_requests
WHERE action ->> 'do' = 'restore';
