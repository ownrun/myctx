-- The versions of the new documents against the log from before the upgrade: each save and each removal of a field
-- made one version, with the values of that moment, by the person and app and for the reason in the log.
WITH moments AS (
  SELECT f.document_id, f.since AS at, l.id FROM test.fields f JOIN test.log l ON l.action = 'INSERT' AND l.new_data ->> 'version_id' = f.id::text
  UNION ALL
  SELECT DISTINCT f.document_id, f.archived_at, l.id FROM test.fields f JOIN test.log l ON l.action = 'UPDATE'
    AND l.new_data ->> 'entry_id' = f.entry_id::text AND (l.new_data ->> 'archived_at')::timestamptz = f.archived_at
), expected AS (
  SELECT m.document_id, m.at, row_number() OVER (PARTITION BY m.document_id ORDER BY m.at) AS version, l.changed_at, l.changed_by, l.actor_app, l.change_reason,
    ARRAY(SELECT f.name || f.value FROM test.fields f WHERE f.document_id = m.document_id AND f.since <= m.at AND (f.until IS NULL OR f.until > m.at) ORDER BY 1) AS fields
  FROM (SELECT document_id, at, min(id) AS id FROM moments GROUP BY 1, 2) m JOIN test.log l ON l.id = m.id
), got AS (
  SELECT m.doc, v.*, ARRAY(SELECT f.name || f.value FROM (SELECT DISTINCT name, value FROM test.fields WHERE document_id = m.doc) f
    WHERE strpos(v.body, '### ' || f.name || E'\n\n~~~') > 0 AND strpos(v.body, E'~\n' || f.value || E'\n~~~') > 0 ORDER BY 1) AS fields
  FROM context.record_versions v JOIN test.moved m ON m.id = v.record_id
)
SELECT format('%s %s: %s %s %s %s %s, expected %s %s %s %s %s', test.name(coalesce(e.document_id, g.doc)), coalesce(e.version, g.version),
  g.created_at, g.created_by, g.actor_app, g.change_reason, g.fields, e.at, e.changed_by, e.actor_app, e.change_reason, e.fields)
FROM expected e FULL JOIN got g ON g.doc = e.document_id AND g.version = e.version
WHERE (e.changed_by, e.actor_app, e.change_reason, e.fields) IS DISTINCT FROM (g.created_by, g.actor_app, g.change_reason, g.fields)
  OR g.created_at NOT BETWEEN e.at AND e.changed_at
