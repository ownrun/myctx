-- The versions of documents that had fields, against the log from before the upgrade: each save of the text and each
-- save or removal of a field made one version, with the text and the values of that moment, by the person and app and
-- for the reason in the log.
WITH moments AS (
  SELECT f.document_id, f.since AS at, l.id FROM test.fields f JOIN test.log l ON l.action = 'INSERT' AND l.new_data ->> 'version_id' = f.id::text
  UNION ALL
  SELECT DISTINCT f.document_id, f.archived_at, l.id FROM test.fields f JOIN test.log l ON l.action = 'UPDATE'
    AND l.new_data ->> 'entry_id' = f.entry_id::text AND (l.new_data ->> 'archived_at')::timestamptz = f.archived_at
  UNION ALL
  SELECT document_id, changed_at, id FROM test.log WHERE table_name = 'context.documents' AND document_id IN (SELECT document_id FROM test.fields)
    AND (action = 'INSERT' OR changed_fields && '{title,body,tags,starts_on,ends_on}')
), expected AS (
  SELECT m.document_id, m.at, row_number() OVER (PARTITION BY m.document_id ORDER BY m.at) AS version, l.changed_at, l.changed_by, l.actor_app, l.change_reason,
    ARRAY(SELECT f.name || f.value FROM test.fields f WHERE f.document_id = m.document_id AND f.since <= m.at AND (f.until IS NULL OR f.until > m.at) ORDER BY 1) AS fields,
    -- A field that was saved together with a new document is a moment older than its text.
    coalesce(
      (SELECT t.new_data ->> 'body' FROM test.log t JOIN moments o ON o.id = t.id WHERE t.table_name = 'context.documents' AND o.document_id = m.document_id AND o.at <= m.at ORDER BY o.at DESC LIMIT 1),
      (SELECT t.new_data ->> 'body' FROM test.log t WHERE t.table_name = 'context.documents' AND t.document_id = m.document_id ORDER BY t.id LIMIT 1)) AS body
  FROM (SELECT document_id, at, min(id) AS id FROM moments GROUP BY 1, 2) m JOIN test.log l ON l.id = m.id
), got AS (
  SELECT v.*, test.body(test.text(v.body, v.sealed)) AS own_text, ARRAY(SELECT f.name || f.value FROM (SELECT DISTINCT name, value FROM test.fields WHERE document_id = v.record_id) f
    WHERE strpos(test.text(v.body, v.sealed), '### ' || f.name || E'\n\n~~~') > 0 AND strpos(test.text(v.body, v.sealed), E'~\n' || f.value || E'\n~~~') > 0 ORDER BY 1) AS fields
  FROM context.record_versions v WHERE v.record_id IN (SELECT document_id FROM test.fields)
)
SELECT format('%s %s: %s %s %s %s %s %s, expected %s %s %s %s %s %s', test.name(coalesce(e.document_id, g.record_id)), coalesce(e.version, g.version),
  g.created_at, g.created_by, g.actor_app, g.change_reason, g.own_text, g.fields, e.at, e.changed_by, e.actor_app, e.change_reason, e.body, e.fields)
FROM expected e FULL JOIN got g ON g.record_id = e.document_id AND g.version = e.version
WHERE (e.changed_by, e.actor_app, e.change_reason, e.body, e.fields) IS DISTINCT FROM (g.created_by, g.actor_app, g.change_reason, g.own_text, g.fields)
  OR g.created_at NOT BETWEEN e.at AND e.changed_at
