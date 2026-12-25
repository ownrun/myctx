-- The server cannot read a date after 9999-12-30 22:00 UTC or an infinite one, so one such document
-- would break every list that contains it. "Never" is NULL. The audit log keeps the original value.
-- The documents themselves do not change, so keep their versions, history and update times.
ALTER TABLE context.documents DISABLE TRIGGER USER;
UPDATE context.documents SET starts_on = NULL
WHERE NOT (starts_on > '-infinity' AND starts_on < '9999-12-30 22:00:01+00');
UPDATE context.documents SET ends_on = NULL
WHERE NOT (ends_on > '-infinity' AND ends_on < '9999-12-30 22:00:01+00');
ALTER TABLE context.documents ENABLE TRIGGER USER;

ALTER TABLE context.documents
  ADD CONSTRAINT documents_starts_on_check CHECK (starts_on > '-infinity' AND starts_on < '9999-12-30 22:00:01+00'),
  ADD CONSTRAINT documents_ends_on_check CHECK (ends_on > '-infinity' AND ends_on < '9999-12-30 22:00:01+00');

-- Old versions come from the audit log, which can still hold such dates.
CREATE OR REPLACE VIEW context.document_versions WITH (security_invoker=true) AS
SELECT document_id,
  document_version AS version,
  changed_at,
  changed_by,
  actor_app,
  change_reason,
  changed_fields,
  new_data ->> 'space' AS space,
  new_data ->> 'title' AS title,
  new_data ->> 'body' AS body,
  ARRAY(SELECT jsonb_array_elements_text(COALESCE(new_data -> 'tags', '[]'))) AS tags,
  CASE WHEN (new_data ->> 'starts_on')::timestamptz > '-infinity'
        AND (new_data ->> 'starts_on')::timestamptz < '9999-12-30 22:00:01+00'
       THEN (new_data ->> 'starts_on')::timestamptz END AS starts_on,
  CASE WHEN (new_data ->> 'ends_on')::timestamptz > '-infinity'
        AND (new_data ->> 'ends_on')::timestamptz < '9999-12-30 22:00:01+00'
       THEN (new_data ->> 'ends_on')::timestamptz END AS ends_on,
  (new_data ->> 'archived_at')::timestamptz AS archived_at,
  old_data AS changed_from
FROM context.audit_log
WHERE table_name = 'context.documents' AND action IN ('INSERT', 'UPDATE') AND new_data IS NOT NULL
  AND NOT COALESCE((new_data ->> 'redacted')::boolean, false);
