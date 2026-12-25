-- Dates cleared by the upgrade stay empty. The audit log has the original values.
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
  (new_data ->> 'starts_on')::timestamptz AS starts_on,
  (new_data ->> 'ends_on')::timestamptz AS ends_on,
  (new_data ->> 'archived_at')::timestamptz AS archived_at,
  old_data AS changed_from
FROM context.audit_log
WHERE table_name = 'context.documents' AND action IN ('INSERT', 'UPDATE') AND new_data IS NOT NULL
  AND NOT COALESCE((new_data ->> 'redacted')::boolean, false);

ALTER TABLE context.documents
  DROP CONSTRAINT documents_starts_on_check,
  DROP CONSTRAINT documents_ends_on_check;
