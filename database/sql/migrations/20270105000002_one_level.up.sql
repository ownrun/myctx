-- One level for documents and files: the lower of the two, so that no assistant can do more than before.
ALTER TABLE context.agents ADD COLUMN level context.record_level DEFAULT 'edit' NOT NULL;
UPDATE context.agents SET level = CASE
  WHEN 'find' IN (documents_level, files_level) THEN 'find'
  WHEN 'read' IN (documents_level, files_level) THEN 'read'
  ELSE 'edit'
END;

-- The same for what an assistant asked for. A level that it did not name stays as it is.
WITH asked AS (
  SELECT
    q.id,
    q.action -> 'limits' ->> 'documents' IS NULL AND q.action -> 'limits' ->> 'files' IS NULL AS no_level,
    coalesce(q.action -> 'limits' ->> 'documents', a.documents_level) AS documents,
    coalesce(q.action -> 'limits' ->> 'files', a.files_level) AS files
  FROM context.action_requests q
  LEFT JOIN context.agents a ON a.user_id = q.user_id AND a.agent_id = q.action ->> 'assistant'
  WHERE q.action ->> 'do' = 'set_assistant_access'
)

UPDATE context.action_requests q
SET
  action = jsonb_set(
    q.action, '{limits}', (q.action -> 'limits') - 'documents' - 'files' || jsonb_build_object('level', CASE
      WHEN w.no_level THEN NULL
      WHEN 'find' IN (w.documents, w.files) THEN 'find'
      WHEN 'read' IN (w.documents, w.files) THEN 'read'
      ELSE 'edit'
    END)
  )
FROM asked w
WHERE w.id = q.id;

ALTER TABLE context.agents DROP COLUMN documents_level, DROP COLUMN files_level;
