-- Both kinds get the one level, so no assistant can do more than before.
ALTER TABLE context.agents
ADD COLUMN documents_level context.record_level DEFAULT 'edit' NOT NULL,
ADD COLUMN files_level context.record_level DEFAULT 'edit' NOT NULL;
UPDATE context.agents SET documents_level = level, files_level = level;
ALTER TABLE context.agents DROP COLUMN level;

UPDATE context.action_requests
SET
  action = jsonb_set(
    action, '{limits}', (action -> 'limits') - 'level' || jsonb_build_object(
      'documents', action -> 'limits' -> 'level', 'files', action -> 'limits' -> 'level'
    )
  )
WHERE action ->> 'do' = 'set_assistant_access';
