-- The switch "Use connected accounts" still had its old name. Only names change.
ALTER TABLE context.agents RENAME COLUMN use_plugins TO use_connected_accounts;
ALTER TABLE context.agents RENAME CONSTRAINT agents_use_plugins TO agents_use_connected_accounts;
UPDATE context.action_requests
SET
  action = jsonb_set(action, '{limits}', (action -> 'limits') - 'use_plugins' || jsonb_build_object(
    'use_connected_accounts', action -> 'limits' -> 'use_plugins'
  ))
WHERE action -> 'limits' ? 'use_plugins';
