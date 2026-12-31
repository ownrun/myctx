ALTER TABLE context.agents RENAME COLUMN use_connected_accounts TO use_plugins;
ALTER TABLE context.agents RENAME CONSTRAINT agents_use_connected_accounts TO agents_use_plugins;
UPDATE context.action_requests
SET
  action = jsonb_set(action, '{limits}', (action -> 'limits') - 'use_connected_accounts' || jsonb_build_object(
    'use_plugins', action -> 'limits' -> 'use_connected_accounts'
  ))
WHERE action -> 'limits' ? 'use_connected_accounts';
