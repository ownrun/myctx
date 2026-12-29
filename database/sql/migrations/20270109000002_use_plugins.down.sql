-- The older server cannot read these requests.
DELETE FROM context.action_requests
WHERE action -> 'limits' ? 'use_plugins';

-- The scopes of the sign-in decide again.
ALTER TABLE context.agents DROP COLUMN use_plugins;
