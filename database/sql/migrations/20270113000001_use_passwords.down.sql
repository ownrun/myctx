-- The older server cannot read these requests.
DELETE FROM context.action_requests
WHERE action -> 'limits' ? 'use_passwords';

ALTER TABLE context.agents DROP COLUMN use_passwords;
