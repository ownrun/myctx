-- The older server cannot read these requests. Those to the phone go with them.
DELETE FROM context.action_requests
WHERE action ->> 'do' = 'show_password';

ALTER TABLE ingest.password_sign_ins
DROP COLUMN request_id,
ADD PRIMARY KEY (plugin_id);
