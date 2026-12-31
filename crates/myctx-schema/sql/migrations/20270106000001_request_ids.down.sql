-- The older rules cannot read these requests. Other denials stay.
DELETE FROM context.action_requests
WHERE denied_at IS NULL OR person IS NOT NULL;
ALTER TABLE context.action_requests
DROP COLUMN person, DROP COLUMN revisions, DROP COLUMN unchanged, DROP COLUMN files_left_out;
ALTER TABLE context.agents DROP COLUMN denials;
