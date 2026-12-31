-- The person decides again, because an approval is going to allow more: it goes on while its record is archived. And a
-- request needs what older ones do not have. A denial stays. No other migration ends them all.
DELETE FROM context.record_grants
WHERE denied_at IS NULL;
DELETE FROM context.action_requests
WHERE denied_at IS NULL;

ALTER TABLE context.action_requests
ADD COLUMN person uuid REFERENCES context.users (id) ON DELETE CASCADE,
ADD COLUMN revisions integer[] DEFAULT '{}' NOT NULL,
ADD COLUMN unchanged uuid[] DEFAULT '{}' NOT NULL,
ADD COLUMN files_left_out uuid[] DEFAULT '{}' NOT NULL;

ALTER TABLE context.agents ADD COLUMN denials timestamptz[] DEFAULT '{}' NOT NULL;
