-- The rest of what an assistant learns after a click: records where somebody keeps a higher role, and attached files
-- that the person could not change.
ALTER TABLE context.action_requests
ADD COLUMN kept uuid[] DEFAULT '{}' NOT NULL,
ADD COLUMN files_stuck uuid[] DEFAULT '{}' NOT NULL;
