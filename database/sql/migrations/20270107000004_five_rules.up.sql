-- An open request can say something else on the page now, or be of a kind that the server does not know any more. The
-- assistant can ask again. A denial stays, and so do results and approvals.
DELETE FROM context.action_requests
WHERE denied_at IS NULL AND done_at IS NULL;

-- After a deletion: the last day in the trash.
ALTER TABLE context.action_requests ADD COLUMN purge_at timestamptz;
