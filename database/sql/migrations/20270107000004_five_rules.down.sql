-- The older server cannot read these requests. It knows `unshare` too, but without the circle.
DELETE FROM context.action_requests
WHERE action ->> 'do' IN ('join_ownership', 'delete') OR action ->> 'do' = 'unshare' AND action ? 'circle';

ALTER TABLE context.action_requests DROP COLUMN purge_at;
