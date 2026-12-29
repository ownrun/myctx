-- The entries stay, as the older server writes them. The index goes with its columns.
ALTER TABLE context.audit_log
DROP COLUMN agent_id, DROP COLUMN call_id, DROP COLUMN call_action, DROP COLUMN allowed;
DROP DOMAIN context.call_action;
