-- The log can say that the contents of a file are missing in the store.
ALTER TABLE context.audit_log DROP CONSTRAINT audit_log_action_check;
ALTER TABLE context.audit_log
ADD CONSTRAINT audit_log_action_check CHECK (action IN ('INSERT', 'UPDATE', 'DELETE', 'READ', 'MISSING'));
