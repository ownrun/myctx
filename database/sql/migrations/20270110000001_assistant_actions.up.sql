-- What an assistant did, in words of its own. The names are those of the actions in MCP.
CREATE DOMAIN context.call_action AS text CHECK (
  value IN (
    'create', 'update', 'restore_version', 'move', 'share', 'unshare', 'set_role', 'leave', 'add_member',
    'remove_member', 'mark_sensitive', 'mark_ordinary', 'archive', 'restore', 'delete', 'link', 'unlink'
  )
);

-- Older entries do not say which assistant made a change, so these stay empty there.
ALTER TABLE context.audit_log
ADD COLUMN agent_id context.agent_id,
ADD COLUMN call_id uuid,
ADD COLUMN call_action context.call_action,
ADD COLUMN allowed boolean;
CREATE INDEX audit_log_call ON context.audit_log (changed_by, call_id DESC, id) WHERE call_id IS NOT NULL;
