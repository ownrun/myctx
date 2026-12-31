-- Only these rows say where a moved mail was, and the older log cannot name what an assistant did there.
DO $$
BEGIN
  IF EXISTS (SELECT FROM ingest.mail_changes) OR EXISTS (SELECT FROM context.audit_log WHERE table_name = 'ingest.mail_changes') THEN
    RAISE feature_not_supported USING MESSAGE = 'myctx has moved mails, and the older version cannot move them back';
  END IF;
END;
$$;
DROP TABLE ingest.mail_changes;
DROP DOMAIN context.mail_change_state;
DROP DOMAIN context.mail_action;
ALTER TABLE ingest.connected_accounts DROP COLUMN changes_explained_at;
ALTER TABLE context.audit_log
DROP CONSTRAINT audit_log_record,
DROP CONSTRAINT audit_log_table_name_check,
ADD CONSTRAINT audit_log_record CHECK (
  (record_id IS NULL) = (
    table_name IN (
      'context.circles', 'context.circle_members', 'context.users', 'mcp.user_invites', 'mcp.user_identities'
    )
  )
),
ADD CONSTRAINT audit_log_table_name_check CHECK (
  table_name IN (
    'context.records',
    'context.record_members',
    'context.record_circles',
    'context.record_links',
    'context.circles',
    'context.circle_members',
    'context.users',
    'mcp.user_invites',
    'mcp.user_identities',
    'context.documents',
    'context.document_members',
    'context.document_circles',
    'context.document_links',
    'vault.secrets',
    'vault.files',
    'vault.entries'
  )
);

ALTER DOMAIN context.call_action DROP CONSTRAINT call_action_check;
ALTER DOMAIN context.call_action ADD CONSTRAINT call_action_check CHECK (
  value IN (
    'create', 'update', 'restore_version', 'move', 'share', 'unshare', 'set_role', 'leave', 'add_member',
    'remove_member', 'mark_sensitive', 'mark_ordinary', 'archive', 'restore', 'delete', 'link', 'unlink'
  )
);
