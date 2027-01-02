-- An older server cannot answer file questions or show these calls.
DO $$
BEGIN
  IF EXISTS (SELECT FROM context.action_requests WHERE action ->> 'do' = 'delete_connected_file')
    OR EXISTS (SELECT FROM ingest.file_changes)
    OR EXISTS (SELECT FROM context.audit_log WHERE table_name = 'ingest.file_changes') THEN
    RAISE feature_not_supported USING MESSAGE = 'connected file requests or actions still need this version';
  END IF;
END;
$$;
DROP TABLE ingest.file_changes;
DROP DOMAIN context.file_change_state;
ALTER TABLE context.action_requests RENAME COLUMN item_list TO mail_list;
ALTER TABLE context.action_requests RENAME COLUMN account_revision TO mail_revision;
ALTER TABLE context.action_requests RENAME COLUMN item_changes TO mail_changes;
ALTER DOMAIN context.call_action DROP CONSTRAINT call_action_check;
ALTER DOMAIN context.call_action ADD CONSTRAINT call_action_check CHECK (
  value IN (
    'create', 'update', 'restore_version', 'move', 'share', 'unshare', 'set_role', 'leave', 'add_member',
    'remove_member', 'mark_sensitive', 'mark_ordinary', 'archive', 'restore', 'delete', 'link', 'unlink',
    'archive_mail', 'unarchive_mail', 'draft_mail', 'delete_mail'
  )
);
ALTER TABLE context.audit_log
DROP CONSTRAINT audit_log_record,
DROP CONSTRAINT audit_log_table_name_check,
ADD CONSTRAINT audit_log_record CHECK (
  (record_id IS NULL) = (
    table_name IN (
      'context.circles', 'context.circle_members', 'context.users', 'mcp.user_invites', 'mcp.user_identities',
      'ingest.mail_changes'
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
    'ingest.mail_changes',
    'context.documents',
    'context.document_members',
    'context.document_circles',
    'context.document_links',
    'vault.secrets',
    'vault.files',
    'vault.entries'
  )
);
