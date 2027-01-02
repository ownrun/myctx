-- Keep the history of what assistants changed.
DO $$
BEGIN
  IF EXISTS (SELECT FROM context.audit_log WHERE table_name = 'ingest.email_triage' OR call_action IN ('dismiss', 'undismiss')) THEN
    RAISE feature_not_supported USING MESSAGE = 'the older version cannot show items that assistants hid or showed again';
  END IF;
END;
$$;
ALTER DOMAIN context.call_action DROP CONSTRAINT call_action_check;
ALTER DOMAIN context.call_action ADD CONSTRAINT call_action_check CHECK (
  value IN (
    'create', 'update', 'restore_version', 'move', 'share', 'unshare', 'set_role', 'leave', 'add_member',
    'remove_member', 'mark_sensitive', 'mark_ordinary', 'archive', 'restore', 'delete', 'link', 'unlink',
    'archive_mail', 'unarchive_mail', 'draft_mail', 'delete_mail', 'save_connected_file', 'delete_connected_file',
    'send_mail'
  )
);
ALTER TABLE context.audit_log
DROP CONSTRAINT audit_log_record,
DROP CONSTRAINT audit_log_table_name_check,
ADD CONSTRAINT audit_log_record CHECK (
  (record_id IS NULL) = (
    table_name IN (
      'context.circles', 'context.circle_members', 'context.users', 'mcp.user_invites', 'mcp.user_identities',
      'ingest.mail_changes', 'ingest.file_changes'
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
    'ingest.mail_changes', 'ingest.file_changes',
    'context.documents',
    'context.document_members',
    'context.document_circles',
    'context.document_links',
    'vault.secrets',
    'vault.files',
    'vault.entries'
  )
);
