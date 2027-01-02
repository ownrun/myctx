DO $$
BEGIN
  IF EXISTS (SELECT FROM ingest.connected_accounts WHERE mail_setup_id IS NOT NULL)
    OR EXISTS (SELECT FROM context.action_requests WHERE action ->> 'do' = 'send_mail')
    OR EXISTS (SELECT FROM ingest.mail_changes WHERE action = 'send')
    OR EXISTS (SELECT FROM context.audit_log WHERE call_action = 'send_mail') THEN
    RAISE feature_not_supported USING MESSAGE = 'outgoing mail settings, requests or results still need this version';
  END IF;
END;
$$;
ALTER TABLE ingest.connected_accounts DROP COLUMN mail_setup_id;
ALTER DOMAIN context.call_action DROP CONSTRAINT call_action_check;
ALTER DOMAIN context.call_action ADD CONSTRAINT call_action_check CHECK (
  value IN (
    'create', 'update', 'restore_version', 'move', 'share', 'unshare', 'set_role', 'leave', 'add_member',
    'remove_member', 'mark_sensitive', 'mark_ordinary', 'archive', 'restore', 'delete', 'link', 'unlink',
    'archive_mail', 'unarchive_mail', 'draft_mail', 'delete_mail', 'save_connected_file', 'delete_connected_file'
  )
);
ALTER DOMAIN context.mail_action DROP CONSTRAINT mail_action_check;
ALTER DOMAIN context.mail_action ADD CONSTRAINT mail_action_check CHECK (
  value IN ('archive', 'unarchive', 'draft', 'delete')
);
