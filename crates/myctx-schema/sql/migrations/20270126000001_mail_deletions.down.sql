-- An older server cannot answer the questions or show these calls in the log.
DO $$
BEGIN
  IF EXISTS (SELECT FROM context.action_requests WHERE mail_list IS NOT NULL)
    OR EXISTS (SELECT FROM ingest.mail_changes WHERE action = 'delete')
    OR EXISTS (SELECT FROM context.audit_log WHERE call_action = 'delete_mail') THEN
    RAISE feature_not_supported USING MESSAGE = 'mail deletion requests or actions still need this version';
  END IF;
END;
$$;
ALTER TABLE ingest.connected_accounts DROP COLUMN requests_since, DROP COLUMN account_changes_explained_at;
ALTER TABLE context.action_requests DROP COLUMN mail_changes, DROP COLUMN mail_revision, DROP COLUMN mail_list;
ALTER DOMAIN context.call_action DROP CONSTRAINT call_action_check;
ALTER DOMAIN context.call_action ADD CONSTRAINT call_action_check CHECK (
  value IN (
    'create', 'update', 'restore_version', 'move', 'share', 'unshare', 'set_role', 'leave', 'add_member',
    'remove_member', 'mark_sensitive', 'mark_ordinary', 'archive', 'restore', 'delete', 'link', 'unlink',
    'archive_mail', 'unarchive_mail', 'draft_mail'
  )
);
ALTER DOMAIN context.mail_action DROP CONSTRAINT mail_action_check;
ALTER DOMAIN context.mail_action ADD CONSTRAINT mail_action_check CHECK (value IN ('archive', 'unarchive', 'draft'));
