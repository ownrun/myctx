-- The older version cannot show what an assistant saved.
DO $$
BEGIN
  IF EXISTS (SELECT FROM ingest.mail_changes WHERE action = 'draft') OR EXISTS (SELECT FROM context.audit_log WHERE call_action = 'draft_mail') THEN
    RAISE feature_not_supported USING MESSAGE = 'assistants have saved drafts, and the older version cannot show that';
  END IF;
END;
$$;
ALTER DOMAIN context.call_action DROP CONSTRAINT call_action_check;
ALTER DOMAIN context.call_action ADD CONSTRAINT call_action_check CHECK (
  value IN (
    'create', 'update', 'restore_version', 'move', 'share', 'unshare', 'set_role', 'leave', 'add_member',
    'remove_member', 'mark_sensitive', 'mark_ordinary', 'archive', 'restore', 'delete', 'link', 'unlink',
    'archive_mail', 'unarchive_mail'
  )
);
ALTER DOMAIN context.mail_action DROP CONSTRAINT mail_action_check;
ALTER DOMAIN context.mail_action ADD CONSTRAINT mail_action_check CHECK (value IN ('archive', 'unarchive'));
COMMENT ON TABLE ingest.mail_changes IS
'Mails that myctx moved in a mailbox, each saved before the mail server is asked. Row rules limit access to the owner of the connected account.';
