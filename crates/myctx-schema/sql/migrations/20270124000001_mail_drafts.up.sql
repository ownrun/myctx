-- Assistants can save a draft in a mailbox.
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
COMMENT ON TABLE ingest.mail_changes IS
'Mails that myctx moved in a mailbox and drafts that it saved there, each saved before the mail server is asked. Row rules limit access to the owner of the connected account.';
