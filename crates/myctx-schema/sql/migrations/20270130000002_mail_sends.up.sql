-- Both new and existing accounts start without outgoing settings. Keep the notice for drafts and moves.
ALTER TABLE ingest.connected_accounts ADD COLUMN mail_setup_id uuid CHECK (mail_setup_id IS NULL OR kind = 'imap');
ALTER DOMAIN context.call_action DROP CONSTRAINT call_action_check;
ALTER DOMAIN context.call_action ADD CONSTRAINT call_action_check CHECK (
  value IN (
    'create', 'update', 'restore_version', 'move', 'share', 'unshare', 'set_role', 'leave', 'add_member',
    'remove_member', 'mark_sensitive', 'mark_ordinary', 'archive', 'restore', 'delete', 'link', 'unlink',
    'archive_mail', 'unarchive_mail', 'draft_mail', 'delete_mail', 'save_connected_file', 'delete_connected_file',
    'send_mail'
  )
);
ALTER DOMAIN context.mail_action DROP CONSTRAINT mail_action_check;
ALTER DOMAIN context.mail_action ADD CONSTRAINT mail_action_check CHECK (
  value IN ('archive', 'unarchive', 'draft', 'delete', 'send')
);
