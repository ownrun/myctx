-- A click to move mails to the trash. The folder, subject, sender and places are only in the sealed list.
ALTER TABLE ingest.connected_accounts ADD COLUMN requests_since timestamptz DEFAULT '-infinity' NOT NULL;
-- Old accounts wait until the owner sees the new actions. Only new accounts start with the notice.
ALTER TABLE ingest.connected_accounts ADD COLUMN account_changes_explained_at timestamptz;
ALTER TABLE ingest.connected_accounts ALTER COLUMN account_changes_explained_at SET DEFAULT now();
ALTER TABLE context.action_requests
ADD COLUMN mail_list context.sealed_value,
ADD COLUMN mail_revision timestamptz,
ADD COLUMN mail_changes uuid[];
ALTER DOMAIN context.call_action DROP CONSTRAINT call_action_check;
ALTER DOMAIN context.call_action ADD CONSTRAINT call_action_check CHECK (
  value IN (
    'create', 'update', 'restore_version', 'move', 'share', 'unshare', 'set_role', 'leave', 'add_member',
    'remove_member', 'mark_sensitive', 'mark_ordinary', 'archive', 'restore', 'delete', 'link', 'unlink',
    'archive_mail', 'unarchive_mail', 'draft_mail', 'delete_mail'
  )
);
ALTER DOMAIN context.mail_action DROP CONSTRAINT mail_action_check;
ALTER DOMAIN context.mail_action ADD CONSTRAINT mail_action_check CHECK (
  value IN ('archive', 'unarchive', 'draft', 'delete')
);
