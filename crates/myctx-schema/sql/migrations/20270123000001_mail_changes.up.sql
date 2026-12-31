-- Assistants can move a mail to the archive of a mailbox and back.
ALTER DOMAIN context.call_action DROP CONSTRAINT call_action_check;
ALTER DOMAIN context.call_action ADD CONSTRAINT call_action_check CHECK (
  value IN (
    'create', 'update', 'restore_version', 'move', 'share', 'unshare', 'set_role', 'leave', 'add_member',
    'remove_member', 'mark_sensitive', 'mark_ordinary', 'archive', 'restore', 'delete', 'link', 'unlink',
    'archive_mail', 'unarchive_mail'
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

-- The person let assistants only search and import in the accounts that are here now. They first have to see what is
-- new.
ALTER TABLE ingest.connected_accounts ADD COLUMN changes_explained_at timestamptz;
ALTER TABLE ingest.connected_accounts ALTER COLUMN changes_explained_at SET DEFAULT now();

CREATE DOMAIN context.mail_action AS text CHECK (value IN ('archive', 'unarchive'));
-- Unknown until the mail server has answered, and for good if it never does.
CREATE DOMAIN context.mail_change_state AS text CHECK (value IN ('done', 'failed', 'unknown'));

CREATE TABLE ingest.mail_changes (
  id uuid PRIMARY KEY,
  connected_account_id uuid NOT NULL REFERENCES ingest.connected_accounts (id) ON DELETE CASCADE,
  -- The entry in context.audit_log. Missing for what the person did.
  call_id uuid,
  action context.mail_action NOT NULL,
  state context.mail_change_state DEFAULT 'unknown' NOT NULL,
  changed_at timestamptz DEFAULT now() NOT NULL,
  -- Until then myctx may still move it. Missing once the result is saved.
  runs_until timestamptz,
  external_key context.external_key,
  -- For a move back: the move to the archive that it takes back, if myctx knows it. Two copies of a mail have one key.
  undoes uuid,
  -- The folder, the ID and the subject of the mail, encrypted for this row. Missing after 90 days, like the key.
  sealed context.sealed_value
);
CREATE INDEX mail_changes_key ON ingest.mail_changes (connected_account_id, external_key);
CREATE INDEX mail_changes_call ON ingest.mail_changes (call_id);
CREATE INDEX mail_changes_undoes ON ingest.mail_changes (undoes);
ALTER TABLE ingest.mail_changes ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.mail_changes IS
'Mails that myctx moved in a mailbox, each saved before the mail server is asked. Row rules limit access to the owner of the connected account.';
