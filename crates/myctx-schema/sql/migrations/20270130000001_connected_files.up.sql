-- A person who saw the mailbox notice never agreed to uploads. Show this change on every existing file account.
UPDATE ingest.connected_accounts SET account_changes_explained_at = NULL
WHERE kind = 'paperless';

ALTER TABLE context.action_requests RENAME COLUMN mail_list TO item_list;
ALTER TABLE context.action_requests RENAME COLUMN mail_revision TO account_revision;
ALTER TABLE context.action_requests RENAME COLUMN mail_changes TO item_changes;
ALTER DOMAIN context.call_action DROP CONSTRAINT call_action_check;
ALTER DOMAIN context.call_action ADD CONSTRAINT call_action_check CHECK (
  value IN (
    'create', 'update', 'restore_version', 'move', 'share', 'unshare', 'set_role', 'leave', 'add_member',
    'remove_member', 'mark_sensitive', 'mark_ordinary', 'archive', 'restore', 'delete', 'link', 'unlink',
    'archive_mail', 'unarchive_mail', 'draft_mail', 'delete_mail', 'save_connected_file', 'delete_connected_file'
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

CREATE DOMAIN context.file_change_state AS text CHECK (value IN ('done', 'failed', 'unknown'));
CREATE TABLE ingest.file_changes (
  id uuid PRIMARY KEY,
  connected_account_id uuid NOT NULL REFERENCES ingest.connected_accounts (id) ON DELETE CASCADE,
  call_id uuid NOT NULL,
  state context.file_change_state DEFAULT 'unknown' NOT NULL,
  runs_until timestamptz,
  -- A local version for an upload, an import key for a move to the trash. Keep no copy of the file or its title.
  version_id uuid,
  agent_id context.agent_id,
  external_key context.external_key,
  CHECK ((version_id IS NOT NULL) = (agent_id IS NOT NULL)),
  CHECK (num_nonnulls(version_id, external_key) = (runs_until IS NOT NULL)::integer)
);
CREATE INDEX file_changes_account ON ingest.file_changes (connected_account_id);
CREATE INDEX file_changes_call ON ingest.file_changes (call_id);
ALTER TABLE ingest.file_changes ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.file_changes IS
'What happened to each file in the connected account. Save the attempt before asking the other server.';
