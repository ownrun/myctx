-- Every change to records, circles, sharing and links: what changed, who did it and when. It holds no
-- texts, descriptions or checksums. Those are in the versions.
-- As in all tables, a missing person means the administrator or the server.

CREATE TABLE context.audit_log (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  changed_at timestamptz DEFAULT clock_timestamp() NOT NULL,
  table_name text NOT NULL,
  action text NOT NULL,
  record_id uuid,
  revision integer,
  -- The version that this change made. It has the reason. For READ and MISSING, the version that was opened or whose
  -- contents are missing. Nobody checks that it still exists.
  version_id uuid,
  space context.space_name NOT NULL,
  changed_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  actor_app text,
  change_reason context.audit_reason,
  changed_fields text[] DEFAULT '{}' NOT NULL,
  old_data jsonb,
  new_data jsonb,
  -- For a change by an assistant, or by a person who allowed it with a click. All that one call changed has the same
  -- call_id, which is in the order of time. What only followed from the change has no call_action.
  agent_id context.agent_id,
  call_id uuid,
  call_action context.call_action,
  allowed boolean,
  -- MISSING changes nothing: `myctx verify-blobs` did not find the contents of this version in the store.
  CONSTRAINT audit_log_action_check CHECK (action IN ('INSERT', 'UPDATE', 'DELETE', 'READ', 'MISSING')),
  CONSTRAINT audit_log_record CHECK (
    (record_id IS NULL) = (
      table_name IN (
        'context.circles', 'context.circle_members', 'context.users', 'mcp.user_invites', 'mcp.user_identities',
        'ingest.mail_changes', 'ingest.file_changes', 'ingest.email_triage'
      )
    )
  ),
  CONSTRAINT audit_log_table_name_check CHECK (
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
      'ingest.mail_changes', 'ingest.file_changes', 'ingest.email_triage',
      -- Names in old entries.
      'context.documents',
      'context.document_members',
      'context.document_circles',
      'context.document_links',
      'vault.secrets',
      'vault.files',
      'vault.entries'
    )
  )
);
CREATE INDEX idx_audit_log_changed_at ON context.audit_log (changed_at DESC, id DESC);
CREATE INDEX idx_audit_log_space ON context.audit_log (space, changed_at DESC);
CREATE INDEX audit_log_record_time ON context.audit_log (record_id, changed_at DESC, id DESC);
CREATE INDEX audit_log_version ON context.audit_log (version_id) WHERE version_id IS NOT NULL;
CREATE INDEX audit_log_call ON context.audit_log (changed_by, call_id DESC, id) WHERE call_id IS NOT NULL;
ALTER TABLE context.audit_log ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE context.audit_log IS
'Append-only, RLS-protected change history. It never holds texts or reasons of a save: version_id names the version that has them. App roles have SELECT only.';
