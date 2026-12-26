-- Every change to documents, circles, sharing, files and secrets.
-- As in all tables, a missing person means the administrator or the server.

CREATE TABLE context.audit_log (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  changed_at timestamptz DEFAULT clock_timestamp() NOT NULL,
  table_name text NOT NULL,
  action text NOT NULL,
  document_id uuid,
  document_version integer,
  space context.space_name NOT NULL,
  changed_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  actor_app text,
  change_reason context.audit_reason,
  changed_fields text[] DEFAULT '{}' NOT NULL,
  old_data jsonb,
  new_data jsonb,
  CONSTRAINT audit_log_action_check CHECK (action IN ('INSERT', 'UPDATE', 'DELETE', 'READ')),
  CONSTRAINT audit_log_document_id_table_check CHECK (
    (
      table_name IN (
        'context.circles', 'context.circle_members', 'context.users', 'mcp.user_invites', 'mcp.user_identities'
      )
    )
    AND document_id IS NULL
    OR (
      table_name NOT IN (
        'context.circles', 'context.circle_members', 'context.users', 'mcp.user_invites', 'mcp.user_identities'
      )
    )
    AND document_id IS NOT NULL
  ),
  CONSTRAINT audit_log_table_name_check CHECK (
    table_name IN (
      'context.documents',
      'vault.secrets',
      'vault.files',
      'vault.entries',
      'context.circles',
      'context.circle_members',
      'context.document_members',
      'context.document_circles',
      'context.document_links',
      'context.users',
      'mcp.user_invites',
      'mcp.user_identities'
    )
  )
);
CREATE INDEX idx_audit_log_changed_at ON context.audit_log (changed_at DESC, id DESC);
CREATE INDEX idx_audit_log_document_time ON context.audit_log (document_id, changed_at DESC, id DESC);
CREATE INDEX idx_audit_log_space ON context.audit_log (space, changed_at DESC);
CREATE INDEX idx_audit_log_document_version ON context.audit_log (document_id, document_version DESC)
WHERE table_name = 'context.documents' AND document_version IS NOT NULL;
ALTER TABLE context.audit_log ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE context.audit_log IS
'Append-only, RLS-protected change & version history. For context.documents: old_data holds diff-only prior values and new_data holds the full snapshot at document_version (exposed via context.document_versions). vault.entries never logs values, and older records use vault.secrets and vault.files. App roles have SELECT only.';
