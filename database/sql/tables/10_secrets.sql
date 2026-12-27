-- Approvals of assistants to read secret files and fields.

-- The Console handle and the MCP retry nonce are deliberately independent.
-- Capture the display hint at request time. Keep it out of client identity,
-- grant matching and the audit log. Older requests have no recorded name.
-- An approval is for one version of a file or a field. key_name is set for a field, also for one that
-- does not exist. Such a request has no field_id, and nobody can approve it.
CREATE TABLE vault.secret_approvals (
  id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
  request_id uuid DEFAULT gen_random_uuid() NOT NULL UNIQUE,
  user_id uuid NOT NULL REFERENCES context.users (id) ON DELETE CASCADE,
  document_id uuid NOT NULL REFERENCES context.documents (id) ON DELETE CASCADE,
  key_name context.secret_field_key,
  requested_at timestamptz DEFAULT clock_timestamp() NOT NULL,
  request_until timestamptz DEFAULT clock_timestamp() + '00:10:00'::interval NOT NULL,
  decision context.approval_decision DEFAULT 'pending' NOT NULL,
  reported_name context.agent_name DEFAULT vault.request_reported_name(),
  agent_id context.agent_id NOT NULL,
  binding text NOT NULL CHECK (binding <> ''),
  connection_until bigint,
  granted_at timestamptz,
  audit_id uuid DEFAULT gen_random_uuid() NOT NULL,
  file_id uuid REFERENCES vault.file_versions (id),
  field_id uuid REFERENCES vault.field_versions (id),
  CONSTRAINT secret_approvals_user_id_agent_id_fkey FOREIGN KEY (user_id, agent_id)
  REFERENCES vault.agents (user_id, agent_id),
  CONSTRAINT secret_approvals_check1 CHECK (decision <> 'pending' OR granted_at IS NULL),
  CONSTRAINT approval_target CHECK (
    file_id IS NOT NULL AND key_name IS NULL AND field_id IS NULL
    OR file_id IS NULL AND key_name IS NOT NULL AND (decision = 'pending' OR field_id IS NOT NULL)
  )
);
CREATE INDEX secret_approvals_user ON vault.secret_approvals (user_id, requested_at DESC);
CREATE INDEX secret_approvals_document ON vault.secret_approvals (document_id, user_id);
CREATE INDEX secret_approvals_agent ON vault.secret_approvals (user_id, agent_id);
CREATE INDEX secret_approvals_file ON vault.secret_approvals (file_id) WHERE file_id IS NOT NULL;
CREATE INDEX secret_approvals_field ON vault.secret_approvals (field_id) WHERE field_id IS NOT NULL;
ALTER TABLE vault.secret_approvals ENABLE ROW LEVEL SECURITY;

-- All replicas use the same MAC key. Only the auth service can read it.
CREATE TABLE mcp.approval_binding_key (
  singleton boolean DEFAULT TRUE PRIMARY KEY CHECK (singleton),
  key_bytes bytea NOT NULL CHECK (octet_length(key_bytes) = 32)
);

-- Events that an old migration logged as Console actions. The original events stay as they were.
CREATE TABLE mcp.approval_audit_corrections (
  event_id bigint PRIMARY KEY REFERENCES mcp.auth_audit_log (id) ON DELETE CASCADE
);

INSERT INTO mcp.approval_binding_key (key_bytes)
VALUES (uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()));
