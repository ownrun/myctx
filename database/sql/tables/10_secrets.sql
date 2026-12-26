-- Secret fields of documents, and the approvals to read them.

-- The server encrypts each value before it saves it. PostgreSQL keeps the field names, sees whether
-- a value changed, and refuses one that is not encrypted: v1:<key ID>:<nonce and ciphertext>.
-- key_versions maps a field to the version in which its current value began. NULL means the current one.
CREATE TABLE vault.secrets (
  document_id uuid PRIMARY KEY REFERENCES context.documents (id),
  data jsonb NOT NULL CHECK (jsonb_typeof(data) = 'object'),
  updated_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  updated_at timestamptz DEFAULT now() NOT NULL,
  version integer DEFAULT 1 NOT NULL CHECK (version >= 1),
  key_versions jsonb,
  CONSTRAINT secrets_encrypted CHECK (
    NOT data @? 'strict $.*?(!(@.type() == "string") || !(@ like_regex "^v1:[0-9a-f]{16}:[A-Za-z0-9_-]+$"))'::jsonpath
  ),
  CONSTRAINT secrets_data_max_bytes CHECK (octet_length(data::text) <= 100000)
);
ALTER TABLE vault.secrets ENABLE ROW LEVEL SECURITY;

CREATE TABLE vault.secret_versions (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  document_id uuid NOT NULL REFERENCES context.documents (id),
  version integer NOT NULL CHECK (version >= 1),
  space text NOT NULL,
  data jsonb NOT NULL CHECK (jsonb_typeof(data) = 'object'),
  changed_fields text[] DEFAULT '{}' NOT NULL,
  changed_at timestamptz DEFAULT now() NOT NULL,
  changed_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  actor_app text,
  change_reason text,
  CONSTRAINT secret_versions_document_id_version_key UNIQUE (document_id, version),
  CONSTRAINT secret_versions_encrypted CHECK (
    NOT data @? 'strict $.*?(!(@.type() == "string") || !(@ like_regex "^v1:[0-9a-f]{16}:[A-Za-z0-9_-]+$"))'::jsonpath
  )
);
CREATE INDEX idx_vault_secret_versions_document_ver ON vault.secret_versions (document_id, version DESC);
ALTER TABLE vault.secret_versions ENABLE ROW LEVEL SECURITY;

-- The Console handle and the MCP retry nonce are deliberately independent.
-- Capture the display hint at request time. Keep it out of client identity,
-- grant matching and the audit log. Older requests have no recorded name.
-- A file and a field are disjoint targets, even if their names coincide.
-- A replacement gets a new UUID. In-place changes retire outstanding grants.
CREATE TABLE vault.secret_approvals (
  id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
  request_id uuid DEFAULT gen_random_uuid() NOT NULL UNIQUE,
  user_id uuid NOT NULL REFERENCES context.users (id) ON DELETE CASCADE,
  document_id uuid NOT NULL REFERENCES context.documents (id) ON DELETE CASCADE,
  key_name text CHECK (char_length(key_name) >= 1 AND char_length(key_name) <= 128),
  secret_version integer,
  requested_at timestamptz DEFAULT clock_timestamp() NOT NULL,
  request_until timestamptz DEFAULT clock_timestamp() + '00:10:00'::interval NOT NULL,
  decision text DEFAULT 'pending' NOT NULL CHECK (decision IN ('pending', 'once', 'always')),
  reported_name text DEFAULT vault.request_reported_name() CHECK (
    octet_length(reported_name) >= 1 AND octet_length(reported_name) <= 80
  ),
  agent_id text NOT NULL,
  binding text NOT NULL CHECK (binding <> ''),
  connection_until bigint,
  granted_at timestamptz,
  audit_id uuid DEFAULT gen_random_uuid() NOT NULL,
  file_id uuid REFERENCES vault.files (id),
  CONSTRAINT secret_approvals_user_id_agent_id_fkey FOREIGN KEY (user_id, agent_id)
  REFERENCES vault.agents (user_id, agent_id),
  CONSTRAINT secret_approvals_check1 CHECK (decision <> 'pending' OR granted_at IS NULL),
  CONSTRAINT approval_target CHECK (
    file_id IS NULL AND key_name IS NOT NULL AND (decision = 'pending' OR secret_version IS NOT NULL)
    OR file_id IS NOT NULL AND key_name IS NULL AND secret_version IS NULL
  )
);
CREATE INDEX secret_approvals_user ON vault.secret_approvals (user_id, requested_at DESC);
CREATE INDEX secret_approvals_document ON vault.secret_approvals (document_id, user_id);
CREATE INDEX secret_approvals_agent ON vault.secret_approvals (user_id, agent_id);
CREATE INDEX secret_approvals_file ON vault.secret_approvals (file_id) WHERE file_id IS NOT NULL;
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
