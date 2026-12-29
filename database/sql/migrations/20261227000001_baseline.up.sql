-- The tables as of this migration. It replaces the migrations before it.
-- database/sql/tables/ shows the tables as they are now, and database/sql/rules/ decides who can use them.
-- Install pg_trgm and unaccent in public first.

-- The schemas, and the functions that columns call. Changing one of these needs a migration.

-- acting_user() names a table that comes later.
SET LOCAL check_function_bodies = off;

CREATE SCHEMA context;
CREATE SCHEMA vault;
CREATE SCHEMA mcp;
CREATE SCHEMA ingest;

CREATE FUNCTION context.acting_user() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT u.username
  FROM context.users u
  WHERE u.id = context.acting_user_id()
    AND u.enabled = TRUE;
$$;
REVOKE ALL ON FUNCTION context.acting_user() FROM PUBLIC;

-- Only the same bearer may supply a request's reported-name snapshot.
-- A refreshed token may reuse the account's display label, never its nonce.
CREATE FUNCTION vault.request_reported_name() RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce(nullif(current_setting('myctx.reported_name',true),''),
    (SELECT h.reported_name FROM vault.agent_hints h,
      (SELECT nullif(current_setting('myctx.secret_client',true),'')::jsonb AS client) c
     WHERE h.user_id = context.acting_user_id() AND h.agent_id = vault.secret_agent_id(h.user_id,c.client)
       AND h.binding = c.client->>'binding' AND h.seen_at > now() - interval '1 day'))
$$;
REVOKE ALL ON FUNCTION vault.request_reported_name() FROM PUBLIC;

CREATE FUNCTION context.valid_tags(p_tags text[]) RETURNS boolean
LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog AS $$
  SELECT p_tags IS NOT NULL
    AND coalesce(array_ndims(p_tags), 1) = 1
    AND cardinality(p_tags) <= 50
    AND NOT EXISTS (
      SELECT 1
      FROM unnest(p_tags) AS t
      WHERE t IS NULL
        OR t = ''
        OR t <> btrim(t)
        OR t <> lower(t)
        OR char_length(t) > 64
        OR t ~ '[[:cntrl:]]'
    );
$$;
REVOKE ALL ON FUNCTION context.valid_tags(text[]) FROM PUBLIC;

-- People, how they sign in, and their sessions.

CREATE TABLE context.users (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  username text NOT NULL UNIQUE,
  display_name text DEFAULT '' NOT NULL CHECK (char_length(display_name) <= 120),
  enabled boolean DEFAULT true NOT NULL,
  tokens_valid_after timestamptz DEFAULT '-infinity' NOT NULL,
  created_at timestamptz DEFAULT now() NOT NULL,
  updated_at timestamptz DEFAULT now() NOT NULL,
  merged_into_user_id uuid REFERENCES context.users(id) ON DELETE RESTRICT,
  limit_new_agents boolean DEFAULT false NOT NULL,
  CONSTRAINT chk_context_users_no_self_merge CHECK (merged_into_user_id IS NULL OR merged_into_user_id <> id),
  CONSTRAINT users_username_check CHECK (
    username ~ '^[a-z][a-z0-9_]*$'
    AND char_length(username) <= 63
    AND username !~~ 'space_%'
    AND username !~~ 'pg_%'
    AND (username NOT IN ('postgres', 'context', 'myctx_app', 'myctx_mcp', 'myctx_user', 'myctx_vault', 'public'))
  )
);
CREATE INDEX idx_context_users_enabled ON context.users (id) WHERE enabled;
COMMENT ON TABLE context.users IS
  'SQL-managed user accounts with immutable UUIDv7 id, renameable unique username, enabled flag, tokens_valid_after cutoff, and optional merged_into_user_id tombstone. Runtime proxy reads solely via mcp.users_ro; account lifecycle operations run offline via CLI.';

CREATE TABLE mcp.user_identities (
  issuer text NOT NULL CHECK (btrim(issuer) <> '' AND issuer = btrim(issuer)),
  subject text NOT NULL CHECK (btrim(subject) <> '' AND subject = btrim(subject)),
  user_id uuid NOT NULL REFERENCES context.users(id) ON DELETE RESTRICT,
  email text DEFAULT '' NOT NULL CHECK (char_length(email) <= 320),
  created_at timestamptz DEFAULT now() NOT NULL,
  last_login_at timestamptz,
  email_verified boolean DEFAULT false NOT NULL,
  tokens_valid_after timestamptz,
  PRIMARY KEY (issuer, subject)
);
CREATE INDEX idx_mcp_user_identities_user_id ON mcp.user_identities (user_id);
CREATE INDEX idx_mcp_user_identities_verified_email ON mcp.user_identities (lower(btrim(email)))
  WHERE email_verified AND email <> '';
COMMENT ON TABLE mcp.user_identities IS
  'External OIDC (issuer, subject) -> context.users(id) bindings. myctx_mcp holds SELECT ONLY; mutations pass through SECURITY DEFINER RPCs.';

CREATE TABLE mcp.user_invites (
  token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  id uuid DEFAULT uuidv7() NOT NULL UNIQUE,
  user_id uuid NOT NULL REFERENCES context.users(id) ON DELETE RESTRICT,
  created_by text NOT NULL CHECK (btrim(created_by) <> ''),
  created_by_user_id uuid REFERENCES context.users(id) ON DELETE RESTRICT,
  starter_circles text[] DEFAULT '{}' NOT NULL,
  expires_at timestamptz NOT NULL,
  redeemed_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz DEFAULT now() NOT NULL,
  allowed_issuer text,
  expected_email text,
  CONSTRAINT user_invites_check CHECK (redeemed_at IS NULL OR revoked_at IS NULL)
);
CREATE INDEX idx_mcp_user_invites_expires ON mcp.user_invites (expires_at)
  WHERE redeemed_at IS NULL AND revoked_at IS NULL;
CREATE INDEX idx_mcp_user_invites_user_id ON mcp.user_invites (user_id)
  WHERE redeemed_at IS NULL AND revoked_at IS NULL;
COMMENT ON TABLE mcp.user_invites IS
  'Single-use SHA-256 hashed onboarding invites for binding external OIDC identities to context.users(id). myctx_mcp holds SELECT ONLY; creation/revocation/redemption pass through SECURITY DEFINER RPCs.';

CREATE TABLE mcp.web_sessions (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  token_hash bytea NOT NULL CHECK (octet_length(token_hash) = 32) UNIQUE,
  user_id uuid NOT NULL REFERENCES context.users(id) ON DELETE CASCADE,
  identity_issuer text NOT NULL CHECK (btrim(identity_issuer) <> ''),
  identity_subject text NOT NULL CHECK (btrim(identity_subject) <> ''),
  upstream_sid text,
  csrf_secret bytea NOT NULL CHECK (octet_length(csrf_secret) = 32),
  authenticated_at timestamptz NOT NULL,
  eligibility_checked_at timestamptz NOT NULL,
  last_seen_at timestamptz NOT NULL,
  idle_expires_at timestamptz NOT NULL,
  absolute_expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  user_agent text DEFAULT '' NOT NULL CHECK (char_length(user_agent) <= 256),
  created_at timestamptz DEFAULT now() NOT NULL,
  CONSTRAINT web_sessions_check CHECK (idle_expires_at <= absolute_expires_at)
);
CREATE INDEX idx_mcp_web_sessions_expires ON mcp.web_sessions (absolute_expires_at);
CREATE INDEX idx_mcp_web_sessions_identity ON mcp.web_sessions (identity_issuer, identity_subject)
  WHERE revoked_at IS NULL;
CREATE INDEX idx_mcp_web_sessions_upstream_sid ON mcp.web_sessions (identity_issuer, upstream_sid)
  WHERE upstream_sid IS NOT NULL AND revoked_at IS NULL;
CREATE INDEX idx_mcp_web_sessions_user_active ON mcp.web_sessions (user_id, last_seen_at DESC)
  WHERE revoked_at IS NULL;
COMMENT ON TABLE mcp.web_sessions IS
  'Durable sliding Console BFF sessions keyed by SHA-256 hashed opaque session tokens. Accessed solely by myctx_mcp.';

CREATE TABLE mcp.auth_transactions (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  tx_hash bytea NOT NULL CHECK (octet_length(tx_hash) = 32) UNIQUE,
  purpose text NOT NULL,
  provider_id text NOT NULL CHECK (btrim(provider_id) <> ''),
  state_hash bytea NOT NULL CHECK (octet_length(state_hash) = 32) UNIQUE,
  nonce text NOT NULL CHECK (btrim(nonce) <> ''),
  pkce_verifier text NOT NULL CHECK (btrim(pkce_verifier) <> ''),
  return_to text DEFAULT '/' NOT NULL,
  invite_token_hash bytea CHECK (invite_token_hash IS NULL OR octet_length(invite_token_hash) = 32),
  link_user_id uuid REFERENCES context.users(id) ON DELETE CASCADE,
  require_fresh_auth boolean DEFAULT false NOT NULL,
  created_at timestamptz DEFAULT now() NOT NULL,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  CONSTRAINT auth_transactions_purpose_check CHECK (purpose IN ('login', 'invite', 'link', 'reauth'))
);
CREATE INDEX idx_mcp_auth_transactions_expires ON mcp.auth_transactions (expires_at);
COMMENT ON TABLE mcp.auth_transactions IS
  'Durable single-use OIDC PKCE / invite / identity-link / fresh-reauth transactions bound to browser cookies. Accessed solely by myctx_mcp.';

CREATE TABLE mcp.logout_token_jtis (
  issuer text NOT NULL CHECK (btrim(issuer) <> ''),
  jti text NOT NULL CHECK (btrim(jti) <> ''),
  expires_at timestamptz NOT NULL,
  created_at timestamptz DEFAULT now() NOT NULL,
  PRIMARY KEY (issuer, jti)
);
CREATE INDEX idx_mcp_logout_token_jtis_expires ON mcp.logout_token_jtis (expires_at);
COMMENT ON TABLE mcp.logout_token_jtis IS
  'Replay-defense cache for OIDC Back-Channel Logout token JTIs. Accessed solely by myctx_mcp.';

CREATE TABLE mcp.auth_audit_log (
  id bigserial PRIMARY KEY,
  occurred_at timestamptz DEFAULT now() NOT NULL,
  user_id uuid REFERENCES context.users(id) ON DELETE SET NULL,
  action text NOT NULL CHECK (btrim(action) <> '' AND char_length(action) <= 64),
  actor text NOT NULL CHECK (btrim(actor) <> '' AND char_length(actor) <= 128),
  provider_id text CHECK (provider_id IS NULL OR char_length(provider_id) <= 64),
  session_id uuid,
  details jsonb DEFAULT '{}' NOT NULL CHECK (jsonb_typeof(details) = 'object')
);
CREATE INDEX idx_mcp_auth_audit_log_user_time ON mcp.auth_audit_log (user_id, occurred_at DESC, id DESC);
-- Show a document's owner who read its secrets. Reads through an agent are in the reader's own log,
-- which the owner cannot open. The name that the reader gave the agent stays private.
CREATE INDEX idx_mcp_auth_audit_log_secret_reads ON mcp.auth_audit_log (COALESCE(details ->> 'document_id', details ->> 'item_id'), occurred_at DESC)
  WHERE action = 'secret.read';
COMMENT ON TABLE mcp.auth_audit_log IS
  'Append-only always-on security lifecycle audit log (independent of [sources].enabled). myctx_mcp holds SELECT and INSERT only.';

-- Groups of people who share documents.

CREATE TABLE context.circles (
  name text PRIMARY KEY,
  description text DEFAULT '' NOT NULL CHECK (char_length(description) <= 500),
  auto_co_own boolean DEFAULT false NOT NULL,
  created_by text DEFAULT context.acting_user() NOT NULL,
  created_at timestamptz DEFAULT now() NOT NULL,
  archived_at timestamptz,
  acl_ready boolean DEFAULT false NOT NULL,
  CONSTRAINT circles_name_check CHECK (
    name ~ '^[a-z][a-z0-9_-]*$'
    AND char_length(name) <= 63
    AND name !~~ 'space_%'
    AND name !~~ 'pg_%'
    AND (name NOT IN ('postgres', 'context', 'myctx_app', 'myctx_mcp', 'myctx_user', 'myctx_vault', 'public'))
  )
);
ALTER TABLE context.circles ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.circle_members (
  circle text NOT NULL REFERENCES context.circles(name),
  role text NOT NULL CHECK (role IN ('owner', 'write', 'read')),
  invited_by text DEFAULT context.acting_user() NOT NULL,
  joined_at timestamptz DEFAULT now() NOT NULL,
  user_id uuid NOT NULL REFERENCES context.users(id) ON DELETE RESTRICT,
  PRIMARY KEY (circle, user_id)
);
CREATE INDEX idx_circle_members_user_id ON context.circle_members (user_id, circle);
ALTER TABLE context.circle_members ENABLE ROW LEVEL SECURITY;

-- Documents, and the keys that people save them under.

-- The server cannot read a date after 9999-12-30 22:00 UTC or an infinite one. "Never" is NULL.
CREATE TABLE context.documents (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  space text NOT NULL CHECK (space ~ '^[a-z][a-z0-9_-]*$' AND char_length(space) <= 63),
  title text NOT NULL,
  body text DEFAULT '' NOT NULL,
  tags text[] DEFAULT '{}' NOT NULL CHECK (context.valid_tags(tags)),
  starts_on timestamptz,
  ends_on timestamptz,
  external_key text,
  version integer DEFAULT 1 NOT NULL CHECK (version >= 1),
  archived_at timestamptz,
  search_tsv tsvector DEFAULT '' NOT NULL,
  search_text text DEFAULT '' NOT NULL,
  created_by text DEFAULT context.acting_user() NOT NULL,
  updated_by text DEFAULT context.acting_user() NOT NULL,
  created_at timestamptz DEFAULT now() NOT NULL,
  updated_at timestamptz DEFAULT now() NOT NULL,
  acl_ready boolean DEFAULT true NOT NULL,
  search_aliases text[] DEFAULT '{}' NOT NULL,
  CONSTRAINT documents_search_aliases_check CHECK (
    cardinality(search_aliases) <= 32
    AND COALESCE(array_ndims(search_aliases), 1) = 1
    AND array_position(search_aliases, NULL::text) IS NULL
    AND length(array_to_string(search_aliases, ' ')) <= 2048
  ),
  CONSTRAINT documents_starts_on_check CHECK (
    starts_on > '-infinity'::timestamptz AND starts_on < '9999-12-30 22:00:01+00'::timestamptz
  ),
  CONSTRAINT documents_ends_on_check CHECK (
    ends_on > '-infinity'::timestamptz AND ends_on < '9999-12-30 22:00:01+00'::timestamptz
  ),
  CONSTRAINT documents_title_check CHECK (
    title <> '' AND title = btrim(title) AND char_length(title) <= 300 AND title !~ '[[:cntrl:]]'
  ),
  CONSTRAINT documents_external_key_check CHECK (
    external_key = btrim(external_key)
    AND char_length(external_key) <= 200
    AND external_key !~ '[[:cntrl:]]'
    AND external_key ~ '^(email|thread|paperless):[0-9a-f]{32}:'
  )
);
CREATE INDEX idx_documents_active ON context.documents (space, updated_at DESC) WHERE archived_at IS NULL;
CREATE INDEX idx_documents_ends_on ON context.documents (ends_on)
  WHERE ends_on IS NOT NULL AND archived_at IS NULL;
CREATE UNIQUE INDEX idx_documents_external_key ON context.documents (space, external_key)
  WHERE external_key IS NOT NULL AND archived_at IS NULL;
CREATE INDEX idx_documents_search_trgm ON context.documents USING gin (search_text public.gin_trgm_ops);
CREATE INDEX idx_documents_search_tsv ON context.documents USING gin (search_tsv);
CREATE INDEX idx_documents_tags ON context.documents USING gin (tags);
ALTER TABLE context.documents ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE context.documents IS
  'Single searchable table for family & personal context (1 doc = 1 row, Markdown body, tags for people & topics). Active filter is archived_at IS NULL. Keep raw passport numbers / SSNs in vault.secrets.';
COMMENT ON COLUMN context.documents.external_key IS
  'Import key: which source record this document came from. Keys chosen by people are in context.document_keys.';
COMMENT ON COLUMN context.documents.search_aliases IS
  'Derived synonyms, translations and alternate spellings. Searchable by every reader of this document.';

-- A key decides where one person's next save goes, so it belongs to that person and not to the
-- document. See docs/decisions/0008-document-keys.md.
CREATE TABLE context.document_keys (
  document_id uuid NOT NULL REFERENCES context.documents(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES context.users(id) ON DELETE CASCADE,
  space text NOT NULL,
  key text NOT NULL,
  current boolean DEFAULT true NOT NULL,
  PRIMARY KEY (document_id, user_id),
  CONSTRAINT document_keys_key_check CHECK (
    key <> ''
    AND key = btrim(key)
    AND char_length(key) <= 200
    AND key !~ '[[:cntrl:]]'
    AND key !~ '^(email|thread|paperless):[0-9a-f]{32}:'
  )
);
CREATE UNIQUE INDEX idx_document_keys_current ON context.document_keys (user_id, space, key) WHERE current;
CREATE INDEX idx_document_keys_key ON context.document_keys (key);
ALTER TABLE context.document_keys ENABLE ROW LEVEL SECURITY;

-- Who a document is shared with: people directly, or circles.

CREATE TABLE context.document_members (
  document_id uuid NOT NULL REFERENCES context.documents(id),
  role text NOT NULL CHECK (role IN ('owner', 'write', 'read')),
  from_version integer DEFAULT 1 NOT NULL CHECK (from_version >= 1),
  from_secret_version integer DEFAULT 1 NOT NULL CHECK (from_secret_version >= 1),
  added_by text DEFAULT context.acting_user() NOT NULL,
  added_at timestamptz DEFAULT now() NOT NULL,
  user_id uuid NOT NULL REFERENCES context.users(id) ON DELETE RESTRICT,
  PRIMARY KEY (document_id, user_id)
);
CREATE INDEX idx_document_members_user_id ON context.document_members (user_id, document_id);
ALTER TABLE context.document_members ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.document_circles (
  document_id uuid NOT NULL REFERENCES context.documents(id),
  circle text NOT NULL REFERENCES context.circles(name),
  access text DEFAULT 'write' NOT NULL CHECK (access IN ('write', 'read')),
  from_version integer DEFAULT 1 NOT NULL CHECK (from_version >= 1),
  from_secret_version integer DEFAULT 1 NOT NULL CHECK (from_secret_version >= 1),
  added_by text DEFAULT context.acting_user() NOT NULL,
  added_at timestamptz DEFAULT now() NOT NULL,
  PRIMARY KEY (document_id, circle)
);
CREATE INDEX idx_document_circles_circle ON context.document_circles (circle, document_id);
ALTER TABLE context.document_circles ENABLE ROW LEVEL SECURITY;

-- Typed links between documents.

CREATE TABLE context.document_links (
  from_id uuid NOT NULL REFERENCES context.documents(id),
  to_id uuid NOT NULL REFERENCES context.documents(id),
  relation text NOT NULL CHECK (relation ~ '^[a-z][a-z0-9_]{0,31}$'),
  note text DEFAULT '' NOT NULL CHECK (char_length(note) <= 500),
  created_by text DEFAULT context.acting_user() NOT NULL,
  created_at timestamptz DEFAULT now() NOT NULL,
  PRIMARY KEY (from_id, to_id, relation),
  CONSTRAINT document_links_check CHECK (from_id <> to_id)
);
CREATE INDEX idx_document_links_to_id ON context.document_links (to_id, relation, from_id);
ALTER TABLE context.document_links ENABLE ROW LEVEL SECURITY;

-- Every change to documents, circles, sharing, files and secrets.

CREATE TABLE context.audit_log (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  changed_at timestamptz DEFAULT clock_timestamp() NOT NULL,
  table_name text NOT NULL,
  action text NOT NULL,
  document_id uuid,
  document_version integer,
  space text NOT NULL,
  changed_by text NOT NULL,
  actor_app text,
  change_reason text,
  changed_fields text[] DEFAULT '{}' NOT NULL,
  old_data jsonb,
  new_data jsonb,
  CONSTRAINT audit_log_action_check CHECK (action IN ('INSERT', 'UPDATE', 'DELETE', 'READ')),
  CONSTRAINT audit_log_document_id_table_check CHECK (
    (table_name IN ('context.circles', 'context.circle_members', 'context.users', 'mcp.user_invites', 'mcp.user_identities'))
        AND document_id IS NULL
    OR (table_name NOT IN ('context.circles', 'context.circle_members', 'context.users', 'mcp.user_invites', 'mcp.user_identities'))
        AND document_id IS NOT NULL
  ),
  CONSTRAINT audit_log_table_name_check CHECK (
    table_name IN ('context.documents', 'vault.secrets', 'vault.files', 'context.circles', 'context.circle_members', 'context.document_members', 'context.document_circles', 'context.document_links', 'context.users', 'mcp.user_invites', 'mcp.user_identities')
  )
);
CREATE INDEX idx_audit_log_changed_at ON context.audit_log (changed_at DESC, id DESC);
CREATE INDEX idx_audit_log_document_time ON context.audit_log (document_id, changed_at DESC, id DESC);
CREATE INDEX idx_audit_log_space ON context.audit_log (space, changed_at DESC);
CREATE INDEX idx_audit_log_document_version ON context.audit_log (document_id, document_version DESC)
  WHERE table_name = 'context.documents' AND document_version IS NOT NULL;
ALTER TABLE context.audit_log ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE context.audit_log IS
  'Append-only, RLS-protected change & version history. For context.documents: old_data holds diff-only prior values and new_data holds the full snapshot at document_version (exposed via context.document_versions). vault.secrets logs key names only; vault.files logs metadata only. App roles have SELECT only.';

-- Files attached to documents, and the text of their pages.

-- Ordinary file reads, metadata, page search and previously issued links all
-- pass through vault.files RLS. Only the Console can change classification.
-- A row remains the exact file a link or approval addressed. The first
-- row's id identifies the attachment. Never infer prior replacements by name.
CREATE TABLE vault.files (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  document_id uuid NOT NULL REFERENCES context.documents(id),
  filename text NOT NULL,
  description text DEFAULT '' NOT NULL,
  mime_type text DEFAULT '' NOT NULL CHECK (mime_type ~ '^[a-z0-9][a-z0-9.+_-]*/[a-z0-9][a-z0-9.+_-]*$'),
  external_uri text CHECK (external_uri IS NULL OR btrim(external_uri) <> ''),
  size_bytes integer GENERATED ALWAYS AS (octet_length(data)) STORED,
  checksum text DEFAULT '' NOT NULL,
  data bytea CHECK (data IS NULL OR octet_length(data) <= 26214400),
  archived_at timestamptz,
  created_by text DEFAULT context.acting_user() NOT NULL,
  created_at timestamptz DEFAULT now() NOT NULL,
  external_size_bytes bigint CHECK (external_size_bytes IS NULL OR external_size_bytes >= 0),
  is_secret boolean DEFAULT false NOT NULL,
  attachment_id uuid,
  revision integer DEFAULT 1 NOT NULL,
  superseded boolean DEFAULT false NOT NULL,
  CONSTRAINT files_check CHECK (data IS NOT NULL OR external_uri IS NOT NULL),
  CONSTRAINT attachment_revision CHECK (
    (attachment_id IS NULL AND revision = 1 OR attachment_id IS NOT NULL AND revision > 1 AND attachment_id <> id)
    AND (NOT superseded OR archived_at IS NOT NULL)
  ),
  CONSTRAINT files_filename_check CHECK (
    filename <> ''
    AND filename = btrim(filename)
    AND char_length(filename) <= 200
    AND filename !~ '[[:cntrl:]]'
  )
);
CREATE INDEX idx_vault_files_document ON vault.files (document_id) WHERE archived_at IS NULL;
CREATE UNIQUE INDEX uq_vault_files_document_uri ON vault.files (document_id, external_uri)
  WHERE external_uri IS NOT NULL AND archived_at IS NULL;
CREATE INDEX secret_files_document ON vault.files (document_id) WHERE is_secret;
CREATE UNIQUE INDEX attachment_revisions ON vault.files (COALESCE(attachment_id, id), revision);
CREATE UNIQUE INDEX attachment_head ON vault.files (COALESCE(attachment_id, id)) WHERE NOT superseded;
ALTER TABLE vault.files ENABLE ROW LEVEL SECURITY;
COMMENT ON COLUMN vault.files.external_size_bytes IS
  'Plaintext byte length for externally stored blobs (blob:sha256/* and store:<name>/v1/*); NULL for inline BYTEA or pre-migration external rows.';

-- A text file is stored as one page and can be very long. Keep the words of
-- each part, so an excerpt reads only the part that matches best.
CREATE TABLE vault.file_pages (
  file_id uuid NOT NULL REFERENCES vault.files(id) ON DELETE CASCADE,
  checksum text NOT NULL,
  extractor integer NOT NULL CHECK (extractor > 0),
  page_no integer NOT NULL CHECK (page_no >= 1 AND page_no <= 100),
  body text NOT NULL CHECK (octet_length(body) <= 2097152),
  terms tsvector DEFAULT '' NOT NULL,
  sections tsvector[],
  PRIMARY KEY (file_id, checksum, extractor, page_no)
);
CREATE INDEX file_pages_terms ON vault.file_pages USING gin (terms);
ALTER TABLE vault.file_pages ENABLE ROW LEVEL SECURITY;

-- Assistants, and the documents that limited ones can reach.

-- Access limits belong to a sign-in and OAuth registration. Display names,
-- token refreshes and individual secret decisions never change the limits.
CREATE TABLE vault.agents (
  user_id uuid NOT NULL,
  agent_id text NOT NULL,
  default_name text,
  custom_name text,
  issuer text,
  subject text,
  client_id text,
  fallback_name boolean DEFAULT false NOT NULL,
  last_seen timestamptz,
  selected_only boolean DEFAULT false NOT NULL,
  files_enabled boolean DEFAULT true NOT NULL,
  access_revision bigint DEFAULT 0 NOT NULL,
  CONSTRAINT agent_names_pkey PRIMARY KEY (user_id, agent_id),
  CONSTRAINT agent_names_user_id_fkey FOREIGN KEY (user_id) REFERENCES context.users(id) ON DELETE CASCADE,
  CONSTRAINT agent_names_custom_name_check CHECK (
    char_length(custom_name) >= 1
    AND char_length(custom_name) <= 80
    AND custom_name = btrim(custom_name)
    AND custom_name !~ '[[:cntrl:]]'
  ),
  CONSTRAINT agent_identity CHECK (
    issuer IS NULL AND subject IS NULL AND client_id IS NULL AND default_name IS NOT NULL
    OR COALESCE(issuer, '') <> ''
        AND COALESCE(subject, '') <> ''
        AND COALESCE(client_id, '') <> ''
        AND (client_id = 'external-as') = (default_name IS NULL)
  )
);
CREATE UNIQUE INDEX agent_names_default ON vault.agents (user_id, lower(default_name));
CREATE UNIQUE INDEX agent_names_custom ON vault.agents (user_id, lower(custom_name));
ALTER TABLE vault.agents ENABLE ROW LEVEL SECURITY;

-- Bounded, private initialization hints. No secret request or visible
-- registration is created just because an MCP client initialized.
CREATE TABLE vault.agent_hints (
  user_id uuid NOT NULL REFERENCES context.users(id) ON DELETE CASCADE,
  agent_id text NOT NULL,
  binding text NOT NULL,
  reported_name text NOT NULL CHECK (octet_length(reported_name) >= 1 AND octet_length(reported_name) <= 80),
  seen_at timestamptz DEFAULT clock_timestamp() NOT NULL,
  PRIMARY KEY (user_id, agent_id, binding)
);
CREATE INDEX agent_hints_recent ON vault.agent_hints (user_id, seen_at DESC);
ALTER TABLE vault.agent_hints ENABLE ROW LEVEL SECURITY;

-- Observations are for the Console only. Never combine permissions from
-- different bearers to authorize a request. Do not store tokens or nonces.
CREATE TABLE vault.agent_scopes (
  user_id uuid NOT NULL,
  agent_id text NOT NULL,
  scopes text[] NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (user_id, agent_id, scopes),
  CONSTRAINT agent_scopes_user_id_agent_id_fkey FOREIGN KEY (user_id, agent_id)
    REFERENCES vault.agents(user_id, agent_id) ON UPDATE CASCADE ON DELETE CASCADE
);
ALTER TABLE vault.agent_scopes ENABLE ROW LEVEL SECURITY;

CREATE TABLE vault.agent_documents (
  user_id uuid NOT NULL,
  agent_id text NOT NULL,
  document_id uuid NOT NULL REFERENCES context.documents(id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, agent_id, document_id),
  CONSTRAINT agent_documents_user_id_agent_id_fkey FOREIGN KEY (user_id, agent_id)
    REFERENCES vault.agents(user_id, agent_id) ON UPDATE CASCADE ON DELETE CASCADE
);
ALTER TABLE vault.agent_documents ENABLE ROW LEVEL SECURITY;

CREATE TABLE vault.agent_circles (
  user_id uuid NOT NULL,
  agent_id text NOT NULL,
  circle text NOT NULL,
  PRIMARY KEY (user_id, agent_id, circle),
  CONSTRAINT agent_circles_user_id_agent_id_fkey FOREIGN KEY (user_id, agent_id)
    REFERENCES vault.agents(user_id, agent_id) ON UPDATE CASCADE ON DELETE CASCADE,
  CONSTRAINT agent_circles_circle_user_id_fkey FOREIGN KEY (circle, user_id)
    REFERENCES context.circle_members(circle, user_id) ON DELETE CASCADE
);
ALTER TABLE vault.agent_circles ENABLE ROW LEVEL SECURITY;

-- Secret fields of documents, and the approvals to read them.

-- The server encrypts each value before it saves it. PostgreSQL keeps the field names, sees whether
-- a value changed, and refuses one that is not encrypted: v1:<key ID>:<nonce and ciphertext>.
-- key_versions maps a field to the version in which its current value began. NULL means the current one.
CREATE TABLE vault.secrets (
  document_id uuid PRIMARY KEY REFERENCES context.documents(id),
  data jsonb NOT NULL CHECK (jsonb_typeof(data) = 'object'),
  updated_by text DEFAULT context.acting_user() NOT NULL,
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
  document_id uuid NOT NULL REFERENCES context.documents(id),
  version integer NOT NULL CHECK (version >= 1),
  space text NOT NULL,
  data jsonb NOT NULL CHECK (jsonb_typeof(data) = 'object'),
  changed_fields text[] DEFAULT '{}' NOT NULL,
  changed_at timestamptz DEFAULT now() NOT NULL,
  changed_by text NOT NULL,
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
  user_id uuid NOT NULL REFERENCES context.users(id) ON DELETE CASCADE,
  document_id uuid NOT NULL REFERENCES context.documents(id) ON DELETE CASCADE,
  key_name text CHECK (char_length(key_name) >= 1 AND char_length(key_name) <= 128),
  secret_version integer,
  requested_at timestamptz DEFAULT clock_timestamp() NOT NULL,
  request_until timestamptz DEFAULT clock_timestamp() + '00:10:00'::interval NOT NULL,
  decision text DEFAULT 'pending' NOT NULL CHECK (decision IN ('pending', 'once', 'always')),
  reported_name text DEFAULT vault.request_reported_name() CHECK (octet_length(reported_name) >= 1 AND octet_length(reported_name) <= 80),
  agent_id text NOT NULL,
  binding text NOT NULL CHECK (binding <> ''),
  connection_until bigint,
  granted_at timestamptz,
  audit_id uuid DEFAULT gen_random_uuid() NOT NULL,
  file_id uuid REFERENCES vault.files(id),
  CONSTRAINT secret_approvals_user_id_agent_id_fkey FOREIGN KEY (user_id, agent_id)
    REFERENCES vault.agents(user_id, agent_id),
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
  singleton boolean DEFAULT true PRIMARY KEY CHECK (singleton),
  key_bytes bytea NOT NULL CHECK (octet_length(key_bytes) = 32)
);

-- Events that an old migration logged as Console actions. The original events stay as they were.
CREATE TABLE mcp.approval_audit_corrections (
  event_id bigint PRIMARY KEY REFERENCES mcp.auth_audit_log(id) ON DELETE CASCADE
);

INSERT INTO mcp.approval_binding_key (key_bytes)
  VALUES (uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()));

-- Words prepared for search. All of it is derived from documents, files and field names.

CREATE TABLE context.search_settings (
  singleton boolean DEFAULT true PRIMARY KEY CHECK (singleton),
  languages regconfig[] DEFAULT '{}' NOT NULL
);
ALTER TABLE context.search_settings ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE context.search_settings IS
  'One row. languages lists the text search configurations applied on top of the unstemmed simple one. Change it only through context.search_set_languages, which recomputes the index.';

CREATE TABLE context.search_vocab (
  word text NOT NULL
);
CREATE INDEX idx_search_vocab_trgm ON context.search_vocab USING gin (word public.gin_trgm_ops);
CREATE INDEX idx_search_vocab_word ON context.search_vocab (word);
ALTER TABLE context.search_vocab ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE context.search_vocab IS
  'Every search lexeme of every document. Global across users: read only through context.my_search_expansions. Insert-only; a stale word matches no visible document and is ignored.';

-- A title ends with a blank that no query contains. When a name is appended, a
-- quoted phrase must then be whole in either of them and cannot run across.
CREATE TABLE context.title_terms (
  document_id uuid PRIMARY KEY REFERENCES context.documents(id) ON DELETE CASCADE,
  normalized text NOT NULL,
  words tsvector GENERATED ALWAYS AS (to_tsvector('simple'::regconfig, normalized)) STORED,
  terms tsvector DEFAULT '' NOT NULL
);
ALTER TABLE context.title_terms ENABLE ROW LEVEL SECURITY;

CREATE TABLE vault.file_terms (
  file_id uuid PRIMARY KEY REFERENCES vault.files(id) ON DELETE CASCADE,
  filename text NOT NULL,
  description text NOT NULL
);
ALTER TABLE vault.file_terms ENABLE ROW LEVEL SECURITY;

-- Only search reads this table, as its owner. No policy lets anyone else in.
-- Names can be too long for an index entry, so only the document is indexed.
CREATE TABLE vault.field_terms (
  document_id uuid NOT NULL REFERENCES vault.secrets(document_id) ON DELETE CASCADE,
  name text NOT NULL,
  normalized text NOT NULL,
  terms tsvector NOT NULL
);
CREATE INDEX field_terms_document ON vault.field_terms (document_id);
ALTER TABLE vault.field_terms ENABLE ROW LEVEL SECURITY;

-- Only the final page of results needs this map. Word sets disclose document content and follow the
-- live read rule of the document.
CREATE TABLE context.preview_passages (
  document_id uuid PRIMARY KEY REFERENCES context.documents(id) ON DELETE CASCADE,
  languages regconfig[] NOT NULL,
  starts integer[] NOT NULL,
  words tsvector[] NOT NULL,
  CONSTRAINT preview_passages_check CHECK (cardinality(starts) = (cardinality(words) + 1))
);
ALTER TABLE context.preview_passages ENABLE ROW LEVEL SECURITY;
ALTER TABLE context.preview_passages FORCE ROW LEVEL SECURITY;

INSERT INTO context.search_settings (languages) VALUES ('{english}');

-- Vectors for semantic search, and the queue that keeps them current.

-- Owner-only registry. Runtime roles have only the narrow definer functions.
-- Distances are not comparable between embedding models. Let the owner set
-- how far a match may be for each model. NULL uses the default.
CREATE TABLE context.embedding_models (
  name text PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9_]{0,62}$'),
  model text NOT NULL CHECK (length(model) >= 1 AND length(model) <= 128) UNIQUE,
  dimensions integer NOT NULL CHECK (dimensions >= 2 AND dimensions <= 4096),
  modality text DEFAULT 'text' NOT NULL CHECK (modality = 'text'),
  trusted_local boolean NOT NULL,
  state text NOT NULL,
  failed_passes bigint DEFAULT 0 NOT NULL,
  last_failure_at timestamptz,
  purged_at timestamptz,
  max_distance double precision CHECK (max_distance > 0::double precision AND max_distance <= 2::double precision),
  CONSTRAINT embedding_models_state_check CHECK (state IN ('indexing', 'active', 'standby', 'retired')),
  CONSTRAINT embedding_models_check CHECK (purged_at IS NULL OR state = 'retired')
);
CREATE UNIQUE INDEX embedding_models_one_active ON context.embedding_models (state) WHERE state = 'active';
ALTER TABLE context.embedding_models ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.embedding_users (
  user_id uuid PRIMARY KEY REFERENCES context.users(id) ON DELETE CASCADE,
  include_files boolean DEFAULT false NOT NULL
);
ALTER TABLE context.embedding_users ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.embedding_circles (
  circle text PRIMARY KEY REFERENCES context.circles(name) ON DELETE CASCADE,
  include_files boolean DEFAULT false NOT NULL
);
ALTER TABLE context.embedding_circles ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.document_embeddings (
  document_id uuid NOT NULL REFERENCES context.documents(id) ON DELETE CASCADE,
  model text NOT NULL CHECK (length(model) >= 1 AND length(model) <= 128),
  chunk_no integer NOT NULL CHECK (chunk_no >= 0),
  start_char integer NOT NULL CHECK (start_char >= 0),
  end_char integer NOT NULL,
  embedding real[] NOT NULL,
  PRIMARY KEY (document_id, model, chunk_no),
  CONSTRAINT document_embeddings_check CHECK (end_char >= start_char),
  CONSTRAINT document_embeddings_embedding_check CHECK (
    array_ndims(embedding) = 1 AND array_lower(embedding, 1) = 1 AND cardinality(embedding) >= 2 AND cardinality(embedding) <= 4096 AND
    CASE
        WHEN model ~~ 'compatible/v1/%' THEN split_part(model, '/', 3) = cardinality(embedding)::text
        ELSE cardinality(embedding) = 1024
    END AND array_position(embedding, NULL::real) IS NULL AND ('-Infinity'::real < ALL (embedding)) AND ('Infinity'::real > ALL (embedding)) AND (0::real <> ANY (embedding))
  )
);
ALTER TABLE context.document_embeddings ENABLE ROW LEVEL SECURITY;

-- The source is a top-level key (no file), a filename (page 0) or a
-- passage on an extracted page. Only documents have title/body vectors.
CREATE TABLE context.target_embeddings (
  document_id uuid NOT NULL REFERENCES context.documents(id) ON DELETE CASCADE,
  model text NOT NULL,
  chunk_no integer NOT NULL,
  start_char integer NOT NULL,
  end_char integer NOT NULL,
  embedding real[] NOT NULL,
  file_id uuid REFERENCES vault.files(id) ON DELETE CASCADE,
  label text NOT NULL,
  page_no integer NOT NULL CHECK (page_no >= 0 AND page_no <= 100),
  extractor integer NOT NULL,
  CONSTRAINT target_embeddings_document_source_key UNIQUE NULLS NOT DISTINCT (document_id, model, file_id, label, extractor, page_no, chunk_no),
  CONSTRAINT target_embeddings_check CHECK (page_no = 0 AND extractor = 0 OR file_id IS NOT NULL AND extractor > 0),
  CONSTRAINT document_embeddings_check CHECK (end_char >= start_char),
  CONSTRAINT document_embeddings_chunk_no_check CHECK (chunk_no >= 0),
  CONSTRAINT document_embeddings_embedding_check CHECK (
    array_ndims(embedding) = 1 AND array_lower(embedding, 1) = 1 AND cardinality(embedding) >= 2 AND cardinality(embedding) <= 4096 AND
    CASE
        WHEN model ~~ 'compatible/v1/%' THEN split_part(model, '/', 3) = cardinality(embedding)::text
        ELSE cardinality(embedding) = 1024
    END AND array_position(embedding, NULL::real) IS NULL AND ('-Infinity'::real < ALL (embedding)) AND ('Infinity'::real > ALL (embedding)) AND (0::real <> ANY (embedding))
  ),
  CONSTRAINT document_embeddings_model_check CHECK (length(model) >= 1 AND length(model) <= 128),
  CONSTRAINT document_embeddings_start_char_check CHECK (start_char >= 0)
);
CREATE INDEX target_embeddings_file ON context.target_embeddings (file_id);
ALTER TABLE context.target_embeddings ENABLE ROW LEVEL SECURITY;

-- Track the shape of each backfill, including the unregistered default.
CREATE TABLE context.embedding_queue_state (
  profile text PRIMARY KEY,
  model text NOT NULL,
  protected boolean NOT NULL,
  extractors integer[] NOT NULL,
  last_seen timestamptz DEFAULT '-infinity' NOT NULL
);
ALTER TABLE context.embedding_queue_state ENABLE ROW LEVEL SECURITY;

-- A job is one dirty parent per profile, regardless of how many pages were
-- uploaded. Only IDs and scheduling metadata are durable. Workers still
-- select the exact missing inputs in the enrolling user's transaction.
CREATE TABLE context.embedding_work (
  profile text NOT NULL,
  document_id uuid NOT NULL REFERENCES context.documents(id) ON DELETE CASCADE,
  ready_at timestamptz DEFAULT clock_timestamp() NOT NULL,
  lease uuid UNIQUE,
  writer uuid,
  PRIMARY KEY (profile, document_id)
);
CREATE INDEX embedding_work_ready ON context.embedding_work (profile, ready_at, document_id);
CREATE INDEX embedding_work_parent ON context.embedding_work (document_id);
ALTER TABLE context.embedding_work ENABLE ROW LEVEL SECURITY;

-- Storage used by each person.

CREATE TABLE context.quota_objects (
  kind text NOT NULL CHECK (kind IN ('content_bytes', 'file_bytes')),
  object_id uuid NOT NULL,
  user_id uuid,
  PRIMARY KEY (kind, object_id)
);
ALTER TABLE context.quota_objects ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.quota_usage (
  user_id uuid,
  resource text NOT NULL,
  used bigint NOT NULL CHECK (used >= 0),
  period_start timestamp without time zone,
  CONSTRAINT quota_usage_user_id_resource_key UNIQUE NULLS NOT DISTINCT (user_id, resource),
  CONSTRAINT quota_usage_resource_check CHECK (resource IN ('documents', 'content_bytes', 'file_bytes', 'embedding_bytes'))
);
ALTER TABLE context.quota_usage ENABLE ROW LEVEL SECURITY;

-- Mailboxes and Paperless servers that people connected.

-- The server works on sources as the person who owns them. Its own login has no direct access.
CREATE TABLE ingest.sources (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  aad_owner text NOT NULL,
  name text NOT NULL CHECK (btrim(name) <> '' AND char_length(name) <= 120),
  kind text NOT NULL CHECK (kind ~ '^[a-z][a-z0-9_]*$'),
  config jsonb NOT NULL CHECK (jsonb_typeof(config) = 'object'),
  credentials_enc bytea NOT NULL CHECK (octet_length(credentials_enc) > 0),
  credentials_nonce bytea NOT NULL CHECK (octet_length(credentials_nonce) = 12),
  key_version smallint DEFAULT 1 NOT NULL CHECK (key_version >= 1),
  enabled boolean DEFAULT true NOT NULL,
  last_sync_at timestamptz,
  last_success_at timestamptz,
  next_sync_at timestamptz,
  last_sync_count integer DEFAULT 0 NOT NULL CHECK (last_sync_count >= 0),
  consecutive_errors smallint DEFAULT 0 NOT NULL CHECK (consecutive_errors >= 0),
  last_error text,
  created_at timestamptz DEFAULT now() NOT NULL,
  updated_at timestamptz DEFAULT now() NOT NULL,
  owner_user_id uuid NOT NULL REFERENCES context.users(id) ON DELETE RESTRICT,
  CONSTRAINT chk_ingest_sources_aad_owner_non_empty CHECK (btrim(aad_owner) <> ''),
  CONSTRAINT chk_ingest_sources_key_version CHECK (key_version IN (1, 2)),
  CONSTRAINT chk_ingest_sources_kind CHECK (kind IN ('imap', 'paperless'))
);
CREATE INDEX idx_ingest_sources_due ON ingest.sources (next_sync_at NULLS FIRST) WHERE enabled;
CREATE UNIQUE INDEX uq_ingest_sources_owner_name ON ingest.sources (owner_user_id, lower(name));
ALTER TABLE ingest.sources ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.sources IS
  'Per-user connected ingestion sources (IMAP, Paperless) with AES-256-GCM encrypted credentials. Keyed by owner_user_id -> context.users(id); aad_owner stores immutable AAD owner string (legacy slug or owner_user_id::text) so ciphertexts survive username renames with zero re-encryption. Row rules limit access to the owner.';

CREATE TABLE ingest.imap_cursors (
  source_id uuid NOT NULL REFERENCES ingest.sources(id) ON DELETE CASCADE,
  folder text NOT NULL,
  uidvalidity bigint NOT NULL CHECK (uidvalidity >= 0),
  last_uid bigint NOT NULL CHECK (last_uid >= 0),
  updated_at timestamptz DEFAULT now() NOT NULL,
  PRIMARY KEY (source_id, folder),
  CONSTRAINT imap_cursors_folder_check CHECK (
    folder <> '' AND folder = btrim(folder) AND char_length(folder) <= 200 AND folder !~ '[[:cntrl:]]'
  )
);
ALTER TABLE ingest.imap_cursors ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.imap_cursors IS
  'Incremental IMAP UIDVALIDITY + last synced UID watermarks per (source_id, folder).';

CREATE TABLE ingest.email_triage (
  source_id uuid NOT NULL REFERENCES ingest.sources(id) ON DELETE CASCADE,
  external_key text NOT NULL,
  status text DEFAULT 'dismissed' NOT NULL CHECK (status = 'dismissed'),
  dismissed_at timestamptz DEFAULT now() NOT NULL,
  owner_user_id uuid NOT NULL REFERENCES context.users(id) ON DELETE RESTRICT,
  PRIMARY KEY (source_id, external_key),
  CONSTRAINT chk_ingest_triage_external_key CHECK (
    external_key ~ '^email:[0-9a-f]{32}:[0-9a-f]{24}$'
        AND external_key ~~ (('email:' || replace(source_id::text, '-', '')) || ':%')
    OR external_key ~ '^paperless:[0-9a-f]{32}:[0-9]{1,12}$'
        AND external_key ~~ (('paperless:' || replace(source_id::text, '-', '')) || ':%')
  )
);
CREATE INDEX idx_ingest_email_triage_owner_key ON ingest.email_triage (owner_user_id, external_key);
CREATE INDEX idx_ingest_email_triage_owner_source ON ingest.email_triage (owner_user_id, source_id);
ALTER TABLE ingest.email_triage ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.email_triage IS
  'Per-user hash-only triage state (dismissed/skipped feed items). Stores only source-bound email:<source32>:<hash24> or paperless:<source32>:<doc_id> keys (zero subject, sender, title, or body). Row rules limit access to the owner.';

CREATE TABLE ingest.audit_log (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  occurred_at timestamptz DEFAULT now() NOT NULL,
  owner_role text NOT NULL,
  source_id uuid,
  action text NOT NULL CHECK (btrim(action) <> ''),
  actor text NOT NULL CHECK (btrim(actor) <> ''),
  auth_key_id text,
  session_jti text,
  enc_key_id text,
  details jsonb DEFAULT '{}' NOT NULL CHECK (jsonb_typeof(details) = 'object'),
  owner_user_id uuid REFERENCES context.users(id) ON DELETE RESTRICT,
  CONSTRAINT chk_ingest_audit_log_non_empty CHECK (length(btrim(action)) > 0 AND length(btrim(actor)) > 0)
);
CREATE INDEX idx_ingest_audit_log_owner ON ingest.audit_log (owner_role, occurred_at DESC);
CREATE INDEX idx_ingest_audit_log_owner_user_id ON ingest.audit_log (owner_user_id, occurred_at DESC);
CREATE INDEX idx_ingest_audit_log_source ON ingest.audit_log (source_id, occurred_at DESC)
  WHERE source_id IS NOT NULL;
ALTER TABLE ingest.audit_log ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.audit_log IS
  'Append-only audit log for /sources authentication, source mutations, and sync runs with non-secret key/session attribution. The server can only add entries; never logs passwords, cookies, or ciphertext.';

-- Uploads in progress and single-use links.

CREATE TABLE mcp.blob_uploads (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  file_id uuid DEFAULT uuidv7() NOT NULL UNIQUE,
  user_id uuid NOT NULL REFERENCES context.users(id) ON DELETE RESTRICT,
  actor text NOT NULL CHECK (btrim(actor) <> ''),
  document_id uuid NOT NULL,
  replace_file_id uuid,
  capability_token_hash bytea CHECK (capability_token_hash IS NULL OR octet_length(capability_token_hash) = 32),
  store_name text NOT NULL CHECK (store_name ~ '^[a-z][a-z0-9_]{0,31}$'),
  store_id uuid NOT NULL,
  blob_id uuid NOT NULL UNIQUE,
  s3_key text NOT NULL CHECK (btrim(s3_key) <> ''),
  s3_upload_id text CHECK (s3_upload_id IS NULL OR btrim(s3_upload_id) <> ''),
  s3_etag text,
  upload_mode text NOT NULL CHECK (upload_mode = 'proxied'),
  encryption_mode text NOT NULL CHECK (encryption_mode = 'encrypted'),
  format_version smallint DEFAULT 2 NOT NULL CHECK (format_version = 2),
  chunk_size_bytes integer DEFAULT 1048576 NOT NULL CHECK (chunk_size_bytes = 1048576),
  chunks_per_part integer NOT NULL CHECK (chunks_per_part >= 5 AND chunks_per_part <= 5119),
  gen_id bigint NOT NULL CHECK (gen_id >= 1 AND gen_id <= '4294967295'::bigint),
  gen_commitment text NOT NULL CHECK (gen_commitment ~ '^[0-9a-f]{64}$'),
  encrypted_dek bytea,
  filename text NOT NULL,
  description text DEFAULT '' NOT NULL,
  declared_mime_type text,
  resolved_mime_type text,
  reason text DEFAULT '' NOT NULL,
  total_size_bytes bigint NOT NULL CHECK (total_size_bytes > 0),
  part_size_bytes bigint NOT NULL CHECK (part_size_bytes >= 5242880),
  total_parts integer NOT NULL CHECK (total_parts >= 1 AND total_parts <= 10000),
  next_part_number integer DEFAULT 1 NOT NULL,
  in_flight_part integer CHECK (in_flight_part IS NULL OR in_flight_part >= 1 AND in_flight_part <= 10000),
  in_flight_attempt_id uuid,
  in_flight_lease_epoch bigint DEFAULT 0 NOT NULL CHECK (in_flight_lease_epoch >= 0),
  in_flight_until timestamptz,
  sha256_checkpoint bytea CHECK (sha256_checkpoint IS NULL OR octet_length(sha256_checkpoint) = 106),
  computed_sha256 text CHECK (computed_sha256 IS NULL OR computed_sha256 ~ '^[0-9a-f]{64}$'),
  expected_sha256 text CHECK (expected_sha256 IS NULL OR expected_sha256 ~ '^[0-9a-f]{64}$'),
  status text DEFAULT 'initializing' NOT NULL,
  created_at timestamptz DEFAULT now() NOT NULL,
  updated_at timestamptz DEFAULT now() NOT NULL,
  expires_at timestamptz NOT NULL,
  agent_id text,
  is_secret boolean DEFAULT false NOT NULL,
  declaration_digest bytea,
  CONSTRAINT blob_uploads_check CHECK (part_size_bytes = (chunks_per_part::bigint * chunk_size_bytes::bigint)),
  CONSTRAINT blob_uploads_check1 CHECK (total_parts = ((total_size_bytes - 1) / part_size_bytes + 1)::integer),
  CONSTRAINT blob_uploads_check2 CHECK (next_part_number >= 1 AND next_part_number <= (total_parts + 1)),
  CONSTRAINT blob_uploads_check3 CHECK (
    status = 'initializing' AND s3_upload_id IS NULL AND next_part_number = 1
    OR (status IN ('open', 'completing', 'object_committed', 'published')) AND s3_upload_id IS NOT NULL
    OR (status IN ('abort_requested', 'aborted'))
  ),
  CONSTRAINT blob_uploads_check4 CHECK (
    (status IN ('published', 'aborted')) AND encrypted_dek IS NULL
    OR (status NOT IN ('published', 'aborted'))
        AND encrypted_dek IS NOT NULL
        AND octet_length(encrypted_dek) = 72
  ),
  CONSTRAINT blob_uploads_check5 CHECK (
    in_flight_part IS NULL AND in_flight_attempt_id IS NULL AND in_flight_until IS NULL
    OR status = 'open'
        AND in_flight_part IS NOT NULL
        AND in_flight_part = next_part_number
        AND in_flight_attempt_id IS NOT NULL
        AND in_flight_until IS NOT NULL
        AND in_flight_lease_epoch > 0
  ),
  CONSTRAINT blob_uploads_check6 CHECK (sha256_checkpoint IS NULL OR computed_sha256 IS NULL),
  CONSTRAINT blob_uploads_check7 CHECK (
    next_part_number = 1
        AND sha256_checkpoint IS NULL
        AND computed_sha256 IS NULL
        AND resolved_mime_type IS NULL
    OR next_part_number >= 2
        AND next_part_number <= total_parts
        AND sha256_checkpoint IS NOT NULL
        AND computed_sha256 IS NULL
        AND resolved_mime_type IS NOT NULL
    OR next_part_number = (total_parts + 1)
        AND computed_sha256 IS NOT NULL
        AND sha256_checkpoint IS NULL
        AND resolved_mime_type IS NOT NULL
    OR (status IN ('abort_requested', 'aborted'))
  ),
  CONSTRAINT blob_uploads_check8 CHECK (
    (status NOT IN ('completing', 'object_committed', 'published'))
    OR next_part_number = (total_parts + 1) AND computed_sha256 IS NOT NULL AND resolved_mime_type IS NOT NULL
  ),
  CONSTRAINT blob_uploads_status_check CHECK (
    status IN ('initializing', 'open', 'completing', 'object_committed', 'published', 'abort_requested', 'aborted')
  ),
  CONSTRAINT blob_uploads_filename_check CHECK (
    filename <> ''
    AND filename = btrim(filename)
    AND char_length(filename) <= 200
    AND filename !~ '[[:cntrl:]]'
  )
);
CREATE INDEX idx_mcp_blob_uploads_sweeper ON mcp.blob_uploads (status, expires_at, updated_at)
  WHERE status NOT IN ('published', 'aborted');
CREATE INDEX idx_mcp_blob_uploads_user_active ON mcp.blob_uploads (user_id, created_at DESC)
  WHERE status IN ('initializing', 'open', 'completing', 'object_committed');
CREATE UNIQUE INDEX uq_mcp_blob_uploads_cap_hash ON mcp.blob_uploads (capability_token_hash)
  WHERE capability_token_hash IS NOT NULL AND status <> 'aborted';

CREATE TABLE mcp.blob_upload_parts (
  upload_id uuid NOT NULL REFERENCES mcp.blob_uploads(id) ON DELETE CASCADE,
  part_number integer NOT NULL CHECK (part_number >= 1 AND part_number <= 10000),
  etag text NOT NULL CHECK (btrim(etag) <> ''),
  plaintext_bytes bigint NOT NULL CHECK (plaintext_bytes > 0),
  ciphertext_bytes bigint NOT NULL CHECK (ciphertext_bytes > 0),
  created_at timestamptz DEFAULT now() NOT NULL,
  PRIMARY KEY (upload_id, part_number)
);

-- Anonymous endpoints present high-entropy tokens. Keep only their digests.
-- Entry points below own the rows. No runtime role can enumerate link data.
CREATE TABLE mcp.file_links (
  digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
  owner_id uuid NOT NULL REFERENCES context.users(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('download', 'secret', 'upload')),
  target_id uuid NOT NULL,
  payload jsonb NOT NULL,
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  activation bytea,
  failures smallint DEFAULT 0 NOT NULL CHECK (failures >= 0),
  outcome text CHECK (outcome IN ('published', 'multipart', 'exhausted')),
  attempt uuid UNIQUE,
  lease_until timestamptz,
  CONSTRAINT file_links_check CHECK (expires_at > issued_at),
  CONSTRAINT file_links_check1 CHECK (kind = 'download' AND octet_length(activation) = 32 OR activation IS NULL),
  CONSTRAINT file_links_check2 CHECK (outcome IS NULL OR kind = 'upload' AND attempt IS NULL),
  CONSTRAINT file_links_check3 CHECK ((attempt IS NULL) = (lease_until IS NULL)),
  CONSTRAINT file_links_check4 CHECK (attempt IS NULL OR kind = 'upload')
);
CREATE INDEX file_links_owner ON mcp.file_links (owner_id, issued_at);
CREATE INDEX file_links_expiry ON mcp.file_links (expires_at);
ALTER TABLE mcp.file_links ENABLE ROW LEVEL SECURITY;

-- Redemption and eviction must not refund the rolling rate budget.
CREATE TABLE mcp.link_issues (
  owner_id uuid NOT NULL REFERENCES context.users(id) ON DELETE CASCADE,
  upload boolean NOT NULL,
  issued_at timestamptz NOT NULL
);
CREATE INDEX link_issues_owner ON mcp.link_issues (owner_id, upload, issued_at);
CREATE INDEX link_issues_time ON mcp.link_issues (issued_at);
ALTER TABLE mcp.link_issues ENABLE ROW LEVEL SECURITY;

CREATE TABLE mcp.setup_drafts (
  digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
  owner_id uuid NOT NULL REFERENCES context.users(id) ON DELETE CASCADE,
  payload jsonb NOT NULL,
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  CONSTRAINT setup_drafts_check CHECK (expires_at > issued_at)
);
CREATE INDEX setup_drafts_owner ON mcp.setup_drafts (owner_id, issued_at);
CREATE INDEX setup_drafts_expiry ON mcp.setup_drafts (expires_at);
ALTER TABLE mcp.setup_drafts ENABLE ROW LEVEL SECURITY;
