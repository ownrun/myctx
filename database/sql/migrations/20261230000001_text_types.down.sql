-- The columns take text again and check it themselves.
ALTER TABLE context.audit_log
ALTER COLUMN change_reason TYPE text,
ALTER COLUMN space TYPE text;
ALTER TABLE context.circle_members
ALTER COLUMN circle TYPE text,
ALTER COLUMN role TYPE text,
ADD CONSTRAINT circle_members_role_check CHECK (role IN ('owner', 'write', 'read'));
ALTER TABLE context.circles
ALTER COLUMN description TYPE text,
ALTER COLUMN name TYPE text,
ADD CONSTRAINT circles_description_check CHECK (char_length(description) <= 500),
ADD CONSTRAINT circles_name_check CHECK (name ~ '^[a-z][a-z0-9_-]*$' AND char_length(name) <= 63);
ALTER TABLE context.document_circles
ALTER COLUMN access TYPE text,
ALTER COLUMN circle TYPE text,
ADD CONSTRAINT document_circles_access_check CHECK (access IN ('write', 'read'));
ALTER TABLE context.document_keys
DROP CONSTRAINT document_keys_key_check,
ALTER COLUMN key TYPE text,
ALTER COLUMN space TYPE text,
ADD CONSTRAINT document_keys_key_check CHECK (
  key <> ''
  AND key = btrim(key)
  AND char_length(key) <= 200
  AND key !~ '[[:cntrl:]]'
  AND key !~ '^(email|thread|paperless):[0-9a-f]{32}:'
);
ALTER TABLE context.document_links
ALTER COLUMN note TYPE text,
ALTER COLUMN relation TYPE text,
ADD CONSTRAINT document_links_note_check CHECK (char_length(note) <= 500),
ADD CONSTRAINT document_links_relation_check CHECK (relation ~ '^[a-z][a-z0-9_]{0,31}$');
ALTER TABLE context.document_members
ALTER COLUMN role TYPE text,
ADD CONSTRAINT document_members_role_check CHECK (role IN ('owner', 'write', 'read'));
ALTER TABLE context.documents
DROP CONSTRAINT documents_external_key_check,
ALTER COLUMN external_key TYPE text,
ALTER COLUMN space TYPE text,
ALTER COLUMN title TYPE text,
ADD CONSTRAINT documents_external_key_check CHECK (
  external_key = btrim(external_key)
  AND char_length(external_key) <= 200
  AND external_key !~ '[[:cntrl:]]'
  AND external_key ~ '^(email|thread|paperless):[0-9a-f]{32}:'
),
ADD CONSTRAINT documents_space_check CHECK (space ~ '^[a-z][a-z0-9_-]*$' AND char_length(space) <= 63),
ADD CONSTRAINT documents_title_check CHECK (
  title <> '' AND title = btrim(title) AND char_length(title) <= 300 AND title !~ '[[:cntrl:]]'
);
ALTER TABLE context.embedding_circles
ALTER COLUMN circle TYPE text;
ALTER TABLE context.users
ALTER COLUMN display_name TYPE text,
ALTER COLUMN username TYPE text,
ADD CONSTRAINT users_display_name_check CHECK (char_length(display_name) <= 120),
ADD CONSTRAINT users_username_check CHECK (username ~ '^[a-z][a-z0-9_]*$' AND char_length(username) <= 63);
ALTER TABLE ingest.email_triage
ALTER COLUMN external_key TYPE text;
ALTER TABLE ingest.sources
ALTER COLUMN kind TYPE text,
ALTER COLUMN name TYPE text,
ADD CONSTRAINT chk_ingest_sources_kind CHECK (kind IN ('imap', 'paperless')),
ADD CONSTRAINT sources_kind_check CHECK (kind ~ '^[a-z][a-z0-9_]*$'),
ADD CONSTRAINT sources_name_check CHECK (btrim(name) <> '' AND char_length(name) <= 120);
ALTER TABLE mcp.auth_audit_log
ALTER COLUMN provider_id TYPE text,
ADD CONSTRAINT auth_audit_log_provider_id_check CHECK (provider_id IS NULL OR char_length(provider_id) <= 64);
ALTER TABLE mcp.auth_transactions
ALTER COLUMN provider_id TYPE text,
ALTER COLUMN purpose TYPE text,
ADD CONSTRAINT auth_transactions_provider_id_check CHECK (btrim(provider_id) <> ''),
ADD CONSTRAINT auth_transactions_purpose_check CHECK (
  purpose IN ('login', 'invite', 'link', 'reauth')
);
ALTER TABLE mcp.blob_uploads
ALTER COLUMN agent_id TYPE text,
ALTER COLUMN computed_sha256 TYPE text,
ALTER COLUMN expected_sha256 TYPE text,
ALTER COLUMN filename TYPE text,
ALTER COLUMN gen_commitment TYPE text,
ALTER COLUMN status TYPE text,
ALTER COLUMN store_name TYPE text,
ADD CONSTRAINT blob_uploads_computed_sha256_check CHECK (
  computed_sha256 IS NULL OR computed_sha256 ~ '^[0-9a-f]{64}$'
),
ADD CONSTRAINT blob_uploads_expected_sha256_check CHECK (
  expected_sha256 IS NULL OR expected_sha256 ~ '^[0-9a-f]{64}$'
),
ADD CONSTRAINT blob_uploads_filename_check CHECK (
  filename <> ''
  AND filename = btrim(filename)
  AND char_length(filename) <= 1024
  AND filename !~ '[[:cntrl:]]'
),
ADD CONSTRAINT blob_uploads_gen_commitment_check CHECK (gen_commitment ~ '^[0-9a-f]{64}$'),
ADD CONSTRAINT blob_uploads_status_check CHECK (
  status
  = any(
    ARRAY[
      'initializing',
      'open',
      'completing',
      'object_committed',
      'published',
      'abort_requested',
      'aborted'
    ]
  )
),
ADD CONSTRAINT blob_uploads_store_name_check CHECK (store_name ~ '^[a-z][a-z0-9_]{0,31}$');
ALTER TABLE mcp.logout_token_jtis
ALTER COLUMN issuer TYPE text,
ADD CONSTRAINT logout_token_jtis_issuer_check CHECK (btrim(issuer) <> '');
ALTER TABLE mcp.user_identities
ALTER COLUMN issuer TYPE text,
ALTER COLUMN subject TYPE text,
ADD CONSTRAINT user_identities_issuer_check CHECK (btrim(issuer) <> '' AND issuer = btrim(issuer)),
ADD CONSTRAINT user_identities_subject_check CHECK (btrim(subject) <> '' AND subject = btrim(subject));
ALTER TABLE mcp.user_invites
ALTER COLUMN allowed_issuer TYPE text;
ALTER TABLE mcp.web_sessions
ALTER COLUMN identity_issuer TYPE text,
ALTER COLUMN identity_subject TYPE text,
ADD CONSTRAINT web_sessions_identity_issuer_check CHECK (btrim(identity_issuer) <> ''),
ADD CONSTRAINT web_sessions_identity_subject_check CHECK (btrim(identity_subject) <> '');
ALTER TABLE vault.agent_circles
ALTER COLUMN agent_id TYPE text,
ALTER COLUMN circle TYPE text;
ALTER TABLE vault.agent_documents
ALTER COLUMN agent_id TYPE text;
ALTER TABLE vault.agent_hints
ALTER COLUMN agent_id TYPE text,
ALTER COLUMN reported_name TYPE text,
ADD CONSTRAINT agent_hints_reported_name_check CHECK (
  octet_length(reported_name) >= 1 AND octet_length(reported_name) <= 80
);
ALTER TABLE vault.agent_scopes
ALTER COLUMN agent_id TYPE text;
ALTER TABLE vault.agents
ALTER COLUMN agent_id TYPE text,
ALTER COLUMN custom_name TYPE text,
ALTER COLUMN default_name TYPE text,
ALTER COLUMN issuer TYPE text,
ALTER COLUMN subject TYPE text,
ADD CONSTRAINT agent_names_custom_name_check CHECK (
  char_length(custom_name) >= 1
  AND char_length(custom_name) <= 80
  AND custom_name = btrim(custom_name)
  AND custom_name !~ '[[:cntrl:]]'
);
ALTER TABLE vault.blobs
ALTER COLUMN sha256 TYPE text,
ADD CONSTRAINT blobs_sha256_check CHECK (sha256 ~ '^[0-9a-f]{64}$');
ALTER TABLE vault.file_pages
ALTER COLUMN checksum TYPE text;
ALTER TABLE vault.files
ALTER COLUMN filename TYPE text,
ADD CONSTRAINT files_filename_check CHECK (
  filename <> ''
  AND filename = btrim(filename)
  AND char_length(filename) <= 1024
  AND filename !~ '[[:cntrl:]]'
);
ALTER TABLE vault.secret_approvals
ALTER COLUMN agent_id TYPE text,
ALTER COLUMN decision TYPE text,
ALTER COLUMN key_name TYPE text,
ALTER COLUMN reported_name TYPE text,
ADD CONSTRAINT secret_approvals_decision_check CHECK (
  decision IN ('pending', 'once', 'always')
),
ADD CONSTRAINT secret_approvals_key_name_check CHECK (char_length(key_name) >= 1 AND char_length(key_name) <= 128),
ADD CONSTRAINT secret_approvals_reported_name_check CHECK (
  octet_length(reported_name) >= 1 AND octet_length(reported_name) <= 80
);
ALTER TABLE vault.secret_versions
ALTER COLUMN change_reason TYPE text,
ALTER COLUMN space TYPE text;
DROP DOMAIN context.auth_transaction_purpose;
DROP DOMAIN context.multipart_upload_status;
DROP DOMAIN context.source_kind;
DROP DOMAIN context.approval_decision;
DROP DOMAIN context.circle_access;
DROP DOMAIN context.acl_role;
DROP DOMAIN context.secret_field_key;
DROP DOMAIN context.generation_commitment;
DROP DOMAIN context.agent_id;
DROP DOMAIN context.sha256_hex;
DROP DOMAIN context.oidc_provider_id;
DROP DOMAIN context.store_name;
DROP DOMAIN context.link_relation;
DROP DOMAIN context.circle_name;
DROP DOMAIN context.space_name;
DROP DOMAIN context.username;
DROP DOMAIN context.oidc_subject;
DROP DOMAIN context.stored_oidc_issuer;
DROP DOMAIN context.external_key;
DROP DOMAIN context.upload_filename;
DROP DOMAIN context.source_name;
DROP DOMAIN context.agent_name;
DROP DOMAIN context.audit_reason;
DROP DOMAIN context.short_description;
DROP DOMAIN context.display_name;
DROP DOMAIN context.document_title;
DROP DOMAIN context.line;

-- A new column type drops the statistics of the column, and autovacuum does not collect them again.
ANALYZE
context.audit_log,
context.circle_members,
context.circles,
context.document_circles,
context.document_keys,
context.document_links,
context.document_members,
context.documents,
context.embedding_circles,
context.users,
ingest.email_triage,
ingest.sources,
mcp.auth_audit_log,
mcp.auth_transactions,
mcp.blob_uploads,
mcp.logout_token_jtis,
mcp.user_identities,
mcp.user_invites,
mcp.web_sessions,
vault.agent_circles,
vault.agent_documents,
vault.agent_hints,
vault.agent_scopes,
vault.agents,
vault.blobs,
vault.file_pages,
vault.files,
vault.secret_approvals,
vault.secret_versions;
