-- Give text columns types that hold their rules. A value that breaks a rule stops the upgrade.
-- One line of text: no control characters, no space of any kind at the start or end.
CREATE DOMAIN context.line AS text
CHECK (value !~ '[\u0001-\u001f\u007f-\u009f]')
CHECK (value !~ '^[ \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]')
CHECK (value !~ '[ \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]$');
CREATE DOMAIN context.document_title AS context.line CHECK (char_length(value) BETWEEN 1 AND 300);
CREATE DOMAIN context.display_name AS context.line CHECK (char_length(value) <= 120);
CREATE DOMAIN context.short_description AS context.line CHECK (char_length(value) <= 500);
CREATE DOMAIN context.audit_reason AS context.line CHECK (char_length(value) BETWEEN 1 AND 500);
CREATE DOMAIN context.agent_name AS context.line CHECK (char_length(value) BETWEEN 1 AND 80);
CREATE DOMAIN context.source_name AS context.line CHECK (char_length(value) BETWEEN 1 AND 120);
CREATE DOMAIN context.upload_filename AS context.line CHECK (char_length(value) BETWEEN 1 AND 1024);
CREATE DOMAIN context.external_key AS context.line CHECK (char_length(value) BETWEEN 1 AND 200);
CREATE DOMAIN context.stored_oidc_issuer AS context.line CHECK (char_length(value) BETWEEN 1 AND 1024);
CREATE DOMAIN context.oidc_subject AS context.line CHECK (char_length(value) BETWEEN 1 AND 512);

-- Names that start with a letter.
CREATE DOMAIN context.username AS text CHECK (value ~ '^[a-z][a-z0-9_]{0,62}$');
CREATE DOMAIN context.space_name AS text CHECK (value ~ '^[a-z][a-z0-9_-]{0,62}$');
CREATE DOMAIN context.circle_name AS context.space_name;
CREATE DOMAIN context.link_relation AS text CHECK (value ~ '^[a-z][a-z0-9_]{0,31}$');
CREATE DOMAIN context.store_name AS text CHECK (value ~ '^[a-z][a-z0-9_]{0,31}$' AND value NOT IN ('sha256', 'inline'));
CREATE DOMAIN context.oidc_provider_id AS text CHECK (value ~ '^[a-z0-9][a-z0-9_-]{0,31}$');

CREATE DOMAIN context.sha256_hex AS text CHECK (value ~ '^[0-9a-f]{64}$');
CREATE DOMAIN context.agent_id AS context.sha256_hex;
CREATE DOMAIN context.generation_commitment AS context.sha256_hex;

-- Any character but control characters. Spaces alone are not a key.
CREATE DOMAIN context.secret_field_key AS text
CHECK (char_length(value) <= 128)
CHECK (value !~ '[\u0001-\u001f\u007f-\u009f]')
CHECK (value ~ '[^ \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]');

-- Closed lists.
CREATE DOMAIN context.acl_role AS text CHECK (value IN ('read', 'write', 'owner'));
CREATE DOMAIN context.circle_access AS text CHECK (value IN ('read', 'write'));
CREATE DOMAIN context.approval_decision AS text CHECK (value IN ('pending', 'once', 'always'));
CREATE DOMAIN context.source_kind AS text CHECK (value IN ('imap', 'paperless'));
CREATE DOMAIN context.multipart_upload_status AS text CHECK (
  value IN ('initializing', 'open', 'completing', 'object_committed', 'published', 'abort_requested', 'aborted')
);
CREATE DOMAIN context.auth_transaction_purpose AS text CHECK (value IN ('login', 'invite', 'link', 'reauth'));

ALTER TABLE context.audit_log
ALTER COLUMN change_reason TYPE context.audit_reason,
ALTER COLUMN space TYPE context.space_name;
ALTER TABLE context.circle_members
DROP CONSTRAINT circle_members_role_check,
ALTER COLUMN circle TYPE context.circle_name,
ALTER COLUMN role TYPE context.acl_role;
ALTER TABLE context.circles
DROP CONSTRAINT circles_description_check,
DROP CONSTRAINT circles_name_check,
ALTER COLUMN description TYPE context.short_description,
ALTER COLUMN name TYPE context.circle_name;
ALTER TABLE context.document_circles
DROP CONSTRAINT document_circles_access_check,
ALTER COLUMN access TYPE context.circle_access,
ALTER COLUMN circle TYPE context.circle_name;
ALTER TABLE context.document_keys
DROP CONSTRAINT document_keys_key_check,
ALTER COLUMN key TYPE context.external_key,
ADD CONSTRAINT document_keys_key_check CHECK (key !~ '^(email|thread|paperless):[0-9a-f]{32}:'),
ALTER COLUMN space TYPE context.space_name;
ALTER TABLE context.document_links
DROP CONSTRAINT document_links_note_check,
DROP CONSTRAINT document_links_relation_check,
ALTER COLUMN note TYPE context.short_description,
ALTER COLUMN relation TYPE context.link_relation;
ALTER TABLE context.document_members
DROP CONSTRAINT document_members_role_check,
ALTER COLUMN role TYPE context.acl_role;
ALTER TABLE context.documents
DROP CONSTRAINT documents_external_key_check,
DROP CONSTRAINT documents_space_check,
DROP CONSTRAINT documents_title_check,
ALTER COLUMN external_key TYPE context.external_key,
ADD CONSTRAINT documents_external_key_check CHECK (external_key ~ '^(email|thread|paperless):[0-9a-f]{32}:'),
ALTER COLUMN space TYPE context.space_name,
ALTER COLUMN title TYPE context.document_title;
ALTER TABLE context.embedding_circles
ALTER COLUMN circle TYPE context.circle_name;
ALTER TABLE context.users
DROP CONSTRAINT users_display_name_check,
DROP CONSTRAINT users_username_check,
ALTER COLUMN display_name TYPE context.display_name,
ALTER COLUMN username TYPE context.username;
ALTER TABLE ingest.email_triage
ALTER COLUMN external_key TYPE context.external_key;
ALTER TABLE ingest.sources
DROP CONSTRAINT chk_ingest_sources_kind,
DROP CONSTRAINT sources_kind_check,
DROP CONSTRAINT sources_name_check,
ALTER COLUMN kind TYPE context.source_kind,
ALTER COLUMN name TYPE context.source_name;
ALTER TABLE mcp.auth_audit_log
DROP CONSTRAINT auth_audit_log_provider_id_check,
ALTER COLUMN provider_id TYPE context.oidc_provider_id;
ALTER TABLE mcp.auth_transactions
DROP CONSTRAINT auth_transactions_provider_id_check,
DROP CONSTRAINT auth_transactions_purpose_check,
ALTER COLUMN provider_id TYPE context.oidc_provider_id,
ALTER COLUMN purpose TYPE context.auth_transaction_purpose;
ALTER TABLE mcp.blob_uploads
DROP CONSTRAINT blob_uploads_computed_sha256_check,
DROP CONSTRAINT blob_uploads_expected_sha256_check,
DROP CONSTRAINT blob_uploads_filename_check,
DROP CONSTRAINT blob_uploads_gen_commitment_check,
DROP CONSTRAINT blob_uploads_status_check,
DROP CONSTRAINT blob_uploads_store_name_check,
ALTER COLUMN agent_id TYPE context.agent_id,
ALTER COLUMN computed_sha256 TYPE context.sha256_hex,
ALTER COLUMN expected_sha256 TYPE context.sha256_hex,
ALTER COLUMN filename TYPE context.upload_filename,
ALTER COLUMN gen_commitment TYPE context.generation_commitment,
ALTER COLUMN status TYPE context.multipart_upload_status,
ALTER COLUMN store_name TYPE context.store_name;
ALTER TABLE mcp.logout_token_jtis
DROP CONSTRAINT logout_token_jtis_issuer_check,
ALTER COLUMN issuer TYPE context.stored_oidc_issuer;
ALTER TABLE mcp.user_identities
DROP CONSTRAINT user_identities_issuer_check,
DROP CONSTRAINT user_identities_subject_check,
ALTER COLUMN issuer TYPE context.stored_oidc_issuer,
ALTER COLUMN subject TYPE context.oidc_subject;
ALTER TABLE mcp.user_invites
ALTER COLUMN allowed_issuer TYPE context.stored_oidc_issuer;
ALTER TABLE mcp.web_sessions
DROP CONSTRAINT web_sessions_identity_issuer_check,
DROP CONSTRAINT web_sessions_identity_subject_check,
ALTER COLUMN identity_issuer TYPE context.stored_oidc_issuer,
ALTER COLUMN identity_subject TYPE context.oidc_subject;
ALTER TABLE vault.agent_circles
ALTER COLUMN agent_id TYPE context.agent_id,
ALTER COLUMN circle TYPE context.circle_name;
ALTER TABLE vault.agent_documents
ALTER COLUMN agent_id TYPE context.agent_id;
ALTER TABLE vault.agent_hints
DROP CONSTRAINT agent_hints_reported_name_check,
ALTER COLUMN agent_id TYPE context.agent_id,
ALTER COLUMN reported_name TYPE context.agent_name;
ALTER TABLE vault.agent_scopes
ALTER COLUMN agent_id TYPE context.agent_id;
ALTER TABLE vault.agents
DROP CONSTRAINT agent_names_custom_name_check,
ALTER COLUMN agent_id TYPE context.agent_id,
ALTER COLUMN custom_name TYPE context.agent_name,
ALTER COLUMN default_name TYPE context.agent_name,
ALTER COLUMN issuer TYPE context.stored_oidc_issuer,
ALTER COLUMN subject TYPE context.oidc_subject;
ALTER TABLE vault.blobs
DROP CONSTRAINT blobs_sha256_check,
ALTER COLUMN sha256 TYPE context.sha256_hex;
ALTER TABLE vault.file_pages
ALTER COLUMN checksum TYPE context.sha256_hex;
ALTER TABLE vault.files
DROP CONSTRAINT files_filename_check,
ALTER COLUMN filename TYPE context.upload_filename;
ALTER TABLE vault.secret_approvals
DROP CONSTRAINT secret_approvals_decision_check,
DROP CONSTRAINT secret_approvals_key_name_check,
DROP CONSTRAINT secret_approvals_reported_name_check,
ALTER COLUMN agent_id TYPE context.agent_id,
ALTER COLUMN decision TYPE context.approval_decision,
ALTER COLUMN key_name TYPE context.secret_field_key,
ALTER COLUMN reported_name TYPE context.agent_name;
ALTER TABLE vault.secret_versions
ALTER COLUMN change_reason TYPE context.audit_reason,
ALTER COLUMN space TYPE context.space_name;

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
