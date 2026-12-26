-- Give more columns types that hold their rules, and drop the columns that always had the same
-- value. A value that breaks a rule stops the upgrade.
CREATE DOMAIN context.embedding_model_key AS context.line CHECK (char_length(value) BETWEEN 1 AND 128);
CREATE DOMAIN context.imap_folder AS context.line
CHECK (char_length(value) BETWEEN 1 AND 200)
CHECK (value = 'INBOX' OR value !~ '^[Ii][Nn][Bb][Oo][Xx]$');
CREATE DOMAIN context.oidc_email AS text
CHECK (char_length(value) <= 320)
CHECK (value !~ '[\u0001-\u0020\u007f-\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]')
CHECK (value ~ '^[^@]+@[^@]+$');
CREATE DOMAIN context.mime_type AS text
CHECK (char_length(value) <= 128)
CHECK (value ~ '^[a-z0-9][a-z0-9.+_-]*/[a-z0-9][a-z0-9.+_-]*$');
CREATE DOMAIN context.credential_key_version AS smallint CHECK (value IN (1, 2));
CREATE DOMAIN context.page_number AS integer CHECK (value BETWEEN 1 AND 100);

-- A person without an email address had an empty text, and now has no value.
ALTER TABLE mcp.user_identities
DROP CONSTRAINT user_identities_email_check,
ALTER COLUMN email DROP DEFAULT,
ALTER COLUMN email DROP NOT NULL,
ALTER COLUMN email TYPE context.oidc_email USING nullif(btrim(email), '');
ALTER TABLE mcp.user_invites
ALTER COLUMN expected_email TYPE context.oidc_email;
ALTER TABLE ingest.imap_cursors
DROP CONSTRAINT imap_cursors_folder_check,
ALTER COLUMN folder TYPE context.imap_folder;
ALTER TABLE ingest.sources
DROP CONSTRAINT chk_ingest_sources_key_version,
DROP CONSTRAINT sources_key_version_check,
ALTER COLUMN key_version TYPE context.credential_key_version;

ALTER TABLE vault.files
DROP CONSTRAINT files_mime_type_check,
ALTER COLUMN mime_type TYPE context.mime_type;
ALTER TABLE vault.file_pages
DROP CONSTRAINT file_pages_page_no_check,
ALTER COLUMN page_no TYPE context.page_number;

ALTER TABLE context.embedding_models
DROP CONSTRAINT embedding_models_model_check,
ALTER COLUMN model TYPE context.embedding_model_key;
ALTER TABLE context.document_embeddings
DROP CONSTRAINT document_embeddings_model_check,
ALTER COLUMN model TYPE context.embedding_model_key;
ALTER TABLE context.target_embeddings
DROP CONSTRAINT document_embeddings_model_check,
ALTER COLUMN model TYPE context.embedding_model_key;
ALTER TABLE context.embedding_queue_state
ALTER COLUMN model TYPE context.embedding_model_key;

-- Every upload goes through the server, is encrypted and has chunks of 1 MiB. A row of
-- ingest.email_triage already means that the user dismissed the message.
ALTER TABLE mcp.blob_uploads
DROP CONSTRAINT blob_uploads_check,
DROP COLUMN upload_mode,
DROP COLUMN encryption_mode,
DROP COLUMN format_version,
DROP COLUMN chunk_size_bytes,
ALTER COLUMN declared_mime_type TYPE context.mime_type,
ALTER COLUMN resolved_mime_type TYPE context.mime_type,
ADD CONSTRAINT blob_uploads_check CHECK (part_size_bytes = (chunks_per_part::bigint * 1048576));
ALTER TABLE ingest.email_triage
DROP COLUMN status;

-- A new column type drops the statistics of the column, and autovacuum does not collect them again.
ANALYZE
context.document_embeddings,
context.embedding_models,
context.embedding_queue_state,
context.target_embeddings,
ingest.imap_cursors,
ingest.sources,
mcp.blob_uploads,
mcp.user_identities,
mcp.user_invites,
vault.file_pages,
vault.files;
