-- The columns take any text or number again and check it themselves.
ALTER TABLE ingest.email_triage
ADD COLUMN status text DEFAULT 'dismissed' NOT NULL CONSTRAINT email_triage_status_check CHECK (status = 'dismissed');
ALTER TABLE mcp.blob_uploads
DROP CONSTRAINT blob_uploads_check,
ALTER COLUMN declared_mime_type TYPE text,
ALTER COLUMN resolved_mime_type TYPE text,
ADD COLUMN upload_mode text DEFAULT 'proxied' NOT NULL
CONSTRAINT blob_uploads_upload_mode_check CHECK (upload_mode = 'proxied'),
ADD COLUMN encryption_mode text DEFAULT 'encrypted' NOT NULL
CONSTRAINT blob_uploads_encryption_mode_check CHECK (encryption_mode = 'encrypted'),
ADD COLUMN format_version smallint DEFAULT 2 NOT NULL
CONSTRAINT blob_uploads_format_version_check CHECK (format_version = 2),
ADD COLUMN chunk_size_bytes integer DEFAULT 1048576 NOT NULL
CONSTRAINT blob_uploads_chunk_size_bytes_check CHECK (chunk_size_bytes = 1048576);
ALTER TABLE mcp.blob_uploads
ALTER COLUMN upload_mode DROP DEFAULT,
ALTER COLUMN encryption_mode DROP DEFAULT,
ADD CONSTRAINT blob_uploads_check CHECK (part_size_bytes = (chunks_per_part::bigint * chunk_size_bytes::bigint));

ALTER TABLE context.embedding_queue_state
ALTER COLUMN model TYPE text;
ALTER TABLE context.target_embeddings
ALTER COLUMN model TYPE text,
ADD CONSTRAINT document_embeddings_model_check CHECK (length(model) >= 1 AND length(model) <= 128);
ALTER TABLE context.document_embeddings
ALTER COLUMN model TYPE text,
ADD CONSTRAINT document_embeddings_model_check CHECK (length(model) >= 1 AND length(model) <= 128);
ALTER TABLE context.embedding_models
ALTER COLUMN model TYPE text,
ADD CONSTRAINT embedding_models_model_check CHECK (length(model) >= 1 AND length(model) <= 128);

ALTER TABLE vault.file_pages
ALTER COLUMN page_no TYPE integer,
ADD CONSTRAINT file_pages_page_no_check CHECK (page_no >= 1 AND page_no <= 100);
ALTER TABLE vault.files
ALTER COLUMN mime_type TYPE text,
ADD CONSTRAINT files_mime_type_check CHECK (mime_type ~ '^[a-z0-9][a-z0-9.+_-]*/[a-z0-9][a-z0-9.+_-]*$');

ALTER TABLE ingest.sources
ALTER COLUMN key_version TYPE smallint,
ADD CONSTRAINT chk_ingest_sources_key_version CHECK (key_version IN (1, 2)),
ADD CONSTRAINT sources_key_version_check CHECK (key_version >= 1);
ALTER TABLE ingest.imap_cursors
ALTER COLUMN folder TYPE text,
ADD CONSTRAINT imap_cursors_folder_check CHECK (
  folder <> '' AND folder = btrim(folder) AND char_length(folder) <= 200 AND folder !~ '[[:cntrl:]]'
);
ALTER TABLE mcp.user_invites
ALTER COLUMN expected_email TYPE text;
ALTER TABLE mcp.user_identities
ALTER COLUMN email TYPE text USING coalesce(email, ''),
ALTER COLUMN email SET DEFAULT '',
ALTER COLUMN email SET NOT NULL,
ADD CONSTRAINT user_identities_email_check CHECK (char_length(email) <= 320);

DROP DOMAIN context.page_number;
DROP DOMAIN context.credential_key_version;
DROP DOMAIN context.mime_type;
DROP DOMAIN context.oidc_email;
DROP DOMAIN context.imap_folder;
DROP DOMAIN context.embedding_model_key;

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
