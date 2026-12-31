-- The columns take any text or number again and check it themselves.
ALTER TABLE ingest.imap_cursors
ALTER COLUMN last_uid TYPE bigint USING coalesce(last_uid, 0),
ALTER COLUMN last_uid SET NOT NULL,
ALTER COLUMN uidvalidity TYPE bigint USING coalesce(uidvalidity, 0),
ALTER COLUMN uidvalidity SET NOT NULL,
ADD CONSTRAINT imap_cursors_last_uid_check CHECK (last_uid >= 0),
ADD CONSTRAINT imap_cursors_uidvalidity_check CHECK (uidvalidity >= 0);

ALTER TABLE context.embedding_models
ALTER COLUMN name TYPE text,
ALTER COLUMN state TYPE text,
ADD CONSTRAINT embedding_models_name_check CHECK (name ~ '^[a-z][a-z0-9_]{0,62}$'),
ADD CONSTRAINT embedding_models_state_check CHECK (state IN ('indexing', 'active', 'standby', 'retired'));
ALTER TABLE context.embedding_queue_state
ALTER COLUMN profile TYPE text;
ALTER TABLE context.embedding_work
ALTER COLUMN profile TYPE text;
ALTER TABLE context.quota_objects
ALTER COLUMN kind TYPE text;
ALTER TABLE context.quota_usage
ALTER COLUMN resource TYPE text,
ADD CONSTRAINT quota_usage_resource_check CHECK (
  resource IN ('documents', 'content_bytes', 'file_bytes', 'embedding_bytes')
);
ALTER TABLE ingest.audit_log
ALTER COLUMN action TYPE text,
ADD CONSTRAINT audit_log_action_check CHECK (btrim(action) <> ''),
ADD CONSTRAINT chk_ingest_audit_log_non_empty CHECK (length(btrim(action)) > 0 AND length(btrim(actor)) > 0);
ALTER TABLE mcp.auth_audit_log
ALTER COLUMN action TYPE text,
ADD CONSTRAINT auth_audit_log_action_check CHECK (btrim(action) <> '' AND char_length(action) <= 64);
ALTER TABLE mcp.blob_uploads
ALTER COLUMN description TYPE text,
ALTER COLUMN reason TYPE text,
ALTER COLUMN reason SET DEFAULT '';
ALTER TABLE mcp.file_links
ALTER COLUMN kind TYPE text,
ALTER COLUMN outcome TYPE text,
ADD CONSTRAINT file_links_kind_check CHECK (kind IN ('download', 'secret', 'upload')),
ADD CONSTRAINT file_links_outcome_check CHECK (outcome IN ('published', 'multipart', 'exhausted'));
DROP DOMAIN context.imap_uid_validity;
DROP DOMAIN context.imap_uid;
DROP DOMAIN context.upload_outcome;
DROP DOMAIN context.file_link_kind;
DROP DOMAIN context.quota_resource;
DROP DOMAIN context.embedding_model_state;
DROP DOMAIN context.audit_action;
DROP DOMAIN context.embedding_profile;

-- A new column type drops the statistics of the column, and autovacuum does not collect them again.
ANALYZE
context.embedding_models,
context.embedding_queue_state,
context.embedding_work,
context.quota_objects,
context.quota_usage,
ingest.audit_log,
ingest.imap_cursors,
mcp.auth_audit_log,
mcp.blob_uploads,
mcp.file_links;
