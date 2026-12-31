-- Give more columns types that hold their rules. A value that breaks a rule stops the upgrade.
CREATE DOMAIN context.embedding_profile AS text CHECK (value ~ '^[a-z][a-z0-9_]{0,62}$');
-- What a log records. The logs keep names that the server no longer writes.
CREATE DOMAIN context.audit_action AS text CHECK (value ~ '^[a-z][a-z_.]{0,63}$');

CREATE DOMAIN context.embedding_model_state AS text CHECK (value IN ('indexing', 'active', 'standby', 'retired'));
CREATE DOMAIN context.quota_resource AS text CHECK (
  value IN ('documents', 'content_bytes', 'file_bytes', 'embedding_bytes')
);
CREATE DOMAIN context.file_link_kind AS text CHECK (value IN ('download', 'secret', 'upload'));
CREATE DOMAIN context.upload_outcome AS text CHECK (value IN ('published', 'multipart', 'exhausted'));

-- Numbers.
CREATE DOMAIN context.imap_uid AS bigint CHECK (value BETWEEN 1 AND 4294967295);
CREATE DOMAIN context.imap_uid_validity AS bigint CHECK (value BETWEEN 1 AND 4294967295);

-- A mailbox folder without a position now has no value. It had zeros.
ALTER TABLE ingest.imap_cursors
DROP CONSTRAINT imap_cursors_last_uid_check,
DROP CONSTRAINT imap_cursors_uidvalidity_check,
ALTER COLUMN last_uid DROP NOT NULL,
ALTER COLUMN last_uid TYPE context.imap_uid USING nullif(last_uid, 0),
ALTER COLUMN uidvalidity DROP NOT NULL,
ALTER COLUMN uidvalidity TYPE context.imap_uid_validity USING nullif(uidvalidity, 0);

ALTER TABLE context.embedding_models
DROP CONSTRAINT embedding_models_name_check,
DROP CONSTRAINT embedding_models_state_check,
ALTER COLUMN name TYPE context.embedding_profile,
ALTER COLUMN state TYPE context.embedding_model_state;
ALTER TABLE context.embedding_queue_state
ALTER COLUMN profile TYPE context.embedding_profile;
ALTER TABLE context.embedding_work
ALTER COLUMN profile TYPE context.embedding_profile;
ALTER TABLE context.quota_objects
ALTER COLUMN kind TYPE context.quota_resource;
ALTER TABLE context.quota_usage
DROP CONSTRAINT quota_usage_resource_check,
ALTER COLUMN resource TYPE context.quota_resource;
ALTER TABLE ingest.audit_log
DROP CONSTRAINT audit_log_action_check,
DROP CONSTRAINT chk_ingest_audit_log_non_empty,
ALTER COLUMN action TYPE context.audit_action;
ALTER TABLE mcp.auth_audit_log
DROP CONSTRAINT auth_audit_log_action_check,
ALTER COLUMN action TYPE context.audit_action;
ALTER TABLE mcp.blob_uploads
ALTER COLUMN description TYPE context.short_description,
ALTER COLUMN reason DROP DEFAULT,
ALTER COLUMN reason TYPE context.audit_reason;
ALTER TABLE mcp.file_links
DROP CONSTRAINT file_links_kind_check,
DROP CONSTRAINT file_links_outcome_check,
ALTER COLUMN kind TYPE context.file_link_kind,
ALTER COLUMN outcome TYPE context.upload_outcome;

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
