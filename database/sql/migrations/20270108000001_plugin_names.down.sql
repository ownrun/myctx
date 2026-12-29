-- The names from before.
ALTER DOMAIN context.plugin_name RENAME TO source_name;
ALTER DOMAIN context.plugin_kind RENAME TO source_kind;
ALTER DOMAIN context.source_name RENAME CONSTRAINT plugin_name_check TO source_name_check;
ALTER DOMAIN context.source_kind RENAME CONSTRAINT plugin_kind_check TO source_kind_check;

ALTER TABLE ingest.plugins RENAME TO sources;
ALTER TABLE ingest.sources RENAME CONSTRAINT plugins_config_check TO sources_config_check;
ALTER TABLE ingest.sources RENAME CONSTRAINT plugins_consecutive_errors_check TO sources_consecutive_errors_check;
ALTER TABLE ingest.sources RENAME CONSTRAINT plugins_last_sync_count_check TO sources_last_sync_count_check;
ALTER TABLE ingest.sources RENAME CONSTRAINT plugins_owner_user_id_fkey TO sources_owner_user_id_fkey;
ALTER TABLE ingest.sources RENAME CONSTRAINT plugins_pkey TO sources_pkey;
ALTER TABLE ingest.sync_places RENAME COLUMN plugin_id TO source_id;
ALTER TABLE ingest.email_triage RENAME COLUMN plugin_id TO source_id;
ALTER TABLE ingest.audit_log RENAME COLUMN plugin_id TO source_id;
ALTER TABLE ingest.sync_places RENAME CONSTRAINT sync_places_plugin_id_fkey TO sync_places_source_id_fkey;
ALTER TABLE ingest.email_triage RENAME CONSTRAINT email_triage_plugin_id_fkey TO email_triage_source_id_fkey;
ALTER INDEX ingest.idx_ingest_plugins_due RENAME TO idx_ingest_sources_due;
ALTER INDEX ingest.uq_ingest_plugins_owner_name RENAME TO uq_ingest_sources_owner_name;
ALTER INDEX ingest.idx_ingest_email_triage_owner_plugin RENAME TO idx_ingest_email_triage_owner_source;
ALTER INDEX ingest.idx_ingest_audit_log_plugin RENAME TO idx_ingest_audit_log_source;

UPDATE mcp.setup_drafts
SET payload = payload - 'plugin_id' || jsonb_build_object('source_id', payload -> 'plugin_id')
WHERE payload ? 'plugin_id';

COMMENT ON TABLE mcp.auth_audit_log IS
'Append-only always-on security lifecycle audit log (independent of [sources].enabled). myctx_mcp holds SELECT and INSERT only.';
COMMENT ON COLUMN context.records.external_key IS
'Import key: which source record this document came from. Keys chosen by people are in context.record_keys.';
COMMENT ON TABLE ingest.sources IS
'Mailboxes and Paperless servers of a person. Row rules limit access to the owner.';
COMMENT ON TABLE ingest.sync_places IS
'How far the sync came in each part of a source, such as a folder. Only the connector of the source reads the place.';
COMMENT ON TABLE ingest.email_triage IS
'Per-user hash-only triage state (dismissed/skipped feed items). Stores only source-bound email:<source32>:<hash24> or paperless:<source32>:<doc_id> keys (zero subject, sender, title, or body). Row rules limit access to the owner.';
COMMENT ON TABLE ingest.audit_log IS
'Append-only audit log for /sources authentication, source mutations, and sync runs with non-secret key/session attribution. The server can only add entries; never logs passwords, cookies, or ciphertext.';
