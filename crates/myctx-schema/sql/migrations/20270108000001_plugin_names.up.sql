-- What people connect is now called a plugin, and no longer a source. Only names change.
ALTER DOMAIN context.source_name RENAME TO plugin_name;
ALTER DOMAIN context.source_kind RENAME TO plugin_kind;
ALTER DOMAIN context.plugin_name RENAME CONSTRAINT source_name_check TO plugin_name_check;
ALTER DOMAIN context.plugin_kind RENAME CONSTRAINT source_kind_check TO plugin_kind_check;

ALTER TABLE ingest.sources RENAME TO plugins;
ALTER TABLE ingest.plugins RENAME CONSTRAINT sources_config_check TO plugins_config_check;
ALTER TABLE ingest.plugins RENAME CONSTRAINT sources_consecutive_errors_check TO plugins_consecutive_errors_check;
ALTER TABLE ingest.plugins RENAME CONSTRAINT sources_last_sync_count_check TO plugins_last_sync_count_check;
ALTER TABLE ingest.plugins RENAME CONSTRAINT sources_owner_user_id_fkey TO plugins_owner_user_id_fkey;
ALTER TABLE ingest.plugins RENAME CONSTRAINT sources_pkey TO plugins_pkey;
ALTER TABLE ingest.sync_places RENAME COLUMN source_id TO plugin_id;
ALTER TABLE ingest.email_triage RENAME COLUMN source_id TO plugin_id;
ALTER TABLE ingest.audit_log RENAME COLUMN source_id TO plugin_id;
ALTER TABLE ingest.sync_places RENAME CONSTRAINT sync_places_source_id_fkey TO sync_places_plugin_id_fkey;
ALTER TABLE ingest.email_triage RENAME CONSTRAINT email_triage_source_id_fkey TO email_triage_plugin_id_fkey;
ALTER INDEX ingest.idx_ingest_sources_due RENAME TO idx_ingest_plugins_due;
ALTER INDEX ingest.uq_ingest_sources_owner_name RENAME TO uq_ingest_plugins_owner_name;
ALTER INDEX ingest.idx_ingest_email_triage_owner_source RENAME TO idx_ingest_email_triage_owner_plugin;
ALTER INDEX ingest.idx_ingest_audit_log_source RENAME TO idx_ingest_audit_log_plugin;

-- What an assistant filled in for a plugin that exists.
UPDATE mcp.setup_drafts
SET payload = payload - 'source_id' || jsonb_build_object('plugin_id', payload -> 'source_id')
WHERE payload ? 'source_id';

COMMENT ON TABLE mcp.auth_audit_log IS
'Append-only always-on security lifecycle audit log (independent of [plugins].enabled). myctx_mcp holds SELECT and INSERT only.';
COMMENT ON COLUMN context.records.external_key IS
'Import key: which mail or scan this document came from. Keys chosen by people are in context.record_keys.';
COMMENT ON TABLE ingest.plugins IS
'Mailboxes and Paperless servers of a person. Row rules limit access to the owner.';
COMMENT ON TABLE ingest.sync_places IS
'How far the sync came in each part of a plugin, such as a folder. Only the crate of its system reads the place.';
COMMENT ON TABLE ingest.email_triage IS
'Per-user hash-only triage state (dismissed/skipped feed items). Stores only plugin-bound email:<plugin32>:<hash24> or paperless:<plugin32>:<doc_id> keys (zero subject, sender, title, or body). Row rules limit access to the owner.';
COMMENT ON TABLE ingest.audit_log IS
'Append-only audit log for /plugins authentication, plugin mutations, and sync runs with non-secret key/session attribution. The server can only add entries; never logs passwords, cookies, or ciphertext.';
