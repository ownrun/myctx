-- The names from before.
ALTER DOMAIN context.connected_account_name RENAME TO plugin_name;
ALTER DOMAIN context.connector_kind RENAME TO plugin_kind;
ALTER DOMAIN context.plugin_name RENAME CONSTRAINT connected_account_name_check TO plugin_name_check;
ALTER DOMAIN context.plugin_kind RENAME CONSTRAINT connector_kind_check TO plugin_kind_check;

ALTER TABLE ingest.connected_accounts RENAME TO plugins;
ALTER TABLE ingest.plugins RENAME CONSTRAINT connected_accounts_config_check TO plugins_config_check;
ALTER TABLE ingest.plugins
RENAME CONSTRAINT connected_accounts_consecutive_errors_check TO plugins_consecutive_errors_check;
ALTER TABLE ingest.plugins RENAME CONSTRAINT connected_accounts_last_sync_count_check TO plugins_last_sync_count_check;
ALTER TABLE ingest.plugins RENAME CONSTRAINT connected_accounts_owner_user_id_fkey TO plugins_owner_user_id_fkey;
ALTER TABLE ingest.plugins RENAME CONSTRAINT connected_accounts_pkey TO plugins_pkey;
ALTER TABLE ingest.sync_places RENAME COLUMN connected_account_id TO plugin_id;
ALTER TABLE ingest.password_lists RENAME COLUMN connected_account_id TO plugin_id;
ALTER TABLE ingest.password_sign_ins RENAME COLUMN connected_account_id TO plugin_id;
ALTER TABLE ingest.email_triage RENAME COLUMN connected_account_id TO plugin_id;
ALTER TABLE ingest.audit_log RENAME COLUMN connected_account_id TO plugin_id;
ALTER TABLE ingest.sync_places RENAME CONSTRAINT sync_places_connected_account_id_fkey TO sync_places_plugin_id_fkey;
ALTER TABLE ingest.password_lists
RENAME CONSTRAINT password_lists_connected_account_id_fkey TO password_lists_plugin_id_fkey;
ALTER TABLE ingest.password_sign_ins
RENAME CONSTRAINT password_sign_ins_connected_account_id_fkey TO password_sign_ins_plugin_id_fkey;
ALTER TABLE ingest.email_triage RENAME CONSTRAINT email_triage_connected_account_id_fkey TO email_triage_plugin_id_fkey;
ALTER INDEX ingest.idx_ingest_connected_accounts_due RENAME TO idx_ingest_plugins_due;
ALTER INDEX ingest.uq_ingest_connected_accounts_owner_name RENAME TO uq_ingest_plugins_owner_name;
ALTER INDEX ingest.idx_ingest_email_triage_owner_connected_account RENAME TO idx_ingest_email_triage_owner_plugin;
ALTER INDEX ingest.idx_ingest_audit_log_connected_account RENAME TO idx_ingest_audit_log_plugin;

UPDATE mcp.setup_drafts
SET payload = payload - 'connected_account_id' || jsonb_build_object('plugin_id', payload -> 'connected_account_id')
WHERE payload ? 'connected_account_id';
UPDATE context.action_requests
SET action = action - 'connected_account_id' || jsonb_build_object('plugin_id', action -> 'connected_account_id')
WHERE action ? 'connected_account_id';

COMMENT ON TABLE mcp.auth_audit_log IS
'Append-only always-on security lifecycle audit log (independent of [plugins].enabled). myctx_mcp holds SELECT and INSERT only.';
COMMENT ON TABLE ingest.sync_places IS
'How far the sync came in each part of a plugin, such as a folder. Only the crate of its system reads the place.';
COMMENT ON TABLE ingest.email_triage IS
'Per-user hash-only triage state (dismissed/skipped feed items). Stores only plugin-bound email:<plugin32>:<hash24> or paperless:<plugin32>:<doc_id> keys (zero subject, sender, title, or body). Row rules limit access to the owner.';
COMMENT ON TABLE ingest.audit_log IS
'Append-only audit log for /plugins authentication, plugin mutations, and sync runs with non-secret key/session attribution. The server can only add entries; never logs passwords, cookies, or ciphertext.';
