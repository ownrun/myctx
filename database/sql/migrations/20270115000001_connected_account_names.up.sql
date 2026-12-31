-- One mailbox or server of a person is now called a connected account, and the kind of system a connector. Only names change.
ALTER DOMAIN context.plugin_name RENAME TO connected_account_name;
ALTER DOMAIN context.plugin_kind RENAME TO connector_kind;
ALTER DOMAIN context.connected_account_name RENAME CONSTRAINT plugin_name_check TO connected_account_name_check;
ALTER DOMAIN context.connector_kind RENAME CONSTRAINT plugin_kind_check TO connector_kind_check;

ALTER TABLE ingest.plugins RENAME TO connected_accounts;
ALTER TABLE ingest.connected_accounts RENAME CONSTRAINT plugins_config_check TO connected_accounts_config_check;
ALTER TABLE ingest.connected_accounts RENAME CONSTRAINT plugins_consecutive_errors_check TO connected_accounts_consecutive_errors_check;
ALTER TABLE ingest.connected_accounts RENAME CONSTRAINT plugins_last_sync_count_check TO connected_accounts_last_sync_count_check;
ALTER TABLE ingest.connected_accounts RENAME CONSTRAINT plugins_owner_user_id_fkey TO connected_accounts_owner_user_id_fkey;
ALTER TABLE ingest.connected_accounts RENAME CONSTRAINT plugins_pkey TO connected_accounts_pkey;
ALTER TABLE ingest.sync_places RENAME COLUMN plugin_id TO connected_account_id;
ALTER TABLE ingest.password_lists RENAME COLUMN plugin_id TO connected_account_id;
ALTER TABLE ingest.password_sign_ins RENAME COLUMN plugin_id TO connected_account_id;
ALTER TABLE ingest.email_triage RENAME COLUMN plugin_id TO connected_account_id;
ALTER TABLE ingest.audit_log RENAME COLUMN plugin_id TO connected_account_id;
ALTER TABLE ingest.sync_places RENAME CONSTRAINT sync_places_plugin_id_fkey TO sync_places_connected_account_id_fkey;
ALTER TABLE ingest.password_lists RENAME CONSTRAINT password_lists_plugin_id_fkey TO password_lists_connected_account_id_fkey;
ALTER TABLE ingest.password_sign_ins RENAME CONSTRAINT password_sign_ins_plugin_id_fkey TO password_sign_ins_connected_account_id_fkey;
ALTER TABLE ingest.email_triage RENAME CONSTRAINT email_triage_plugin_id_fkey TO email_triage_connected_account_id_fkey;
ALTER INDEX ingest.idx_ingest_plugins_due RENAME TO idx_ingest_connected_accounts_due;
ALTER INDEX ingest.uq_ingest_plugins_owner_name RENAME TO uq_ingest_connected_accounts_owner_name;
ALTER INDEX ingest.idx_ingest_email_triage_owner_plugin RENAME TO idx_ingest_email_triage_owner_connected_account;
ALTER INDEX ingest.idx_ingest_audit_log_plugin RENAME TO idx_ingest_audit_log_connected_account;

-- What an assistant filled in for a connected account that exists.
UPDATE mcp.setup_drafts
SET payload = payload - 'plugin_id' || jsonb_build_object('connected_account_id', payload -> 'plugin_id')
WHERE payload ? 'plugin_id';
-- Secrets that an assistant asked for.
UPDATE context.action_requests
SET action = action - 'plugin_id' || jsonb_build_object('connected_account_id', action -> 'plugin_id')
WHERE action ? 'plugin_id';

COMMENT ON TABLE mcp.auth_audit_log IS
'Append-only always-on security lifecycle audit log (independent of [connectors].enabled). myctx_mcp holds SELECT and INSERT only.';
COMMENT ON TABLE ingest.sync_places IS
'How far the sync came in each part of a connected account, such as a folder. Only the crate of its system reads the place.';
COMMENT ON TABLE ingest.email_triage IS
'Per-user hash-only triage state (dismissed/skipped feed items). Stores only connected-account-bound email:<connected_account32>:<hash24> or paperless:<connected_account32>:<doc_id> keys (zero subject, sender, title, or body). Row rules limit access to the owner.';
COMMENT ON TABLE ingest.audit_log IS
'Append-only audit log for connected account authentication, connected account mutations, and sync runs with non-secret key/session attribution. The server can only add entries; never logs passwords, cookies, or ciphertext.';
