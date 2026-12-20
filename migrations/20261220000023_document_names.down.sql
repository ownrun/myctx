-- Rename in place so foreign keys, grants, and stored identifiers survive.
SET LOCAL search_path = pg_catalog, public;
ALTER TABLE vault.agent_documents RENAME TO agent_items;
ALTER TABLE context.documents RENAME TO items;
ALTER VIEW context.document_versions RENAME TO item_versions;
ALTER TABLE context.document_members RENAME TO item_members;
ALTER TABLE context.document_links RENAME TO item_links;
ALTER TABLE context.document_embeddings RENAME TO item_embeddings;
ALTER TABLE context.document_circles RENAME TO item_circles;
ALTER VIEW context.active_documents RENAME TO active_items;

ALTER FUNCTION context.vault_parent_document_meta(uuid,boolean) RENAME TO vault_parent_item_meta;
ALTER FUNCTION context.trg_documents_source_key_guard() RENAME TO trg_items_source_key_guard;
ALTER FUNCTION context.trg_documents_search_vocab() RENAME TO trg_items_search_vocab;
ALTER FUNCTION context.trg_documents_before_write() RENAME TO trg_items_before_write;
ALTER FUNCTION context.trg_documents_after_space_change() RENAME TO trg_items_after_space_change;
ALTER FUNCTION context.trg_documents_after_insert_acl() RENAME TO trg_items_after_insert_acl;
ALTER FUNCTION context.trg_document_members_before_write() RENAME TO trg_item_members_before_write;
ALTER FUNCTION context.trg_document_links_before_write() RENAME TO trg_item_links_before_write;
ALTER FUNCTION context.trg_document_circles_before_write() RENAME TO trg_item_circles_before_write;
ALTER FUNCTION context.trg_document_circles_after_insert_co_own() RENAME TO trg_item_circles_after_insert_co_own;
ALTER FUNCTION context.trg_document_circles_after_delete_space_sync() RENAME TO trg_item_circles_after_delete_space_sync;
ALTER FUNCTION context.trg_audit_documents() RENAME TO trg_audit_items;
ALTER FUNCTION context.trg_audit_document_links() RENAME TO trg_audit_item_links;
ALTER FUNCTION context.my_document_from_version(uuid) RENAME TO my_item_from_version;
ALTER FUNCTION context.my_document_added_at(uuid) RENAME TO my_item_added_at;
ALTER FUNCTION context.my_document_access_name(uuid) RENAME TO my_item_access_name;
ALTER FUNCTION context.my_document_access(uuid) RENAME TO my_item_access;
ALTER FUNCTION context.document_has_secret(uuid) RENAME TO item_has_secret;
ALTER FUNCTION context.document_current_space(uuid) RENAME TO item_current_space;
ALTER FUNCTION context.clear_document_embeddings() RENAME TO clear_item_embeddings;
ALTER FUNCTION vault.agent_lost_document(uuid,text,uuid) RENAME TO agent_lost_item;
ALTER FUNCTION context.agent_allows_document(uuid,text,uuid) RENAME TO agent_allows_item;
ALTER FUNCTION context._document_from_version_for_user(uuid,uuid) RENAME TO _item_from_version_for_user;
ALTER FUNCTION context._document_added_at_for_user(uuid,uuid) RENAME TO _item_added_at_for_user;
ALTER FUNCTION context._document_access_for_user(uuid,uuid) RENAME TO _item_access_for_user;
ALTER FUNCTION context._account_document_access(uuid,uuid) RENAME TO _account_item_access;

ALTER POLICY rls_documents_update ON context.items RENAME TO rls_items_update;
ALTER POLICY rls_documents_select ON context.items RENAME TO rls_items_select;
ALTER POLICY rls_documents_scope_update ON context.items RENAME TO rls_items_scope_update;
ALTER POLICY rls_documents_scope_select ON context.items RENAME TO rls_items_scope_select;
ALTER POLICY rls_documents_scope_insert ON context.items RENAME TO rls_items_scope_insert;
ALTER POLICY rls_documents_insert ON context.items RENAME TO rls_items_insert;
ALTER POLICY rls_document_members_update ON context.item_members RENAME TO rls_item_members_update;
ALTER POLICY rls_document_members_select ON context.item_members RENAME TO rls_item_members_select;
ALTER POLICY rls_document_members_scope_update ON context.item_members RENAME TO rls_item_members_scope_update;
ALTER POLICY rls_document_members_scope_select ON context.item_members RENAME TO rls_item_members_scope_select;
ALTER POLICY rls_document_members_scope_insert ON context.item_members RENAME TO rls_item_members_scope_insert;
ALTER POLICY rls_document_members_scope_delete ON context.item_members RENAME TO rls_item_members_scope_delete;
ALTER POLICY rls_document_members_insert ON context.item_members RENAME TO rls_item_members_insert;
ALTER POLICY rls_document_members_delete ON context.item_members RENAME TO rls_item_members_delete;
ALTER POLICY rls_document_links_update ON context.item_links RENAME TO rls_item_links_update;
ALTER POLICY rls_document_links_select ON context.item_links RENAME TO rls_item_links_select;
ALTER POLICY rls_document_links_scope_update ON context.item_links RENAME TO rls_item_links_scope_update;
ALTER POLICY rls_document_links_scope_select ON context.item_links RENAME TO rls_item_links_scope_select;
ALTER POLICY rls_document_links_scope_insert ON context.item_links RENAME TO rls_item_links_scope_insert;
ALTER POLICY rls_document_links_scope_delete ON context.item_links RENAME TO rls_item_links_scope_delete;
ALTER POLICY rls_document_links_insert ON context.item_links RENAME TO rls_item_links_insert;
ALTER POLICY rls_document_links_delete ON context.item_links RENAME TO rls_item_links_delete;
ALTER POLICY rls_document_circles_update ON context.item_circles RENAME TO rls_item_circles_update;
ALTER POLICY rls_document_circles_select ON context.item_circles RENAME TO rls_item_circles_select;
ALTER POLICY rls_document_circles_scope_update ON context.item_circles RENAME TO rls_item_circles_scope_update;
ALTER POLICY rls_document_circles_scope_select ON context.item_circles RENAME TO rls_item_circles_scope_select;
ALTER POLICY rls_document_circles_scope_insert ON context.item_circles RENAME TO rls_item_circles_scope_insert;
ALTER POLICY rls_document_circles_scope_delete ON context.item_circles RENAME TO rls_item_circles_scope_delete;
ALTER POLICY rls_document_circles_insert ON context.item_circles RENAME TO rls_item_circles_insert;
ALTER POLICY rls_document_circles_delete ON context.item_circles RENAME TO rls_item_circles_delete;
ALTER TRIGGER trg_documents_source_key_guard ON context.items RENAME TO trg_items_source_key_guard;
ALTER TRIGGER trg_documents_search_vocab_update ON context.items RENAME TO trg_items_search_vocab_update;
ALTER TRIGGER trg_documents_search_vocab_insert ON context.items RENAME TO trg_items_search_vocab_insert;
ALTER TRIGGER trg_documents_guard_vault_space_move ON context.items RENAME TO trg_items_guard_vault_space_move;
ALTER TRIGGER trg_documents_guard_sharing_space_move ON context.items RENAME TO trg_items_guard_sharing_space_move;
ALTER TRIGGER trg_documents_before_write ON context.items RENAME TO trg_items_before_write;
ALTER TRIGGER trg_documents_after_space_change ON context.items RENAME TO trg_items_after_space_change;
ALTER TRIGGER trg_documents_after_insert_acl ON context.items RENAME TO trg_items_after_insert_acl;
ALTER TRIGGER trg_document_members_before_write ON context.item_members RENAME TO trg_item_members_before_write;
ALTER TRIGGER trg_document_links_before_write ON context.item_links RENAME TO trg_item_links_before_write;
ALTER TRIGGER trg_document_circles_before_write ON context.item_circles RENAME TO trg_item_circles_before_write;
ALTER TRIGGER trg_document_circles_after_insert_co_own ON context.item_circles RENAME TO trg_item_circles_after_insert_co_own;
ALTER TRIGGER trg_document_circles_after_delete_space_sync ON context.item_circles RENAME TO trg_item_circles_after_delete_space_sync;
ALTER TRIGGER trg_audit_documents ON context.items RENAME TO trg_audit_items;
ALTER TRIGGER trg_audit_document_members ON context.item_members RENAME TO trg_audit_item_members;
ALTER TRIGGER trg_audit_document_links ON context.item_links RENAME TO trg_audit_item_links;
ALTER TRIGGER trg_audit_document_circles ON context.item_circles RENAME TO trg_audit_item_circles;
ALTER TRIGGER clear_document_targets ON context.items RENAME TO clear_item_targets;
ALTER TRIGGER clear_document_embeddings ON context.items RENAME TO clear_item_embeddings;

ALTER INDEX vault.uq_vault_files_document_uri RENAME TO uq_vault_files_item_uri;
ALTER INDEX vault.secret_files_document RENAME TO secret_files_item;
ALTER INDEX vault.secret_approvals_document RENAME TO secret_approvals_item;
ALTER INDEX vault.idx_vault_secret_versions_document_ver RENAME TO idx_vault_secret_versions_item_ver;
ALTER INDEX vault.idx_vault_files_document RENAME TO idx_vault_files_item;
ALTER INDEX context.idx_documents_tags RENAME TO idx_items_tags;
ALTER INDEX context.idx_documents_search_tsv RENAME TO idx_items_search_tsv;
ALTER INDEX context.idx_documents_search_trgm RENAME TO idx_items_search_trgm;
ALTER INDEX context.idx_documents_external_key RENAME TO idx_items_external_key;
ALTER INDEX context.idx_documents_ends_on RENAME TO idx_items_ends_on;
ALTER INDEX context.idx_documents_active RENAME TO idx_items_active;
ALTER INDEX context.idx_document_members_user_id RENAME TO idx_item_members_user_id;
ALTER INDEX context.idx_document_links_to_id RENAME TO idx_item_links_to_id;
ALTER INDEX context.idx_document_circles_circle RENAME TO idx_item_circles_circle;
ALTER INDEX context.idx_audit_log_document_time RENAME TO idx_audit_log_item_time;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT target_embeddings_document_source_key TO target_embeddings_item_id_model_file_id_label_extractor_pag_key;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT target_embeddings_document_id_fkey TO target_embeddings_item_id_fkey;
ALTER TABLE vault.secrets RENAME CONSTRAINT secrets_document_id_not_null TO secrets_item_id_not_null;
ALTER TABLE vault.secrets RENAME CONSTRAINT secrets_document_id_fkey TO secrets_item_id_fkey;
ALTER TABLE vault.secret_versions RENAME CONSTRAINT secret_versions_document_id_version_key TO secret_versions_item_id_version_key;
ALTER TABLE vault.secret_versions RENAME CONSTRAINT secret_versions_document_id_not_null TO secret_versions_item_id_not_null;
ALTER TABLE vault.secret_versions RENAME CONSTRAINT secret_versions_document_id_fkey TO secret_versions_item_id_fkey;
ALTER TABLE vault.secret_approvals RENAME CONSTRAINT secret_approvals_document_id_not_null TO secret_approvals_item_id_not_null;
ALTER TABLE vault.secret_approvals RENAME CONSTRAINT secret_approvals_document_id_fkey TO secret_approvals_item_id_fkey;
ALTER TABLE context.items RENAME CONSTRAINT documents_version_not_null TO items_version_not_null;
ALTER TABLE context.items RENAME CONSTRAINT documents_version_check TO items_version_check;
ALTER TABLE context.items RENAME CONSTRAINT documents_updated_by_not_null TO items_updated_by_not_null;
ALTER TABLE context.items RENAME CONSTRAINT documents_updated_at_not_null TO items_updated_at_not_null;
ALTER TABLE context.items RENAME CONSTRAINT documents_title_not_null TO items_title_not_null;
ALTER TABLE context.items RENAME CONSTRAINT documents_title_check TO items_title_check;
ALTER TABLE context.items RENAME CONSTRAINT documents_tags_not_null TO items_tags_not_null;
ALTER TABLE context.items RENAME CONSTRAINT documents_space_not_null TO items_space_not_null;
ALTER TABLE context.items RENAME CONSTRAINT documents_space_check TO items_space_check;
ALTER TABLE context.items RENAME CONSTRAINT documents_search_tsv_not_null TO items_search_tsv_not_null;
ALTER TABLE context.items RENAME CONSTRAINT documents_search_text_not_null TO items_search_text_not_null;
ALTER TABLE context.items RENAME CONSTRAINT documents_search_aliases_not_null TO items_search_aliases_not_null;
ALTER TABLE context.items RENAME CONSTRAINT documents_search_aliases_check TO items_search_aliases_check;
ALTER TABLE context.items RENAME CONSTRAINT documents_pkey TO items_pkey;
ALTER TABLE context.items RENAME CONSTRAINT documents_id_not_null TO items_id_not_null;
ALTER TABLE context.items RENAME CONSTRAINT documents_external_key_check TO items_external_key_check;
ALTER TABLE context.items RENAME CONSTRAINT documents_created_by_not_null TO items_created_by_not_null;
ALTER TABLE context.items RENAME CONSTRAINT documents_created_at_not_null TO items_created_at_not_null;
ALTER TABLE context.items RENAME CONSTRAINT documents_body_not_null TO items_body_not_null;
ALTER TABLE context.items RENAME CONSTRAINT documents_acl_ready_not_null TO items_acl_ready_not_null;
ALTER TABLE context.item_members RENAME CONSTRAINT document_members_user_id_not_null TO item_members_user_id_not_null;
ALTER TABLE context.item_members RENAME CONSTRAINT document_members_user_id_fkey TO item_members_user_id_fkey;
ALTER TABLE context.item_members RENAME CONSTRAINT document_members_role_not_null TO item_members_role_not_null;
ALTER TABLE context.item_members RENAME CONSTRAINT document_members_role_check TO item_members_role_check;
ALTER TABLE context.item_members RENAME CONSTRAINT document_members_pkey TO item_members_pkey;
ALTER TABLE context.item_members RENAME CONSTRAINT document_members_document_id_not_null TO item_members_item_id_not_null;
ALTER TABLE context.item_members RENAME CONSTRAINT document_members_document_id_fkey TO item_members_item_id_fkey;
ALTER TABLE context.item_members RENAME CONSTRAINT document_members_from_version_not_null TO item_members_from_version_not_null;
ALTER TABLE context.item_members RENAME CONSTRAINT document_members_from_version_check TO item_members_from_version_check;
ALTER TABLE context.item_members RENAME CONSTRAINT document_members_from_secret_version_not_null TO item_members_from_secret_version_not_null;
ALTER TABLE context.item_members RENAME CONSTRAINT document_members_from_secret_version_check TO item_members_from_secret_version_check;
ALTER TABLE context.item_members RENAME CONSTRAINT document_members_added_by_not_null TO item_members_added_by_not_null;
ALTER TABLE context.item_members RENAME CONSTRAINT document_members_added_at_not_null TO item_members_added_at_not_null;
ALTER TABLE context.item_links RENAME CONSTRAINT document_links_to_id_not_null TO item_links_to_id_not_null;
ALTER TABLE context.item_links RENAME CONSTRAINT document_links_to_id_fkey TO item_links_to_id_fkey;
ALTER TABLE context.item_links RENAME CONSTRAINT document_links_relation_not_null TO item_links_relation_not_null;
ALTER TABLE context.item_links RENAME CONSTRAINT document_links_relation_check TO item_links_relation_check;
ALTER TABLE context.item_links RENAME CONSTRAINT document_links_pkey TO item_links_pkey;
ALTER TABLE context.item_links RENAME CONSTRAINT document_links_note_not_null TO item_links_note_not_null;
ALTER TABLE context.item_links RENAME CONSTRAINT document_links_note_check TO item_links_note_check;
ALTER TABLE context.item_links RENAME CONSTRAINT document_links_from_id_not_null TO item_links_from_id_not_null;
ALTER TABLE context.item_links RENAME CONSTRAINT document_links_from_id_fkey TO item_links_from_id_fkey;
ALTER TABLE context.item_links RENAME CONSTRAINT document_links_created_by_not_null TO item_links_created_by_not_null;
ALTER TABLE context.item_links RENAME CONSTRAINT document_links_created_at_not_null TO item_links_created_at_not_null;
ALTER TABLE context.item_links RENAME CONSTRAINT document_links_check TO item_links_check;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT document_embeddings_start_char_not_null TO item_embeddings_start_char_not_null;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT document_embeddings_start_char_not_null TO item_embeddings_start_char_not_null;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT document_embeddings_start_char_check TO item_embeddings_start_char_check;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT document_embeddings_start_char_check TO item_embeddings_start_char_check;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT document_embeddings_pkey TO item_embeddings_pkey;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT document_embeddings_model_not_null TO item_embeddings_model_not_null;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT document_embeddings_model_not_null TO item_embeddings_model_not_null;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT document_embeddings_model_check TO item_embeddings_model_check;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT document_embeddings_model_check TO item_embeddings_model_check;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT document_embeddings_document_id_not_null TO item_embeddings_item_id_not_null;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT document_embeddings_document_id_not_null TO item_embeddings_item_id_not_null;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT document_embeddings_document_id_fkey TO item_embeddings_item_id_fkey;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT document_embeddings_end_char_not_null TO item_embeddings_end_char_not_null;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT document_embeddings_end_char_not_null TO item_embeddings_end_char_not_null;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT document_embeddings_embedding_not_null TO item_embeddings_embedding_not_null;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT document_embeddings_embedding_not_null TO item_embeddings_embedding_not_null;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT document_embeddings_embedding_check TO item_embeddings_embedding_check;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT document_embeddings_embedding_check TO item_embeddings_embedding_check;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT document_embeddings_chunk_no_not_null TO item_embeddings_chunk_no_not_null;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT document_embeddings_chunk_no_not_null TO item_embeddings_chunk_no_not_null;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT document_embeddings_chunk_no_check TO item_embeddings_chunk_no_check;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT document_embeddings_chunk_no_check TO item_embeddings_chunk_no_check;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT document_embeddings_check TO item_embeddings_check;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT document_embeddings_check TO item_embeddings_check;
ALTER TABLE context.item_circles RENAME CONSTRAINT document_circles_pkey TO item_circles_pkey;
ALTER TABLE context.item_circles RENAME CONSTRAINT document_circles_document_id_not_null TO item_circles_item_id_not_null;
ALTER TABLE context.item_circles RENAME CONSTRAINT document_circles_document_id_fkey TO item_circles_item_id_fkey;
ALTER TABLE context.item_circles RENAME CONSTRAINT document_circles_from_version_not_null TO item_circles_from_version_not_null;
ALTER TABLE context.item_circles RENAME CONSTRAINT document_circles_from_version_check TO item_circles_from_version_check;
ALTER TABLE context.item_circles RENAME CONSTRAINT document_circles_from_secret_version_not_null TO item_circles_from_secret_version_not_null;
ALTER TABLE context.item_circles RENAME CONSTRAINT document_circles_from_secret_version_check TO item_circles_from_secret_version_check;
ALTER TABLE context.item_circles RENAME CONSTRAINT document_circles_circle_not_null TO item_circles_circle_not_null;
ALTER TABLE context.item_circles RENAME CONSTRAINT document_circles_circle_fkey TO item_circles_circle_fkey;
ALTER TABLE context.item_circles RENAME CONSTRAINT document_circles_added_by_not_null TO item_circles_added_by_not_null;
ALTER TABLE context.item_circles RENAME CONSTRAINT document_circles_added_at_not_null TO item_circles_added_at_not_null;
ALTER TABLE context.item_circles RENAME CONSTRAINT document_circles_access_not_null TO item_circles_access_not_null;
ALTER TABLE context.item_circles RENAME CONSTRAINT document_circles_access_check TO item_circles_access_check;
ALTER TABLE vault.files RENAME CONSTRAINT files_document_id_not_null TO files_item_id_not_null;
ALTER TABLE vault.files RENAME CONSTRAINT files_document_id_fkey TO files_item_id_fkey;
ALTER TABLE mcp.blob_uploads RENAME CONSTRAINT blob_uploads_document_id_not_null TO blob_uploads_item_id_not_null;
ALTER TABLE context.audit_log RENAME CONSTRAINT audit_log_document_id_table_check TO audit_log_item_id_table_check;
ALTER TABLE vault.agent_items RENAME CONSTRAINT agent_documents_user_id_not_null TO agent_items_user_id_not_null;
ALTER TABLE vault.agent_items RENAME CONSTRAINT agent_documents_user_id_agent_id_fkey TO agent_items_user_id_agent_id_fkey;
ALTER TABLE vault.agent_items RENAME CONSTRAINT agent_documents_pkey TO agent_items_pkey;
ALTER TABLE vault.agent_items RENAME CONSTRAINT agent_documents_document_id_not_null TO agent_items_item_id_not_null;
ALTER TABLE vault.agent_items RENAME CONSTRAINT agent_documents_document_id_fkey TO agent_items_item_id_fkey;
ALTER TABLE vault.agent_items RENAME CONSTRAINT agent_documents_agent_id_not_null TO agent_items_agent_id_not_null;

ALTER TABLE vault.secrets RENAME COLUMN document_id TO item_id;
ALTER TABLE vault.secret_versions RENAME COLUMN document_id TO item_id;
ALTER TABLE vault.secret_approvals RENAME COLUMN document_id TO item_id;
ALTER TABLE vault.files RENAME COLUMN document_id TO item_id;
ALTER TABLE vault.agent_items RENAME COLUMN document_id TO item_id;
ALTER VIEW vault.active_files RENAME COLUMN document_id TO item_id;
ALTER TABLE mcp.blob_uploads RENAME COLUMN document_id TO item_id;
ALTER TABLE context.target_embeddings RENAME COLUMN document_id TO item_id;
ALTER VIEW context.recent_changes RENAME COLUMN document_title TO item_title;
ALTER VIEW context.recent_changes RENAME COLUMN document_version TO item_version;
ALTER VIEW context.recent_changes RENAME COLUMN document_id TO item_id;
ALTER VIEW context.item_versions RENAME COLUMN document_id TO item_id;
ALTER TABLE context.item_members RENAME COLUMN document_id TO item_id;
ALTER TABLE context.item_embeddings RENAME COLUMN document_id TO item_id;
ALTER TABLE context.item_circles RENAME COLUMN document_id TO item_id;
ALTER VIEW context.catalog RENAME COLUMN document_count TO item_count;
ALTER TABLE context.audit_log RENAME COLUMN document_version TO item_version;
ALTER TABLE context.audit_log RENAME COLUMN document_id TO item_id;

-- Load pg_trgm before restoring the search function's similarity threshold.
SELECT public.similarity('', '');

-- The audit discriminator, partial index and history view contain literal
-- table names. Leave the snapshots, actors, timestamps and event IDs alone.
DROP INDEX context.idx_audit_log_document_version;
ALTER TABLE context.audit_log DROP CONSTRAINT audit_log_table_name_check;
UPDATE context.audit_log SET table_name = replace(table_name, 'context.document','context.item')
WHERE table_name IN ('context.documents','context.document_members','context.document_circles','context.document_links');
ALTER TABLE context.audit_log ADD CONSTRAINT audit_log_table_name_check CHECK (table_name IN (
  'context.items','vault.secrets','vault.files','context.circles','context.circle_members',
  'context.item_members','context.item_circles','context.item_links',
  'context.users','mcp.user_invites','mcp.user_identities'
));
CREATE INDEX idx_audit_log_item_version ON context.audit_log (item_id, item_version DESC)
  WHERE table_name = 'context.items' AND item_version IS NOT NULL;

-- PostgreSQL tracks relation and column references, but function bodies
-- are stored as text. Limit the rewrite to these application signatures.
-- Recreate only functions whose named inputs or outputs change. PostgreSQL
-- rejects CREATE OR REPLACE for those. Keep dependent policies in place,
-- temporarily denying access inside this transaction while rebinding them.
DO $rename$
DECLARE
  functions regprocedure[] := ARRAY[
    'context._account_item_access(uuid,uuid)'::regprocedure,
    'context._item_access_for_user(uuid,uuid)'::regprocedure,
    'context._item_added_at_for_user(uuid,uuid)'::regprocedure,
    'context._item_from_version_for_user(uuid,uuid)'::regprocedure,
    'context._secret_from_version_for_user(uuid,uuid)'::regprocedure,
    'context.agent_allows_item(uuid,text,uuid)'::regprocedure,
    'context.clear_item_embeddings()'::regprocedure,
    'context.clear_target_embeddings()'::regprocedure,
    'context.grant_roles_before_approvals()'::regprocedure,
    'context.grant_roles_before_secret_files()'::regprocedure,
    'context.item_current_space(uuid)'::regprocedure,
    'context.item_has_secret(uuid)'::regprocedure,
    'context.my_circles()'::regprocedure,
    'context.my_item_access_name(uuid)'::regprocedure,
    'context.my_item_access(uuid)'::regprocedure,
    'context.my_item_added_at(uuid)'::regprocedure,
    'context.my_item_from_version(uuid)'::regprocedure,
    'context.my_search_expansions(text)'::regprocedure,
    'context.my_secret_from_version(uuid)'::regprocedure,
    'context.protected_page_matches(text,integer)'::regprocedure,
    'context.reserve_embedding_bytes(bigint,uuid)'::regprocedure,
    'context.search_basic_targets(text,boolean,integer)'::regprocedure,
    'context.search_protected_targets(text,text,integer,uuid[])'::regprocedure,
    'context.search_secret_labels(text)'::regprocedure,
    'context.search_set_languages(regconfig[])'::regprocedure,
    'context.search_target_kind(uuid,uuid,text,integer)'::regprocedure,
    'context.search_targets(text,boolean,integer,uuid[])'::regprocedure,
    'context.search(text,text,text[],boolean,integer)'::regprocedure,
    'context.secret_file_names(uuid)'::regprocedure,
    'context.stamp_history_start()'::regprocedure,
    'context.trg_audit_acl()'::regprocedure,
    'context.trg_audit_item_links()'::regprocedure,
    'context.trg_audit_items()'::regprocedure,
    'context.trg_audit_users()'::regprocedure,
    'context.trg_audit_vault()'::regprocedure,
    'context.trg_circle_members_after_delete_detach()'::regprocedure,
    'context.trg_guard_sharing_space_move()'::regprocedure,
    'context.trg_guard_vault_space_move()'::regprocedure,
    'context.trg_item_circles_after_delete_space_sync()'::regprocedure,
    'context.trg_item_circles_after_insert_co_own()'::regprocedure,
    'context.trg_item_circles_before_write()'::regprocedure,
    'context.trg_item_members_before_write()'::regprocedure,
    'context.trg_items_after_insert_acl()'::regprocedure,
    'context.trg_items_after_space_change()'::regprocedure,
    'context.trg_items_before_write()'::regprocedure,
    'context.trg_items_source_key_guard()'::regprocedure,
    'context.trg_users_after_rename_space_sync()'::regprocedure,
    'context.trg_vault_files_before_write()'::regprocedure,
    'context.trg_vault_secrets_before_write()'::regprocedure,
    'context.upload_budget(boolean,uuid)'::regprocedure,
    'context.vault_parent_item_meta(uuid,boolean)'::regprocedure,
    'mcp.link_oidc_identity(uuid,text,text,text,boolean)'::regprocedure,
    'mcp.provision_oidc_user(text,text,text,text,text,boolean,text[])'::regprocedure,
    'mcp.redeem_invite(bytea,text,text,text,boolean)'::regprocedure,
    'mcp.unlink_oidc_identity(uuid,text,text)'::regprocedure,
    'vault.agent_includes(text,uuid)'::regprocedure,
    'vault.agent_lost_item(uuid,text,uuid)'::regprocedure,
    'vault.audit_secret_access(vault.secret_approvals,text)'::regprocedure,
    'vault.check_attachment_revision()'::regprocedure,
    'vault.close_pending_siblings()'::regprocedure,
    'vault.decide_secret_request(uuid,text)'::regprocedure,
    'vault.guard_file_protection()'::regprocedure,
    'vault.log_approved_field(uuid,integer,text,text[])'::regprocedure,
    'vault.log_secret_read(uuid,integer,text,text[])'::regprocedure,
    'vault.redeem_secret_file(uuid,uuid)'::regprocedure,
    'vault.request_secret_key(uuid,text,uuid)'::regprocedure,
    'vault.request_secret_target(uuid,text,uuid,uuid)'::regprocedure,
    'vault.retire_changed_keys()'::regprocedure,
    'vault.retire_secret_access()'::regprocedure,
    'vault.set_agent_access(text,bigint,boolean,boolean,uuid[],text[])'::regprocedure,
    'vault.sync_attachment_protection()'::regprocedure
  ]::regprocedure[];
  signature regprocedure;
  fn record;
  pol record;
  restore text[] := '{}';
  stmt text;
  ddl text;
BEGIN
  EXECUTE 'CREATE OR REPLACE VIEW context.item_versions WITH (security_invoker=true) AS '
    || replace(pg_get_viewdef('context.item_versions'::regclass), 'context.documents', 'context.items');

  EXECUTE format('COMMENT ON TABLE context.audit_log IS %L',
    replace(obj_description('context.audit_log'::regclass), 'document','item'));
  EXECUTE format('COMMENT ON TABLE context.search_vocab IS %L',
    replace(obj_description('context.search_vocab'::regclass), 'document','item'));
  EXECUTE format('COMMENT ON COLUMN context.items.search_aliases IS %L',
    replace(col_description('context.items'::regclass,
      (SELECT attnum FROM pg_attribute WHERE attrelid='context.items'::regclass AND attname='search_aliases')), 'document','item'));
  EXECUTE format('COMMENT ON FUNCTION context.search_norm(text) IS %L',
    replace(obj_description('context.search_norm(text)'::regprocedure, 'pg_proc'), 'context.documents','context.items'));

  FOR pol IN
    SELECT polname, polrelid::regclass AS rel,
           pg_get_expr(polqual,polrelid) AS predicate,
           pg_get_expr(polwithcheck,polrelid) AS check_expr
    FROM pg_policy p
    WHERE (polrelid='context.audit_log'::regclass AND polname='rls_audit_log_scope_select')
       OR EXISTS (
         SELECT FROM pg_depend d JOIN pg_proc f ON f.oid=d.refobjid
         WHERE d.classid='pg_policy'::regclass AND d.objid=p.oid
           AND d.refclassid='pg_proc'::regclass AND f.oid=ANY(functions)
           AND f.proargnames::text LIKE '%document%'
       )
  LOOP
    stmt := format('ALTER POLICY %I ON %s', pol.polname, pol.rel);
    restore := array_append(restore, stmt
      || coalesce(' USING (' || replace(pol.predicate,'context.document','context.item') || ')','')
      || coalesce(' WITH CHECK (' || pol.check_expr || ')',''));
    EXECUTE stmt
      || CASE WHEN pol.predicate IS NULL THEN '' ELSE ' USING (false)' END
      || CASE WHEN pol.check_expr IS NULL THEN '' ELSE ' WITH CHECK (false)' END;
  END LOOP;

  FOREACH signature IN ARRAY functions LOOP
    SELECT pg_get_functiondef(oid) AS definition, proargnames, proowner, proacl
      INTO STRICT fn FROM pg_proc WHERE oid=signature AND proowner=current_user::regrole;
    -- The quota metric and new_document argument predate this rename.
    IF signature = 'context.upload_budget(boolean,uuid)'::regprocedure THEN
      ddl := replace(replace(replace(fn.definition,'edited_document','edited_item'),
                     'context.documents','context.items'),'context.my_document_access','context.my_item_access');
    ELSE
      ddl := replace(replace(fn.definition,'document','item'),'Document','Item');
      ddl := replace(ddl,'restore a item','restore an item');
      ddl := replace(ddl,'item owner','document owner');
      ddl := replace(ddl,'Acquire item and secret','Acquire document and secret');
      ddl := replace(ddl,'live item.','live document.');
      ddl := replace(ddl,'the item query parser','the document query parser');
    END IF;
    IF fn.proargnames::text LIKE '%document%' THEN
      -- Save the signature before dropping the old OID.
      stmt := signature::text;
      SELECT array_cat(restore, array_agg(format('GRANT EXECUTE ON FUNCTION %s TO %s%s',
          stmt, CASE WHEN grantee=0 THEN 'PUBLIC' ELSE grantee::regrole::text END, CASE WHEN is_grantable THEN ' WITH GRANT OPTION' ELSE '' END)))
      INTO restore FROM aclexplode(fn.proacl) WHERE grantee<>fn.proowner;
      EXECUTE 'DROP FUNCTION ' || stmt;
      EXECUTE ddl;
      EXECUTE 'REVOKE ALL ON FUNCTION ' || stmt || ' FROM PUBLIC';
    ELSE
      EXECUTE ddl;
    END IF;
  END LOOP;
  FOREACH stmt IN ARRAY restore LOOP
    EXECUTE stmt;
  END LOOP;
END
$rename$;
