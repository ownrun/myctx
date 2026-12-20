-- Rename in place so foreign keys, grants, and stored identifiers survive.
SET LOCAL search_path = pg_catalog, public;
ALTER TABLE context.audit_log RENAME COLUMN item_id TO document_id;
ALTER TABLE context.audit_log RENAME COLUMN item_version TO document_version;
ALTER VIEW context.catalog RENAME COLUMN item_count TO document_count;
ALTER TABLE context.item_circles RENAME COLUMN item_id TO document_id;
ALTER TABLE context.item_embeddings RENAME COLUMN item_id TO document_id;
ALTER TABLE context.item_members RENAME COLUMN item_id TO document_id;
ALTER VIEW context.item_versions RENAME COLUMN item_id TO document_id;
ALTER VIEW context.recent_changes RENAME COLUMN item_id TO document_id;
ALTER VIEW context.recent_changes RENAME COLUMN item_version TO document_version;
ALTER VIEW context.recent_changes RENAME COLUMN item_title TO document_title;
ALTER TABLE context.target_embeddings RENAME COLUMN item_id TO document_id;
ALTER TABLE mcp.blob_uploads RENAME COLUMN item_id TO document_id;
ALTER VIEW vault.active_files RENAME COLUMN item_id TO document_id;
ALTER TABLE vault.agent_items RENAME COLUMN item_id TO document_id;
ALTER TABLE vault.files RENAME COLUMN item_id TO document_id;
ALTER TABLE vault.secret_approvals RENAME COLUMN item_id TO document_id;
ALTER TABLE vault.secret_versions RENAME COLUMN item_id TO document_id;
ALTER TABLE vault.secrets RENAME COLUMN item_id TO document_id;

ALTER TABLE vault.agent_items RENAME CONSTRAINT agent_items_agent_id_not_null TO agent_documents_agent_id_not_null;
ALTER TABLE vault.agent_items RENAME CONSTRAINT agent_items_item_id_fkey TO agent_documents_document_id_fkey;
ALTER TABLE vault.agent_items RENAME CONSTRAINT agent_items_item_id_not_null TO agent_documents_document_id_not_null;
ALTER TABLE vault.agent_items RENAME CONSTRAINT agent_items_pkey TO agent_documents_pkey;
ALTER TABLE vault.agent_items RENAME CONSTRAINT agent_items_user_id_agent_id_fkey TO agent_documents_user_id_agent_id_fkey;
ALTER TABLE vault.agent_items RENAME CONSTRAINT agent_items_user_id_not_null TO agent_documents_user_id_not_null;
ALTER TABLE context.audit_log RENAME CONSTRAINT audit_log_item_id_table_check TO audit_log_document_id_table_check;
ALTER TABLE mcp.blob_uploads RENAME CONSTRAINT blob_uploads_item_id_not_null TO blob_uploads_document_id_not_null;
ALTER TABLE vault.files RENAME CONSTRAINT files_item_id_fkey TO files_document_id_fkey;
ALTER TABLE vault.files RENAME CONSTRAINT files_item_id_not_null TO files_document_id_not_null;
ALTER TABLE context.item_circles RENAME CONSTRAINT item_circles_access_check TO document_circles_access_check;
ALTER TABLE context.item_circles RENAME CONSTRAINT item_circles_access_not_null TO document_circles_access_not_null;
ALTER TABLE context.item_circles RENAME CONSTRAINT item_circles_added_at_not_null TO document_circles_added_at_not_null;
ALTER TABLE context.item_circles RENAME CONSTRAINT item_circles_added_by_not_null TO document_circles_added_by_not_null;
ALTER TABLE context.item_circles RENAME CONSTRAINT item_circles_circle_fkey TO document_circles_circle_fkey;
ALTER TABLE context.item_circles RENAME CONSTRAINT item_circles_circle_not_null TO document_circles_circle_not_null;
ALTER TABLE context.item_circles RENAME CONSTRAINT item_circles_from_secret_version_check TO document_circles_from_secret_version_check;
ALTER TABLE context.item_circles RENAME CONSTRAINT item_circles_from_secret_version_not_null TO document_circles_from_secret_version_not_null;
ALTER TABLE context.item_circles RENAME CONSTRAINT item_circles_from_version_check TO document_circles_from_version_check;
ALTER TABLE context.item_circles RENAME CONSTRAINT item_circles_from_version_not_null TO document_circles_from_version_not_null;
ALTER TABLE context.item_circles RENAME CONSTRAINT item_circles_item_id_fkey TO document_circles_document_id_fkey;
ALTER TABLE context.item_circles RENAME CONSTRAINT item_circles_item_id_not_null TO document_circles_document_id_not_null;
ALTER TABLE context.item_circles RENAME CONSTRAINT item_circles_pkey TO document_circles_pkey;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT item_embeddings_check TO document_embeddings_check;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT item_embeddings_check TO document_embeddings_check;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT item_embeddings_chunk_no_check TO document_embeddings_chunk_no_check;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT item_embeddings_chunk_no_check TO document_embeddings_chunk_no_check;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT item_embeddings_chunk_no_not_null TO document_embeddings_chunk_no_not_null;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT item_embeddings_chunk_no_not_null TO document_embeddings_chunk_no_not_null;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT item_embeddings_embedding_check TO document_embeddings_embedding_check;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT item_embeddings_embedding_check TO document_embeddings_embedding_check;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT item_embeddings_embedding_not_null TO document_embeddings_embedding_not_null;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT item_embeddings_embedding_not_null TO document_embeddings_embedding_not_null;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT item_embeddings_end_char_not_null TO document_embeddings_end_char_not_null;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT item_embeddings_end_char_not_null TO document_embeddings_end_char_not_null;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT item_embeddings_item_id_fkey TO document_embeddings_document_id_fkey;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT item_embeddings_item_id_not_null TO document_embeddings_document_id_not_null;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT item_embeddings_item_id_not_null TO document_embeddings_document_id_not_null;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT item_embeddings_model_check TO document_embeddings_model_check;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT item_embeddings_model_check TO document_embeddings_model_check;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT item_embeddings_model_not_null TO document_embeddings_model_not_null;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT item_embeddings_model_not_null TO document_embeddings_model_not_null;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT item_embeddings_pkey TO document_embeddings_pkey;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT item_embeddings_start_char_check TO document_embeddings_start_char_check;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT item_embeddings_start_char_check TO document_embeddings_start_char_check;
ALTER TABLE context.item_embeddings RENAME CONSTRAINT item_embeddings_start_char_not_null TO document_embeddings_start_char_not_null;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT item_embeddings_start_char_not_null TO document_embeddings_start_char_not_null;
ALTER TABLE context.item_links RENAME CONSTRAINT item_links_check TO document_links_check;
ALTER TABLE context.item_links RENAME CONSTRAINT item_links_created_at_not_null TO document_links_created_at_not_null;
ALTER TABLE context.item_links RENAME CONSTRAINT item_links_created_by_not_null TO document_links_created_by_not_null;
ALTER TABLE context.item_links RENAME CONSTRAINT item_links_from_id_fkey TO document_links_from_id_fkey;
ALTER TABLE context.item_links RENAME CONSTRAINT item_links_from_id_not_null TO document_links_from_id_not_null;
ALTER TABLE context.item_links RENAME CONSTRAINT item_links_note_check TO document_links_note_check;
ALTER TABLE context.item_links RENAME CONSTRAINT item_links_note_not_null TO document_links_note_not_null;
ALTER TABLE context.item_links RENAME CONSTRAINT item_links_pkey TO document_links_pkey;
ALTER TABLE context.item_links RENAME CONSTRAINT item_links_relation_check TO document_links_relation_check;
ALTER TABLE context.item_links RENAME CONSTRAINT item_links_relation_not_null TO document_links_relation_not_null;
ALTER TABLE context.item_links RENAME CONSTRAINT item_links_to_id_fkey TO document_links_to_id_fkey;
ALTER TABLE context.item_links RENAME CONSTRAINT item_links_to_id_not_null TO document_links_to_id_not_null;
ALTER TABLE context.item_members RENAME CONSTRAINT item_members_added_at_not_null TO document_members_added_at_not_null;
ALTER TABLE context.item_members RENAME CONSTRAINT item_members_added_by_not_null TO document_members_added_by_not_null;
ALTER TABLE context.item_members RENAME CONSTRAINT item_members_from_secret_version_check TO document_members_from_secret_version_check;
ALTER TABLE context.item_members RENAME CONSTRAINT item_members_from_secret_version_not_null TO document_members_from_secret_version_not_null;
ALTER TABLE context.item_members RENAME CONSTRAINT item_members_from_version_check TO document_members_from_version_check;
ALTER TABLE context.item_members RENAME CONSTRAINT item_members_from_version_not_null TO document_members_from_version_not_null;
ALTER TABLE context.item_members RENAME CONSTRAINT item_members_item_id_fkey TO document_members_document_id_fkey;
ALTER TABLE context.item_members RENAME CONSTRAINT item_members_item_id_not_null TO document_members_document_id_not_null;
ALTER TABLE context.item_members RENAME CONSTRAINT item_members_pkey TO document_members_pkey;
ALTER TABLE context.item_members RENAME CONSTRAINT item_members_role_check TO document_members_role_check;
ALTER TABLE context.item_members RENAME CONSTRAINT item_members_role_not_null TO document_members_role_not_null;
ALTER TABLE context.item_members RENAME CONSTRAINT item_members_user_id_fkey TO document_members_user_id_fkey;
ALTER TABLE context.item_members RENAME CONSTRAINT item_members_user_id_not_null TO document_members_user_id_not_null;
ALTER TABLE context.items RENAME CONSTRAINT items_acl_ready_not_null TO documents_acl_ready_not_null;
ALTER TABLE context.items RENAME CONSTRAINT items_body_not_null TO documents_body_not_null;
ALTER TABLE context.items RENAME CONSTRAINT items_created_at_not_null TO documents_created_at_not_null;
ALTER TABLE context.items RENAME CONSTRAINT items_created_by_not_null TO documents_created_by_not_null;
ALTER TABLE context.items RENAME CONSTRAINT items_external_key_check TO documents_external_key_check;
ALTER TABLE context.items RENAME CONSTRAINT items_id_not_null TO documents_id_not_null;
ALTER TABLE context.items RENAME CONSTRAINT items_pkey TO documents_pkey;
ALTER TABLE context.items RENAME CONSTRAINT items_search_aliases_check TO documents_search_aliases_check;
ALTER TABLE context.items RENAME CONSTRAINT items_search_aliases_not_null TO documents_search_aliases_not_null;
ALTER TABLE context.items RENAME CONSTRAINT items_search_text_not_null TO documents_search_text_not_null;
ALTER TABLE context.items RENAME CONSTRAINT items_search_tsv_not_null TO documents_search_tsv_not_null;
ALTER TABLE context.items RENAME CONSTRAINT items_space_check TO documents_space_check;
ALTER TABLE context.items RENAME CONSTRAINT items_space_not_null TO documents_space_not_null;
ALTER TABLE context.items RENAME CONSTRAINT items_tags_not_null TO documents_tags_not_null;
ALTER TABLE context.items RENAME CONSTRAINT items_title_check TO documents_title_check;
ALTER TABLE context.items RENAME CONSTRAINT items_title_not_null TO documents_title_not_null;
ALTER TABLE context.items RENAME CONSTRAINT items_updated_at_not_null TO documents_updated_at_not_null;
ALTER TABLE context.items RENAME CONSTRAINT items_updated_by_not_null TO documents_updated_by_not_null;
ALTER TABLE context.items RENAME CONSTRAINT items_version_check TO documents_version_check;
ALTER TABLE context.items RENAME CONSTRAINT items_version_not_null TO documents_version_not_null;
ALTER TABLE vault.secret_approvals RENAME CONSTRAINT secret_approvals_item_id_fkey TO secret_approvals_document_id_fkey;
ALTER TABLE vault.secret_approvals RENAME CONSTRAINT secret_approvals_item_id_not_null TO secret_approvals_document_id_not_null;
ALTER TABLE vault.secret_versions RENAME CONSTRAINT secret_versions_item_id_fkey TO secret_versions_document_id_fkey;
ALTER TABLE vault.secret_versions RENAME CONSTRAINT secret_versions_item_id_not_null TO secret_versions_document_id_not_null;
ALTER TABLE vault.secret_versions RENAME CONSTRAINT secret_versions_item_id_version_key TO secret_versions_document_id_version_key;
ALTER TABLE vault.secrets RENAME CONSTRAINT secrets_item_id_fkey TO secrets_document_id_fkey;
ALTER TABLE vault.secrets RENAME CONSTRAINT secrets_item_id_not_null TO secrets_document_id_not_null;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT target_embeddings_item_id_fkey TO target_embeddings_document_id_fkey;
ALTER TABLE context.target_embeddings RENAME CONSTRAINT target_embeddings_item_id_model_file_id_label_extractor_pag_key TO target_embeddings_document_source_key;
ALTER INDEX context.idx_audit_log_item_time RENAME TO idx_audit_log_document_time;
ALTER INDEX context.idx_item_circles_circle RENAME TO idx_document_circles_circle;
ALTER INDEX context.idx_item_links_to_id RENAME TO idx_document_links_to_id;
ALTER INDEX context.idx_item_members_user_id RENAME TO idx_document_members_user_id;
ALTER INDEX context.idx_items_active RENAME TO idx_documents_active;
ALTER INDEX context.idx_items_ends_on RENAME TO idx_documents_ends_on;
ALTER INDEX context.idx_items_external_key RENAME TO idx_documents_external_key;
ALTER INDEX context.idx_items_search_trgm RENAME TO idx_documents_search_trgm;
ALTER INDEX context.idx_items_search_tsv RENAME TO idx_documents_search_tsv;
ALTER INDEX context.idx_items_tags RENAME TO idx_documents_tags;
ALTER INDEX vault.idx_vault_files_item RENAME TO idx_vault_files_document;
ALTER INDEX vault.idx_vault_secret_versions_item_ver RENAME TO idx_vault_secret_versions_document_ver;
ALTER INDEX vault.secret_approvals_item RENAME TO secret_approvals_document;
ALTER INDEX vault.secret_files_item RENAME TO secret_files_document;
ALTER INDEX vault.uq_vault_files_item_uri RENAME TO uq_vault_files_document_uri;

ALTER TRIGGER clear_item_embeddings ON context.items RENAME TO clear_document_embeddings;
ALTER TRIGGER clear_item_targets ON context.items RENAME TO clear_document_targets;
ALTER TRIGGER trg_audit_item_circles ON context.item_circles RENAME TO trg_audit_document_circles;
ALTER TRIGGER trg_audit_item_links ON context.item_links RENAME TO trg_audit_document_links;
ALTER TRIGGER trg_audit_item_members ON context.item_members RENAME TO trg_audit_document_members;
ALTER TRIGGER trg_audit_items ON context.items RENAME TO trg_audit_documents;
ALTER TRIGGER trg_item_circles_after_delete_space_sync ON context.item_circles RENAME TO trg_document_circles_after_delete_space_sync;
ALTER TRIGGER trg_item_circles_after_insert_co_own ON context.item_circles RENAME TO trg_document_circles_after_insert_co_own;
ALTER TRIGGER trg_item_circles_before_write ON context.item_circles RENAME TO trg_document_circles_before_write;
ALTER TRIGGER trg_item_links_before_write ON context.item_links RENAME TO trg_document_links_before_write;
ALTER TRIGGER trg_item_members_before_write ON context.item_members RENAME TO trg_document_members_before_write;
ALTER TRIGGER trg_items_after_insert_acl ON context.items RENAME TO trg_documents_after_insert_acl;
ALTER TRIGGER trg_items_after_space_change ON context.items RENAME TO trg_documents_after_space_change;
ALTER TRIGGER trg_items_before_write ON context.items RENAME TO trg_documents_before_write;
ALTER TRIGGER trg_items_guard_sharing_space_move ON context.items RENAME TO trg_documents_guard_sharing_space_move;
ALTER TRIGGER trg_items_guard_vault_space_move ON context.items RENAME TO trg_documents_guard_vault_space_move;
ALTER TRIGGER trg_items_search_vocab_insert ON context.items RENAME TO trg_documents_search_vocab_insert;
ALTER TRIGGER trg_items_search_vocab_update ON context.items RENAME TO trg_documents_search_vocab_update;
ALTER TRIGGER trg_items_source_key_guard ON context.items RENAME TO trg_documents_source_key_guard;
ALTER POLICY rls_item_circles_delete ON context.item_circles RENAME TO rls_document_circles_delete;
ALTER POLICY rls_item_circles_insert ON context.item_circles RENAME TO rls_document_circles_insert;
ALTER POLICY rls_item_circles_scope_delete ON context.item_circles RENAME TO rls_document_circles_scope_delete;
ALTER POLICY rls_item_circles_scope_insert ON context.item_circles RENAME TO rls_document_circles_scope_insert;
ALTER POLICY rls_item_circles_scope_select ON context.item_circles RENAME TO rls_document_circles_scope_select;
ALTER POLICY rls_item_circles_scope_update ON context.item_circles RENAME TO rls_document_circles_scope_update;
ALTER POLICY rls_item_circles_select ON context.item_circles RENAME TO rls_document_circles_select;
ALTER POLICY rls_item_circles_update ON context.item_circles RENAME TO rls_document_circles_update;
ALTER POLICY rls_item_links_delete ON context.item_links RENAME TO rls_document_links_delete;
ALTER POLICY rls_item_links_insert ON context.item_links RENAME TO rls_document_links_insert;
ALTER POLICY rls_item_links_scope_delete ON context.item_links RENAME TO rls_document_links_scope_delete;
ALTER POLICY rls_item_links_scope_insert ON context.item_links RENAME TO rls_document_links_scope_insert;
ALTER POLICY rls_item_links_scope_select ON context.item_links RENAME TO rls_document_links_scope_select;
ALTER POLICY rls_item_links_scope_update ON context.item_links RENAME TO rls_document_links_scope_update;
ALTER POLICY rls_item_links_select ON context.item_links RENAME TO rls_document_links_select;
ALTER POLICY rls_item_links_update ON context.item_links RENAME TO rls_document_links_update;
ALTER POLICY rls_item_members_delete ON context.item_members RENAME TO rls_document_members_delete;
ALTER POLICY rls_item_members_insert ON context.item_members RENAME TO rls_document_members_insert;
ALTER POLICY rls_item_members_scope_delete ON context.item_members RENAME TO rls_document_members_scope_delete;
ALTER POLICY rls_item_members_scope_insert ON context.item_members RENAME TO rls_document_members_scope_insert;
ALTER POLICY rls_item_members_scope_select ON context.item_members RENAME TO rls_document_members_scope_select;
ALTER POLICY rls_item_members_scope_update ON context.item_members RENAME TO rls_document_members_scope_update;
ALTER POLICY rls_item_members_select ON context.item_members RENAME TO rls_document_members_select;
ALTER POLICY rls_item_members_update ON context.item_members RENAME TO rls_document_members_update;
ALTER POLICY rls_items_insert ON context.items RENAME TO rls_documents_insert;
ALTER POLICY rls_items_scope_insert ON context.items RENAME TO rls_documents_scope_insert;
ALTER POLICY rls_items_scope_select ON context.items RENAME TO rls_documents_scope_select;
ALTER POLICY rls_items_scope_update ON context.items RENAME TO rls_documents_scope_update;
ALTER POLICY rls_items_select ON context.items RENAME TO rls_documents_select;
ALTER POLICY rls_items_update ON context.items RENAME TO rls_documents_update;

ALTER FUNCTION context._account_item_access(uuid,uuid) RENAME TO _account_document_access;
ALTER FUNCTION context._item_access_for_user(uuid,uuid) RENAME TO _document_access_for_user;
ALTER FUNCTION context._item_added_at_for_user(uuid,uuid) RENAME TO _document_added_at_for_user;
ALTER FUNCTION context._item_from_version_for_user(uuid,uuid) RENAME TO _document_from_version_for_user;
ALTER FUNCTION context.agent_allows_item(uuid,text,uuid) RENAME TO agent_allows_document;
ALTER FUNCTION vault.agent_lost_item(uuid,text,uuid) RENAME TO agent_lost_document;
ALTER FUNCTION context.clear_item_embeddings() RENAME TO clear_document_embeddings;
ALTER FUNCTION context.item_current_space(uuid) RENAME TO document_current_space;
ALTER FUNCTION context.item_has_secret(uuid) RENAME TO document_has_secret;
ALTER FUNCTION context.my_item_access(uuid) RENAME TO my_document_access;
ALTER FUNCTION context.my_item_access_name(uuid) RENAME TO my_document_access_name;
ALTER FUNCTION context.my_item_added_at(uuid) RENAME TO my_document_added_at;
ALTER FUNCTION context.my_item_from_version(uuid) RENAME TO my_document_from_version;
ALTER FUNCTION context.trg_audit_item_links() RENAME TO trg_audit_document_links;
ALTER FUNCTION context.trg_audit_items() RENAME TO trg_audit_documents;
ALTER FUNCTION context.trg_item_circles_after_delete_space_sync() RENAME TO trg_document_circles_after_delete_space_sync;
ALTER FUNCTION context.trg_item_circles_after_insert_co_own() RENAME TO trg_document_circles_after_insert_co_own;
ALTER FUNCTION context.trg_item_circles_before_write() RENAME TO trg_document_circles_before_write;
ALTER FUNCTION context.trg_item_links_before_write() RENAME TO trg_document_links_before_write;
ALTER FUNCTION context.trg_item_members_before_write() RENAME TO trg_document_members_before_write;
ALTER FUNCTION context.trg_items_after_insert_acl() RENAME TO trg_documents_after_insert_acl;
ALTER FUNCTION context.trg_items_after_space_change() RENAME TO trg_documents_after_space_change;
ALTER FUNCTION context.trg_items_before_write() RENAME TO trg_documents_before_write;
ALTER FUNCTION context.trg_items_search_vocab() RENAME TO trg_documents_search_vocab;
ALTER FUNCTION context.trg_items_source_key_guard() RENAME TO trg_documents_source_key_guard;
ALTER FUNCTION context.vault_parent_item_meta(uuid,boolean) RENAME TO vault_parent_document_meta;

ALTER VIEW context.active_items RENAME TO active_documents;
ALTER TABLE context.item_circles RENAME TO document_circles;
ALTER TABLE context.item_embeddings RENAME TO document_embeddings;
ALTER TABLE context.item_links RENAME TO document_links;
ALTER TABLE context.item_members RENAME TO document_members;
ALTER VIEW context.item_versions RENAME TO document_versions;
ALTER TABLE context.items RENAME TO documents;
ALTER TABLE vault.agent_items RENAME TO agent_documents;

-- Load pg_trgm before restoring the search function's similarity threshold.
SELECT public.similarity('', '');

-- The audit discriminator, partial index and history view contain literal
-- table names. Leave the snapshots, actors, timestamps and event IDs alone.
DROP INDEX context.idx_audit_log_item_version;
ALTER TABLE context.audit_log DROP CONSTRAINT audit_log_table_name_check;
UPDATE context.audit_log SET table_name = replace(table_name, 'context.item','context.document')
WHERE table_name IN ('context.items','context.item_members','context.item_circles','context.item_links');
ALTER TABLE context.audit_log ADD CONSTRAINT audit_log_table_name_check CHECK (table_name IN (
  'context.documents','vault.secrets','vault.files','context.circles','context.circle_members',
  'context.document_members','context.document_circles','context.document_links',
  'context.users','mcp.user_invites','mcp.user_identities'
));
CREATE INDEX idx_audit_log_document_version ON context.audit_log (document_id, document_version DESC)
  WHERE table_name = 'context.documents' AND document_version IS NOT NULL;

-- PostgreSQL tracks relation and column references, but function bodies
-- are stored as text. Limit the rewrite to these application signatures.
-- Recreate only functions whose named inputs or outputs change. PostgreSQL
-- rejects CREATE OR REPLACE for those. Keep dependent policies in place,
-- temporarily denying access inside this transaction while rebinding them.
DO $rename$
DECLARE
  functions regprocedure[] := ARRAY[
    'context._account_document_access(uuid,uuid)'::regprocedure,
    'context._document_access_for_user(uuid,uuid)'::regprocedure,
    'context._document_added_at_for_user(uuid,uuid)'::regprocedure,
    'context._document_from_version_for_user(uuid,uuid)'::regprocedure,
    'context._secret_from_version_for_user(uuid,uuid)'::regprocedure,
    'context.agent_allows_document(uuid,text,uuid)'::regprocedure,
    'context.clear_document_embeddings()'::regprocedure,
    'context.clear_target_embeddings()'::regprocedure,
    'context.grant_roles_before_approvals()'::regprocedure,
    'context.grant_roles_before_secret_files()'::regprocedure,
    'context.document_current_space(uuid)'::regprocedure,
    'context.document_has_secret(uuid)'::regprocedure,
    'context.my_circles()'::regprocedure,
    'context.my_document_access_name(uuid)'::regprocedure,
    'context.my_document_access(uuid)'::regprocedure,
    'context.my_document_added_at(uuid)'::regprocedure,
    'context.my_document_from_version(uuid)'::regprocedure,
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
    'context.trg_audit_document_links()'::regprocedure,
    'context.trg_audit_documents()'::regprocedure,
    'context.trg_audit_users()'::regprocedure,
    'context.trg_audit_vault()'::regprocedure,
    'context.trg_circle_members_after_delete_detach()'::regprocedure,
    'context.trg_guard_sharing_space_move()'::regprocedure,
    'context.trg_guard_vault_space_move()'::regprocedure,
    'context.trg_document_circles_after_delete_space_sync()'::regprocedure,
    'context.trg_document_circles_after_insert_co_own()'::regprocedure,
    'context.trg_document_circles_before_write()'::regprocedure,
    'context.trg_document_members_before_write()'::regprocedure,
    'context.trg_documents_after_insert_acl()'::regprocedure,
    'context.trg_documents_after_space_change()'::regprocedure,
    'context.trg_documents_before_write()'::regprocedure,
    'context.trg_documents_source_key_guard()'::regprocedure,
    'context.trg_users_after_rename_space_sync()'::regprocedure,
    'context.trg_vault_files_before_write()'::regprocedure,
    'context.trg_vault_secrets_before_write()'::regprocedure,
    'context.upload_budget(boolean,uuid)'::regprocedure,
    'context.vault_parent_document_meta(uuid,boolean)'::regprocedure,
    'mcp.link_oidc_identity(uuid,text,text,text,boolean)'::regprocedure,
    'mcp.provision_oidc_user(text,text,text,text,text,boolean,text[])'::regprocedure,
    'mcp.redeem_invite(bytea,text,text,text,boolean)'::regprocedure,
    'mcp.unlink_oidc_identity(uuid,text,text)'::regprocedure,
    'vault.agent_includes(text,uuid)'::regprocedure,
    'vault.agent_lost_document(uuid,text,uuid)'::regprocedure,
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
  EXECUTE 'CREATE OR REPLACE VIEW context.document_versions WITH (security_invoker=true) AS '
    || replace(pg_get_viewdef('context.document_versions'::regclass), 'context.items', 'context.documents');

  EXECUTE format('COMMENT ON TABLE context.audit_log IS %L',
    replace(obj_description('context.audit_log'::regclass), 'item','document'));
  EXECUTE format('COMMENT ON TABLE context.search_vocab IS %L',
    replace(obj_description('context.search_vocab'::regclass), 'item','document'));
  EXECUTE format('COMMENT ON COLUMN context.documents.search_aliases IS %L',
    replace(col_description('context.documents'::regclass,
      (SELECT attnum FROM pg_attribute WHERE attrelid='context.documents'::regclass AND attname='search_aliases')), 'item','document'));
  EXECUTE format('COMMENT ON FUNCTION context.search_norm(text) IS %L',
    replace(obj_description('context.search_norm(text)'::regprocedure, 'pg_proc'), 'context.items','context.documents'));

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
           AND f.proargnames::text LIKE '%item%'
       )
  LOOP
    stmt := format('ALTER POLICY %I ON %s', pol.polname, pol.rel);
    restore := array_append(restore, stmt
      || coalesce(' USING (' || replace(pol.predicate,'context.item','context.document') || ')','')
      || coalesce(' WITH CHECK (' || pol.check_expr || ')',''));
    EXECUTE stmt
      || CASE WHEN pol.predicate IS NULL THEN '' ELSE ' USING (false)' END
      || CASE WHEN pol.check_expr IS NULL THEN '' ELSE ' WITH CHECK (false)' END;
  END LOOP;

  FOREACH signature IN ARRAY functions LOOP
    SELECT pg_get_functiondef(oid) AS definition, proargnames, proowner, proacl
      INTO STRICT fn FROM pg_proc WHERE oid=signature AND proowner=current_user::regrole;
    ddl := replace(replace(fn.definition,'item','document'),'Item','Document');
    ddl := replace(ddl,'restore an document','restore a document');
    IF fn.proargnames::text LIKE '%item%' THEN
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
