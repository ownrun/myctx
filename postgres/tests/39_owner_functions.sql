-- Functions with owner rights bypass the row rules, so each one needs a reason from
-- docs/decisions/0011-database-boundary.md. List a new one under its reason, or leave out
-- SECURITY DEFINER.
BEGIN;
SET LOCAL search_path = pg_catalog;
CREATE TEMP TABLE allowed(signature text PRIMARY KEY) ON COMMIT DROP;

-- A row policy or view depends on it.
INSERT INTO allowed VALUES
  ('context._account_document_access(uuid,uuid)'),
  ('context._acting_enabled_user_id()'),
  ('context._circle_access_any_for_user(text,uuid)'),
  ('context._circle_access_for_user(text,uuid)'),
  ('context._document_access_for_user(uuid,uuid)'),
  ('context._document_added_at_for_user(uuid,uuid)'),
  ('context._document_from_version_for_user(uuid,uuid)'),
  ('context._search_access()'),
  ('context._secret_from_version_for_user(uuid,uuid)'),
  ('context.acting_scopes()'),
  ('context.acting_user()'),
  ('context.agent_allows_circle(text)'),
  ('context.agent_allows_document(uuid,text,uuid)'),
  ('context.document_current_space(uuid)'),
  ('context.embedding_access(text)'),
  ('context.embedding_search_documents(boolean)'),
  ('context.embedding_work_document(uuid)'),
  ('context.file_embedding_access(text)'),
  ('context.my_circle_access(text)'),
  ('context.my_circle_access_any(text)'),
  ('context.my_circle_member_exists(text)'),
  ('context.my_document_access(uuid)'),
  ('context.my_document_added_at(uuid)'),
  ('context.my_document_from_version(uuid)'),
  ('context.my_is_enabled()'),
  ('context.my_secret_from_version(uuid)'),
  ('context.search_readable_documents()'),
  ('context.search_target_kind(uuid,uuid,text,integer)'),
  ('context.vault_parent_document_meta(uuid,boolean)'),
  ('context.visible_embedding_targets()');

-- It protects ownership or sharing.
INSERT INTO allowed VALUES
  ('context.trg_circle_members_after_delete_detach()'),
  ('context.trg_circle_members_before_write()'),
  ('context.trg_circles_after_insert_owner()'),
  ('context.trg_document_circles_after_delete_space_sync()'),
  ('context.trg_document_circles_after_insert_co_own()'),
  ('context.trg_document_circles_before_write()'),
  ('context.trg_document_members_before_write()'),
  ('context.trg_documents_after_insert_acl()'),
  ('context.trg_documents_after_space_change()');

-- It writes the audit log.
INSERT INTO allowed VALUES
  ('context.trg_audit_acl()'),
  ('context.trg_audit_document_links()'),
  ('context.trg_audit_documents()'),
  ('context.trg_audit_users()'),
  ('context.trg_audit_vault()'),
  ('mcp.link_oidc_identity(uuid,text,text,text,boolean)'),
  ('mcp.provision_oidc_user(text,text,text,text,text,boolean,text[])'),
  ('mcp.redeem_invite(bytea,text,text,text,boolean)'),
  ('mcp.unlink_oidc_identity(uuid,text,text)'),
  ('vault.log_approved_field(uuid,integer,text,text[])'),
  ('vault.log_secret_read(uuid,integer,text,text[])');

-- It must see or change something that the caller may not.
INSERT INTO allowed VALUES
  ('context.active_embedding_model()'),
  ('context.assert_upload_publishable(uuid,text)'),
  ('context.circle_has_secret(text)'),
  ('context.clear_document_embeddings()'),
  ('context.clear_target_embeddings()'),
  ('context.document_has_secret(uuid)'),
  ('context.embedding_cutoff(text)'),
  ('context.find_document_by_key(text,text)'),
  ('context.guard_embedding_publication()'),
  ('context.keyword_window(text,text,text[],boolean,integer,integer,boolean,boolean,text,text,boolean,integer,boolean,text)'),
  ('context.lock_embedding_claim(uuid,uuid,text)'),
  ('context.lock_embedding_page(uuid,uuid,integer,integer)'),
  ('context.lock_sync_source(uuid,timestamp with time zone,text,bigint,bigint)'),
  ('context.name_agent(text)'),
  ('context.observe_agent(jsonb,bigint)'),
  ('context.queue_embedding()'),
  ('context.refresh_preview_passages()'),
  ('context.reserve_embedding_bytes(bigint,uuid)'),
  ('context.reset_embedding_queue()'),
  ('context.revoke_my_sessions()'),
  ('context.secret_field_names(uuid)'),
  ('context.secret_file_names(uuid)'),
  ('context.set_document_key(uuid,text)'),
  ('context.spend_file_link(uuid,uuid,bytea)'),
  ('context.track_storage_quota()'),
  ('context.trg_circles_before_write()'),
  ('context.trg_documents_end_keys()'),
  ('context.trg_documents_search_vocab()'),
  ('context.trg_documents_source_key_guard()'),
  ('context.trg_guard_vault_space_move()'),
  ('context.update_title_terms()'),
  ('context.upload_budget(boolean,uuid)'),
  ('ingest.sources_to_sync()'),
  ('mcp.activate_download(bytea,bytea)'),
  ('mcp.advance_identity_tokens_valid_after(text,text)'),
  ('mcp.check_file_published(uuid,text)'),
  ('mcp.claim_embedding_work(text,text,boolean,boolean,integer[])'),
  ('mcp.claim_upload(bytea)'),
  ('mcp.embedding_worker_enabled(text,text,boolean)'),
  ('mcp.embedding_worker_failed(text)'),
  ('mcp.file_link(bytea,text)'),
  ('mcp.finish_embedding_work(uuid,integer)'),
  ('mcp.issue_file_link(bytea,uuid,text,uuid,jsonb,bigint,bigint)'),
  ('mcp.issue_setup_draft(bytea,uuid,jsonb)'),
  ('mcp.prune_links()'),
  ('mcp.release_upload(uuid,boolean)'),
  ('mcp.renew_upload(uuid)'),
  ('mcp.secret_key_ids()'),
  ('mcp.spend_multipart_link(bytea,uuid,uuid)'),
  ('mcp.take_setup_draft(bytea,uuid)'),
  ('mcp.touch_identity_login(text,text)'),
  ('vault.clear_file_pages()'),
  ('vault.decide_secret_request(uuid,text)'),
  ('vault.forget_agent(text)'),
  ('vault.limit_new_agents(boolean)'),
  ('vault.new_agents_limited()'),
  ('vault.redeem_secret_file(uuid,uuid)'),
  ('vault.remember_agent_name(text)'),
  ('vault.request_secret_target(uuid,text,uuid,uuid)'),
  ('vault.retire_changed_keys()'),
  ('vault.retire_file_access()'),
  ('vault.retire_imported_ocr()'),
  ('vault.retire_secret_access()'),
  ('vault.secret_reads(uuid,text)'),
  ('vault.set_agent_access(text,bigint,boolean,boolean,uuid[],text[])'),
  ('vault.sync_attachment_protection()'),
  ('vault.update_field_terms()'),
  ('vault.update_file_terms()');

-- No reason found. Drop the owner rights or the function when its feature changes.
INSERT INTO allowed VALUES
  ('context.grant_static_roles()'),
  ('context.my_document_access_name(uuid)'),
  ('context.resolve_user_id(text)'),
  ('context.search_document_levels()'),
  ('context.trg_recheck_document_owner()'),
  ('context.trg_users_after_rename_space_sync()'),
  ('context.trg_users_before_write()'),
  ('vault.agent_includes(text,uuid)'),
  ('vault.forget_inactive_agent(text)'),
  ('vault.set_page_sections()'),
  ('vault.set_page_terms()');

DO $$
DECLARE problems text;
BEGIN
  WITH actual AS (
    SELECT p.oid, p.oid::regprocedure::text AS signature, p.proconfig
    FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE p.prosecdef AND n.nspname IN ('context','vault','mcp','ingest','public')
      -- Every migration that adds a grant leaves such a layer behind. Only the owner runs them.
      AND NOT (p.proname LIKE 'grant\_roles\_before\_%' AND NOT has_function_privilege('myctx_mcp',p.oid,'EXECUTE')
        AND NOT has_function_privilege('myctx_vault',p.oid,'EXECUTE'))
  ), found AS (
    SELECT 'not listed: ' || signature AS problem FROM actual WHERE signature NOT IN (SELECT signature FROM allowed)
    UNION ALL
    SELECT 'listed but missing: ' || signature FROM allowed WHERE signature NOT IN (SELECT signature FROM actual)
    UNION ALL
    SELECT 'no fixed search_path: ' || signature FROM actual
      WHERE NOT EXISTS (SELECT FROM unnest(proconfig) c WHERE c LIKE 'search_path=%')
    UNION ALL
    SELECT 'every role can run: ' || signature FROM actual WHERE has_function_privilege('public',oid,'EXECUTE')
  )
  SELECT string_agg(problem, E'\n' ORDER BY problem) INTO problems FROM found;
  IF problems IS NOT NULL THEN
    RAISE EXCEPTION E'Functions with owner rights:\n%', problems;
  END IF;
END;
$$;
ROLLBACK;
