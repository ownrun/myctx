-- The app has one keyword ranker, context.keyword_window. Remove the older
-- copy that only tests still called, and keep context.search as a thin
-- wrapper so that SQL users get the same results as the app.

-- One place for every static grant. Earlier migrations wrapped the previous
-- version, which made it impossible to drop a function they mentioned.
-- Change the grants by replacing this function.
CREATE OR REPLACE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    -- Runtime proxy. It has no access to the context and vault schemas.
    IF to_regrole('myctx_mcp') IS NOT NULL THEN
        REVOKE ALL ON SCHEMA context, vault FROM myctx_mcp;
        REVOKE ALL ON FUNCTION context.assert_upload_publishable(UUID, TEXT) FROM myctx_mcp;
        REVOKE ALL ON TABLE mcp.users_ro, mcp.user_identities, mcp.user_invites FROM myctx_mcp;
        REVOKE ALL ON TABLE
            mcp.web_sessions,
            mcp.auth_transactions,
            mcp.logout_token_jtis,
            mcp.blob_uploads,
            mcp.blob_upload_parts
        FROM myctx_mcp;
        REVOKE ALL ON TABLE mcp.auth_audit_log FROM myctx_mcp;
        REVOKE ALL ON TABLE ingest.audit_log FROM myctx_mcp;
        REVOKE ALL ON TABLE ingest.email_triage FROM myctx_mcp;
        GRANT USAGE ON SCHEMA mcp, ingest TO myctx_mcp;
        GRANT SELECT ON
            mcp.users_ro,
            mcp.user_identities,
            mcp.user_invites,
            mcp.approval_binding_key,
            mcp.approval_audit_corrections
        TO myctx_mcp;
        GRANT SELECT, INSERT, UPDATE, DELETE ON
            mcp.web_sessions,
            mcp.auth_transactions,
            mcp.logout_token_jtis,
            mcp.blob_uploads,
            mcp.blob_upload_parts,
            ingest.sources,
            ingest.imap_cursors
        TO myctx_mcp;
        GRANT SELECT, INSERT ON mcp.auth_audit_log, ingest.audit_log TO myctx_mcp;
        GRANT USAGE, SELECT ON SEQUENCE mcp.auth_audit_log_id_seq TO myctx_mcp;
        GRANT SELECT, INSERT, DELETE ON ingest.email_triage TO myctx_mcp;
        GRANT EXECUTE ON FUNCTION
            mcp.touch_identity_login(TEXT, TEXT),
            mcp.advance_identity_tokens_valid_after(TEXT, TEXT),
            mcp.redeem_invite(BYTEA, TEXT, TEXT, TEXT, BOOLEAN),
            mcp.provision_oidc_user(TEXT, TEXT, TEXT, TEXT, TEXT, BOOLEAN, TEXT[]),
            mcp.link_oidc_identity(UUID, TEXT, TEXT, TEXT, BOOLEAN),
            mcp.unlink_oidc_identity(UUID, TEXT, TEXT),
            mcp.check_file_published(UUID, TEXT),
            mcp.embedding_worker_enabled(text,text,boolean),
            mcp.embedding_worker_failed(text),
            mcp.claim_embedding_work(text,text,boolean,boolean,integer[]),
            mcp.finish_embedding_work(uuid,integer),
            mcp.issue_file_link(bytea,uuid,text,uuid,jsonb,bigint,bigint),
            mcp.issue_setup_draft(bytea,uuid,jsonb),
            mcp.take_setup_draft(bytea,uuid),
            mcp.file_link(bytea,text),
            mcp.activate_download(bytea,bytea),
            mcp.claim_upload(bytea),
            mcp.renew_upload(uuid),
            mcp.release_upload(uuid,boolean),
            mcp.spend_multipart_link(bytea,uuid,uuid),
            mcp.prune_links()
        TO myctx_mcp;
    END IF;
    -- Document capabilities, without files, secrets or account rows.
    IF to_regrole('myctx_user') IS NOT NULL THEN
        REVOKE ALL ON SCHEMA vault, mcp, ingest FROM myctx_user;
        REVOKE ALL ON TABLE context.users FROM myctx_user;
        REVOKE ALL ON TABLE mcp.blob_uploads, mcp.blob_upload_parts FROM myctx_user;
        REVOKE ALL ON FUNCTION mcp.check_file_published(UUID, TEXT) FROM myctx_user;
        REVOKE ALL ON FUNCTION context.vault_parent_document_meta(UUID, BOOLEAN) FROM myctx_user;
        REVOKE ALL ON TABLE
            context.documents,
            context.circles,
            context.audit_log,
            context.user_directory
        FROM myctx_user;
        REVOKE EXECUTE ON FUNCTION context.token_scopes() FROM myctx_user;
        GRANT USAGE ON SCHEMA context TO myctx_user;
        GRANT SELECT, INSERT ON context.document_embeddings TO myctx_user;
        GRANT EXECUTE ON FUNCTION
            context.embedding_access(TEXT),
            context.reserve_embedding_bytes(BIGINT, UUID),
            context.acting_user_id(),
            context.acting_user(),
            context.acting_role(),
            context.acting_scopes(),
            context.has_scope(TEXT),
            context.my_is_enabled(),
            context.user_exists(TEXT),
            context.resolve_user_id(TEXT),
            context.document_has_secret(UUID),
            context.revoke_my_sessions(),
            context.whoami(),
            context.my_circles(),
            context.search(TEXT, TEXT, TEXT[], BOOLEAN, INTEGER),
            context.search_norm(TEXT),
            context.search_vector(TEXT, TEXT[], TEXT),
            context.role_rank(TEXT),
            context.my_circle_access(TEXT),
            context.my_circle_access_any(TEXT),
            context.my_circle_role(TEXT),
            context.my_circle_member_exists(TEXT),
            context.my_document_access(UUID),
            context.my_document_access_name(UUID),
            context.my_document_from_version(UUID),
            context.my_secret_from_version(UUID),
            context.my_document_added_at(UUID),
            context.document_current_space(UUID),
            context.assert_upload_publishable(UUID, TEXT),
            context.observe_agent(jsonb,bigint),
            context.name_agent(text),
            context.agent_allows_circle(text),
            context.secret_file_names(uuid),
            context.file_history_visible(uuid),
            context.search_target_kind(uuid,uuid,text,integer),
            context.file_embedding_access(text),
            context.visible_embedding_targets(),
            context.embedding_search_documents(boolean),
            context.search_readable_documents(),
            context.search_headline(text,tsquery,regconfig[]),
            context.preview_window(text,tsquery,regconfig[],context.preview_passages),
            context.document_headline(text,tsquery,regconfig[],context.preview_passages),
            context.active_embedding_model(),
            context.embedding_work_document(uuid),
            context.keyword_window(text,text,text[],boolean,integer,integer,boolean,boolean,text,text,boolean,integer,boolean,text),
            context.keyword_evidence(uuid,jsonb,text,integer),
            context.lock_embedding_claim(uuid,uuid,text),
            context.lock_sync_source(uuid,timestamptz,text,bigint,bigint),
            context.spend_file_link(uuid,uuid,bytea),
            context.search_document_levels(),
            context.search_ordinary_files(uuid[])
        TO myctx_user;
        GRANT SELECT, INSERT, UPDATE ON context.documents, context.circles TO myctx_user;
        GRANT SELECT, INSERT, UPDATE, DELETE ON
            context.circle_members,
            context.document_members,
            context.document_circles,
            context.document_links
        TO myctx_user;
        GRANT SELECT ON
            context.audit_log,
            context.active_documents,
            context.catalog,
            context.expiring_soon,
            context.recent_changes,
            context.document_versions,
            context.user_directory,
            context.search_settings,
            context.target_embeddings,
            context.preview_passages,
            context.title_terms
        TO myctx_user;
    END IF;
    -- Adds files and secrets to myctx_user, which it inherits.
    IF to_regrole('myctx_vault') IS NOT NULL THEN
        REVOKE ALL ON SCHEMA mcp, ingest FROM myctx_vault;
        REVOKE ALL ON TABLE context.users FROM myctx_vault;
        REVOKE ALL ON TABLE mcp.blob_uploads, mcp.blob_upload_parts FROM myctx_vault;
        REVOKE ALL ON FUNCTION mcp.check_file_published(UUID, TEXT) FROM myctx_vault;
        REVOKE ALL ON TABLE vault.secrets, vault.files, vault.secret_versions FROM myctx_vault;
        REVOKE EXECUTE ON FUNCTION vault.legacy_agent_id(uuid,jsonb) FROM myctx_vault;
        REVOKE EXECUTE ON FUNCTION vault.forget_inactive_agent(text) FROM myctx_vault;
        GRANT USAGE ON SCHEMA vault TO myctx_vault;
        GRANT SELECT, INSERT ON vault.file_pages TO myctx_vault;
        GRANT EXECUTE ON FUNCTION
            context.upload_budget(BOOLEAN, UUID),
            vault.log_secret_read(UUID, INTEGER, TEXT, TEXT[]),
            context.vault_parent_document_meta(UUID, BOOLEAN),
            context.assert_upload_publishable(UUID, TEXT),
            vault.request_secret_key(uuid,text,uuid),
            vault.decide_secret_request(uuid,text),
            vault.secret_agent_id(uuid,jsonb),
            vault.forget_agent(text),
            vault.remember_agent_name(text),
            vault.agent_includes(text,uuid),
            context.agent_scope_subset(text[],boolean,boolean),
            vault.set_agent_access(text,bigint,boolean,boolean,uuid[],text[]),
            vault.request_secret_target(uuid,text,uuid,uuid),
            vault.redeem_secret_file(uuid,uuid),
            context.lock_embedding_page(uuid,uuid,integer,integer),
            context.lock_sync_source(uuid,timestamptz,text,bigint,bigint),
            context.spend_file_link(uuid,uuid,bytea)
        TO myctx_vault;
        GRANT SELECT, INSERT, UPDATE ON vault.secrets, vault.files TO myctx_vault;
        GRANT SELECT ON
            vault.active_files,
            vault.secret_versions,
            vault.secret_approvals,
            vault.agent_scopes,
            vault.agent_documents,
            vault.agent_circles,
            vault.file_terms
        TO myctx_vault;
        GRANT SELECT, UPDATE (custom_name) ON vault.agents TO myctx_vault;
        GRANT INSERT ON context.target_embeddings TO myctx_vault;
    END IF;
END;
$$;
DROP FUNCTION
    context.grant_roles_before_semantic_search(),
    context.grant_roles_before_search_spelling(),
    context.grant_roles_before_stateless(),
    context.grant_roles_before_embedding_publication(),
    context.grant_roles_before_keyword_window(),
    context.grant_roles_before_search_indexing(),
    context.grant_roles_before_embedding_models(),
    context.grant_roles_before_search_execution(),
    context.grant_roles_before_keyword_search(),
    context.grant_roles_before_search_scope(),
    context.grant_roles_before_embedding_visibility(),
    context.grant_roles_before_coverage(),
    context.grant_roles_before_targets(),
    context.grant_roles_before_search(),
    context.grant_roles_before_file_history(),
    context.grant_roles_before_secret_files(),
    context.grant_roles_before_agent_access(),
    context.grant_roles_before_approval_lifecycle(),
    context.grant_roles_before_agents(),
    context.grant_roles_before_approvals();

CREATE OR REPLACE FUNCTION context.search(p_query text DEFAULT NULL::text, p_space text DEFAULT NULL::text, p_tags text[] DEFAULT NULL::text[], p_include_archived boolean DEFAULT false, p_limit integer DEFAULT 10)
RETURNS TABLE(id uuid, space text, title text, snippet text, tags text[], external_key text, starts_on timestamp with time zone, ends_on timestamp with time zone, version integer, updated_at timestamp with time zone, updated_by text, score double precision, match_type text)
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT i.id,i.space,i.title,
           CASE WHEN w.query_terms IS NULL THEN left(regexp_replace(i.body,'\s+',' ','g'),240)
                ELSE context.document_headline(i.body,w.query_terms::tsquery,
                    (SELECT languages FROM context.search_settings),b.passages)
           END,i.tags,i.external_key,i.starts_on,i.ends_on,i.version,i.updated_at,
           i.updated_by,w.relevance,w.match_kind
    FROM context.keyword_window(p_query,nullif(lower(btrim(p_space)),''),
        (SELECT array_agg(DISTINCT lower(btrim(t))) FROM unnest(p_tags) t WHERE btrim(t)<>''),
        p_include_archived,coalesce(p_limit,10),NULL,false,false,NULL,NULL,false,1,
        p_query !~* '"|(^|\s)(-|or(\s|$))','relevance') WITH ORDINALITY w
    JOIN context.documents i ON i.id=w.doc_id
    LEFT JOIN LATERAL (
        SELECT m AS passages FROM context.preview_passages m
        WHERE m.document_id=i.id AND w.query_terms IS NOT NULL LIMIT 1
    ) b ON true
    ORDER BY w.ordinality
$$;
DROP FUNCTION
    vault.keyword_page_candidates(text,integer),
    context.my_search_expansions(text),
    context.protected_page_matches(text,integer),
    context.rank_search(text,text,text[],boolean,integer,uuid[]),
    context.search_basic_targets(text,boolean,integer),
    context.search_before_coverage(text,boolean,integer),
    context.search_candidates(text,text,text[],boolean,integer),
    context.search_protected_targets(text,text,integer,uuid[]),
    context.search_secret_labels(text),
    context.search_spelling(text[]),
    context.search_targets(text,boolean,integer),
    context.search_targets(text,boolean,integer,uuid[]);
