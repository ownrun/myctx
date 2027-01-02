-- Functions with owner rights bypass the row rules, so each one needs a reason from
-- docs/decisions/0011-database-boundary.md. List a new one under its reason, or leave out
-- SECURITY DEFINER.
BEGIN;
SET LOCAL search_path = pg_catalog;
CREATE TEMP TABLE allowed (signature text PRIMARY KEY) ON COMMIT DROP;

-- The worker acts across all people only for the operations in decision 0026.
INSERT INTO allowed VALUES
  ('mcp.maintenance_step(text,uuid,jsonb)'),
  ('mcp.overdue()'),
  ('mcp.purge_due(uuid)'),
  ('mcp.refresh_search(uuid,boolean)'),
  ('mcp.live_copies(uuid)');

-- A row policy or view depends on it.
INSERT INTO allowed VALUES
  ('context._account_record_access(uuid,uuid)'),
  ('context._acting_enabled_user_id()'),
  ('context._circle_access_any_for_user(text,uuid)'),
  ('context._circle_access_for_user(text,uuid)'),
  ('context._record_access_for_user(uuid,uuid)'),
  ('context._record_added_at_for_user(uuid,uuid)'),
  ('context.acting_scopes()'),
  ('context.acting_user()'),
  ('context.agent_allows_circle(text)'),
  ('context.agent_allows_record(uuid,text,uuid)'),
  ('context.embedding_access(text)'),
  ('context.embedding_search_records()'),
  ('context.embedding_work_record(uuid)'),
  ('context.file_text_work_record(uuid,boolean)'),
  ('context.file_embedding_access(text)'),
  ('context.is_console()'),
  ('context.may_change(uuid)'),
  ('context.may_open_circles()'),
  ('context.may_read(uuid)'),
  ('context.may_search_chunks(uuid)'),
  ('context.may_share(uuid)'),
  ('context.may_see_accounts()'),
  ('context.may_use_account(uuid)'),
  ('context.my_account_access(uuid)'),
  ('context.my_circle_access(text)'),
  ('context.my_circle_access_any(text)'),
  ('context.my_circle_member_exists(text)'),
  ('context.my_current_versions()'),
  ('context.my_is_enabled()'),
  ('context.agent_level()'),
  ('context.my_level(text)'),
  ('context.my_record_access(uuid)'),
  ('context.my_record_added_at(uuid)'),
  ('context.my_records()'),
  ('context.record_current_space(uuid)');

-- It protects ownership or sharing.
INSERT INTO allowed VALUES
  ('context.trg_circle_members_after_delete_detach()'),
  ('context.trg_circle_members_before_write()'),
  ('context.trg_circles_after_insert_owner()'),
  ('context.trg_record_circles_after_delete_space_sync()'),
  ('context.trg_record_circles_after_insert_co_own()'),
  ('context.trg_record_circles_before_write()'),
  ('context.trg_record_links_before_write()'),
  ('context.trg_record_links_from_archived()'),
  ('context.trg_record_members_before_write()'),
  ('context.trg_record_members_leave_space()'),
  ('context.trg_records_after_insert_acl()'),
  ('context.trg_records_after_space_change()');

-- It names a person, or finds who made a change.
INSERT INTO allowed VALUES
  ('context.acting_person(boolean)'),
  ('context.person_name(uuid)');

-- It writes the audit log.
INSERT INTO allowed VALUES
  ('context.log_change(uuid,text,text[],uuid,jsonb,jsonb)'),
  ('context.log_opened(uuid)'),
  ('context.trg_audit_acl()'),
  ('context.trg_audit_record_links()'),
  ('context.trg_audit_records()'),
  ('context.trg_audit_triage()'),
  ('context.trg_audit_users()'),
  ('mcp.link_oidc_identity(uuid,text,text,text,boolean)'),
  ('mcp.provision_oidc_user(text,text,text,text,text,boolean,text[])'),
  ('mcp.redeem_invite(bytea,text,text,text,boolean)'),
  ('mcp.unlink_oidc_identity(uuid,text,text)');

-- It must see or change something that the caller may not.
INSERT INTO allowed VALUES
  ('context.active_embedding_model()'),
  ('context.add_blob(text,bigint,text)'),
  ('context.answer_question(uuid,uuid[],text[],text[])'),
  ('context.answer_request(uuid,boolean)'),
  ('context.ask_access(uuid[],uuid[],text)'),
  ('context.assistant_actions(text,boolean,uuid,integer)'),
  ('context.ask_action(jsonb,uuid[],text,text,boolean)'),
  ('context.assert_upload_publishable(uuid,text)'),
  ('context.note_upload_published(uuid,uuid)'),
  ('context.circle_has_sensitive(text)'),
  ('context.circle_opens_record(text,uuid)'),
  ('context.clear_record_chunks()'),
  ('context.embedding_cutoff(text)'),
  ('context.end_approvals(uuid[])'),
  ('context.end_denials(text)'),
  ('context.file_to_replace(uuid)'),
  ('context.earlier_version(uuid,integer)'),
  ('context.find_record_by_key(text,text)'),
  ('context.can_forget_agent(text)'),
  ('context.forget_agent(text)'),
  ('context.guard_embedding_publication()'),
  ('context.has_contents(uuid,text)'),
  ('context.limit_new_agents(boolean)'),
  ('context.lock_embedding_claim(uuid,uuid,text)'),
  ('context.lock_embedding_page(uuid,uuid,integer,integer)'),
  ('context.lock_page_version()'),
  ('context.lock_approvals(uuid[],text)'),
  ('context.lock_circle(text)'),
  ('context.lock_circle_to_leave(text)'),
  ('context.lock_to_delete(uuid[])'),
  ('context.lock_sync_connected_account(uuid,timestamp with time zone,text,jsonb)'),
  ('context.mail_is_known(text[])'),
  ('context.may_archive(uuid)'),
  ('context.may_edit(uuid)'),
  ('context.may_see_trash(uuid)'),
  ('context.my_grant(uuid)'),
  ('context.my_overdue_trash()'),
  ('context.my_trash()'),
  ('context.name_agent(text)'),
  ('context.new_agents_limited()'),
  ('context.observe_agent(jsonb,bigint)'),
  ('context.check_sealed()'),
  ('context.texts_to_convert(uuid[],integer[],boolean)'),
  ('mcp.database_key_status(bytea)'),
  ('context.queue_embedding()'),
  ('context.queue_file_text()'),
  ('context.approved_history(uuid,integer)'),
  ('context.read_approved(uuid,integer,boolean)'),
  ('context.read_approved_pages(uuid)'),
  ('context.record_reads(uuid)'),
  ('context.refresh_preview_passages()'),
  ('context.remember_agent_name(text)'),
  ('context.reserve_embedding_bytes(bigint,uuid)'),
  ('context.poll_password_request(uuid)'),
  ('context.end_password_sign_in(uuid,bytea,text)'),
  ('context.finish_request(uuid,uuid[],uuid[],timestamp with time zone,uuid[],uuid[])'),
  ('context.request_action(context.action_requests)'),
  ('context.request_result(uuid)'),
  ('context.reset_embedding_queue()'),
  ('context.retire_changed_access()'),
  ('context.retire_imported_ocr()'),
  ('context.retire_record_access()'),
  ('context.revoke_my_sessions(uuid,text)'),
  (
    'context.search_records(text,text,text,text,text[],text,integer,text,integer,text,text,integer,text,uuid,boolean,boolean)' -- noqa: LT05
  ),
  ('context.deleted_imports(text[])'),
  ('context.imported(text[])'),
  ('context.mails_to_update(uuid)'),
  ('context.remember_import(uuid,text[],text[],bytea[],timestamp with time zone[],text[],text[])'),
  ('context.trg_records_remember_key()'),
  ('context.sensitive_imports(text[],boolean,uuid)'),
  ('context.upload_readers(text,uuid)'),
  ('context.set_agent_access(text,bigint,boolean,text,uuid[],text[])'),
  ('context.set_account_access(uuid,text)'),
  ('context.set_agent_account(text,uuid,text)'),
  ('context.my_accounts()'),
  ('context.explain_mail_changes(uuid)'),
  ('context.check_mail_change(uuid)'),
  ('context.begin_mail_changes(uuid,text,uuid[],text[],uuid[],bytea[],integer)'),
  ('context.explain_account_changes(uuid)'), ('context.check_mail_delete(uuid)'),
  ('context.check_file_change(uuid)'),
  ('context.begin_file_upload(uuid,timestamp with time zone,uuid,uuid,uuid,integer)'),
  ('context.ask_file_delete(uuid,timestamp with time zone,text[],text,uuid,bytea,text)'),
  ('context.claim_file_delete(uuid,uuid[],integer)'),
  ('context.end_file_changes(uuid[],text[])'),
  ('context.file_delete_answer(uuid)'),
  ('context.ask_mail_delete(uuid,timestamp with time zone,text[],text,uuid,bytea,text)'),
  ('context.claim_mail_delete(uuid,uuid[],bytea[],text[],integer,uuid[])'),
  ('context.mail_delete_answer(uuid)'),
  ('context.ask_mail_send(uuid,timestamp with time zone,uuid,text,uuid,bytea)'),
  ('context.claim_mail_send(uuid,uuid,bytea,uuid,bytea,text[],integer)'),
  ('context.mail_send_answer(uuid)'),
  ('context.end_mail_send(uuid,text)'),
  ('context.end_mail_changes(uuid[],text[],bytea[])'),
  ('context.end_requests_of_deleted_account()'),
  ('context.set_import_key(uuid,text)'),
  ('context.set_record_key(uuid,text)'),
  ('context.issue_setup_draft(bytea,jsonb)'),
  ('context.spend_file_link(uuid,uuid)'),
  ('context.track_storage_quota()'),
  ('context.trg_circles_before_write()'),
  ('context.add_vocabulary()'),
  ('context.index_changed_text()'),
  ('context.trg_records_connected_account_key_guard()'),
  ('context.update_record_titles()'),
  ('context.upload_budget(boolean,uuid)'),
  ('ingest.claim_sync(integer,uuid)'),
  ('ingest.connected_accounts_to_sync()'),
  ('ingest.prune_expired()'),
  ('ingest.release_sync(uuid,integer)'),
  ('mcp.advance_identity_tokens_valid_after(text,text,timestamp with time zone)'),
  ('mcp.check_file_published(uuid)'),
  ('mcp.claim_embedding_work(text,text,boolean,boolean,integer[])'),
  ('mcp.claim_file_text_work(boolean,integer)'),
  ('mcp.claim_upload(bytea)'),
  ('mcp.embedding_worker_enabled(text,text,boolean)'),
  ('mcp.embedding_worker_failed(text)'),
  ('mcp.file_link(bytea,text)'),
  ('mcp.finish_embedding_work(uuid,integer)'),
  ('mcp.finish_file_text_work(uuid,integer)'),
  ('mcp.issue_file_link(bytea,uuid,text,uuid,jsonb,bigint,bigint)'),
  ('mcp.prune_links()'),
  ('mcp.queue_missing_file_texts(integer)'),
  ('mcp.release_upload(uuid,boolean)'),
  ('mcp.renew_upload(uuid)'),
  ('mcp.spend_multipart_link(bytea,uuid,uuid)'),
  ('mcp.take_setup_draft(bytea,uuid)'),
  ('mcp.touch_identity_login(text,text)');

-- Nobody can write these tables themselves. A record, its text, its version and its log entry change together.
INSERT INTO allowed VALUES
  (
    'context.add_record(text,text,text,text,text[],text,boolean,timestamp with time zone,timestamp with time zone,text,text[],text,text,text,uuid,uuid,uuid,bytea)' -- noqa: LT05
  ),
  ('context.delete_now(uuid,timestamp with time zone,uuid)'),
  ('context.move_to_trash(uuid,integer,integer,uuid)'),
  ('context.replace_file(uuid,integer,text,text,text,text,uuid)'),
  ('context.restore_from_trash(uuid,uuid)'),
  ('context.restore_version(uuid,integer,uuid)'),
  ('context.lock_to_edit(uuid,integer)'),
  (
    'context.save_record(uuid,integer,timestamp with time zone,timestamp with time zone,text,text,text[],text,text[],bytea)' -- noqa: LT05
  ),
  ('context.set_sensitive(uuid,integer,boolean,uuid[],integer[],uuid[],text[],bytea[])');

-- No reason found. Drop the owner rights or the function when its feature changes.
INSERT INTO allowed VALUES
  ('context.agent_includes(text,uuid)'),
  ('context.my_record_access_name(uuid)'),
  ('context.resolve_user_id(text)'),
  ('context.set_page_sections()'),
  ('context.set_page_terms()'),
  ('context.trg_recheck_record_owner()'),
  ('context.trg_users_after_rename_space_sync()'),
  ('context.trg_users_before_write()');

DO $$
DECLARE problems text;
BEGIN
  WITH actual AS (
    SELECT p.oid, p.oid::regprocedure::text AS signature, p.proconfig
    FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE p.prosecdef AND n.nspname IN ('context','mcp','ingest','public')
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
