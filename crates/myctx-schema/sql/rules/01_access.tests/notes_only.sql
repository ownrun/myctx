-- One role serves every request, so only the scopes keep a token for notes away from what files hold and
-- from assistants. The lists come from the catalog: a new table or function in context must be in one of them.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql

INSERT INTO context.users (username) VALUES ('n_mom');

-- What a token for notes must not see: rows where the condition holds. $1 are the files.
CREATE TEMP TABLE hidden (name text PRIMARY KEY, condition text) ON COMMIT DROP;
INSERT INTO hidden VALUES
  ('context.audit_log', 'record_id = ANY($1)'),
  ('context.blobs', 'true'),
  ('context.preview_passages', 'record_id = ANY($1)'),
  ('context.record_chunks', 'record_id = ANY($1)'),
  ('context.record_history', 'record_id = ANY($1)'),
  ('context.record_imports', 'record_id = ANY($1)'),
  ('context.record_pages', 'true'),
  ('context.record_texts', 'record_id = ANY($1)'),
  ('context.record_versions', 'record_id = ANY($1)'),
  ('context.record_words', 'record_id = ANY($1)'),
  ('context.agent_accounts', 'true'),
  ('context.agent_circles', 'true'),
  ('context.agent_records', 'true'),
  ('context.agent_scopes', 'true'),
  ('context.agents', 'true'),
  ('context.record_grants', 'true'),
  ('context.action_requests', 'true');

-- What it may use. Finding a file is part of that, so records and links are here.
CREATE TEMP TABLE open (name text PRIMARY KEY) ON COMMIT DROP;
INSERT INTO open VALUES
  ('context.active_documents'), ('context.catalog'), ('context.circle_members'), ('context.circles'),
  ('context.expiring_soon'), ('context.record_circles'), ('context.record_keys'), ('context.record_links'),
  ('context.record_members'), ('context.record_titles'), ('context.records'), ('context.search_settings'),
  ('context.user_directory'),
  -- These say who asks, what they may do, or work only on what the caller gives them.
  ('context.acting_person(boolean)'), ('context.acting_scopes()'), ('context.acting_user()'),
  ('context.acting_user_id()'), ('context.active_embedding_model()'), ('context.agent_allows_circle(text)'),
  ('context.agent_scope_subset(text[],boolean)'), ('context.caller_role()'), ('context.embedding_access(text)'),
  ('context.embedding_cutoff(text)'), ('context.file_embedding_access(text)'),
  ('context.grant_ended(context.record_grants)'), ('context.request_open(context.action_requests)'),
  ('context.password_allowed(context.action_requests)'),
  ('context.poll_password_request(uuid)'), ('context.end_password_sign_in(uuid,bytea,text)'),
  ('context.request_action(context.action_requests)'), ('context.agent_paused_until(context.agents)'),
  ('context.file_type(text)'), ('context.is_text_type(text)'), ('context.has_scope(text)'),
  ('context.is_assistant()'), ('context.is_console()'), ('context.is_operator()'), ('context.my_circle_access(text)'),
  ('context.my_circle_access_any(text)'), ('context.my_circle_member_exists(text)'), ('context.my_circles()'),
  ('context.circle_has_sensitive(text)'), ('context.may_link(uuid,uuid,text)'), ('context.may_open_circles()'),
  ('context.circle_opens_record(text,uuid)'), ('context.files_to_share(uuid,uuid,text)'),
  ('context.my_is_enabled()'), ('context.may_see_accounts()'), ('context.may_use_account(uuid)'),
  ('context.my_account_access(uuid)'),
  ('context.agent_level()'),
  ('context.my_level(text)'),
  ('context.my_record_access(uuid)'),
  ('context.my_record_access_name(uuid)'), ('context.my_record_added_at(uuid)'), ('context.my_records()'),
  ('context.person_label(text,text)'),
  ('context.page_excerpt(text,text,tsvector[])'), ('context.page_query(text)'), ('context.person_name(uuid)'),
  ('context.preview_window(text,tsquery,regconfig[],context.preview_passages)'), ('context.record_current_space(uuid)'),
  ('context.record_headline(text,tsquery,regconfig[],context.preview_passages,integer)'),
  ('context.record_key(uuid,text,text)'),
  ('context.resolve_user_id(text)'), ('context.role_rank(text)'), ('context.search_headline(text,tsquery,regconfig[])'),
  ('context.search_norm(text)'), ('context.search_vector(text,text[],text)'), ('context.secret_agent_id(uuid,jsonb)'),
  ('context.valid_tags(text[])'), ('context.whoami()'),
  -- These only lock what the person can change, and return nothing.
  ('context.lock_approvals(uuid[],text)'), ('context.lock_circle(text)'), ('context.lock_circle_to_leave(text)'),
  ('context.lock_to_delete(uuid[])'),
  -- These work on documents, or read files only through the tables above.
  ('context.embedding_work_record(uuid)'), ('context.file_text_work_record(uuid,boolean)'),
  ('context.find_record_by_key(text,text)'),
  ('context.later_match(uuid,tsquery)'),
  ('context.search_records(text,text,text,text,text[],text,integer,text,integer,text,text,integer,text,uuid,boolean,boolean)'), -- noqa: LT05
  ('context.search(text,text,text[],boolean,integer,text,text)'), ('context.set_import_key(uuid,text)'),
  ('context.set_record_key(uuid,text)'),
  -- The server calls these with an identity or a claim of its own.
  ('context.assert_upload_publishable(uuid,text)'), ('context.lock_embedding_claim(uuid,uuid,text)'),
  ('context.note_upload_published(uuid,uuid)'),
  ('context.lock_sync_connected_account(uuid,timestamp with time zone,text,jsonb)'), ('context.mail_is_known(text[])'),
  ('context.deleted_imports(text[])'), ('context.imported(text[])'), ('context.mails_to_update(uuid)'),
  ('context.sensitive_imports(text[],boolean,uuid)'),
  ('context.check_mail_change(uuid)'), ('context.begin_mail_changes(uuid,text,uuid[],text[],uuid[],bytea[],integer)'),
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
  ('context.end_mail_changes(uuid[],text[],bytea[])'), ('context.explain_mail_changes(uuid)'),
  ('context.name_agent(text)'),
  ('context.observe_agent(jsonb,bigint)'), ('context.remember_agent_name(text)'),
  ('context.reserve_embedding_bytes(bigint,uuid)'), ('context.revoke_my_sessions(uuid,text)'),
  ('context.spend_file_link(uuid,uuid)');

-- What it must not do. A call must give nothing, false or no permission.
CREATE TEMP TABLE attempts (name text, call text) ON COMMIT DROP;
GRANT SELECT ON hidden, attempts TO myctx_request;

DO $$
DECLARE
  mom       uuid := context.resolve_user_id('n_mom');
  doc       uuid;
  file      uuid;
  secret    uuid;
  trashed   uuid;
  gone_on   timestamptz;
  sha       text;
  approval  uuid;
  request   uuid;
  item      record;
  got       text;
  n         bigint;
  problems  text := '';
BEGIN
  PERFORM set_config('myctx.user_id', mom::text, true);
  PERFORM set_config('myctx.scopes', 'console:full', true);
  SET LOCAL ROLE myctx_request;
  INSERT INTO context.circles (name) VALUES ('n_trip');
  doc := context.add_record('document', 'n_mom', 'Bank');
  sha := pg_temp.blob('x');
  file := pg_temp.file(doc, 'plan.txt', 'text/plain', sha, p_description => repeat('The tent is in the shed. ', 300));
  PERFORM pg_temp.page(file, 1, 'Tent');
  secret := pg_temp.file(doc, 'codes.txt', 'text/plain', sha, true);
  PERFORM pg_temp.replace_file(secret, 'text/plain', sha);
  trashed := pg_temp.file(doc, 'old.txt', 'text/plain', sha);
  gone_on := context.move_to_trash(trashed, 1, 30);
  PERFORM context.move_to_trash(pg_temp.file(doc, 'gone.txt', 'text/plain', sha), 1, 0);
  RESET ROLE;
  INSERT INTO context.record_imports (record_id, external_key) VALUES (file, 'paperless:' || repeat('a', 32) || ':7');
  -- Without this nobody sees chunks.
  INSERT INTO context.embedding_users (user_id, include_files) VALUES (mom, true);
  INSERT INTO context.record_chunks (version_id, record_id, model, extractor, page_no, chunk_no, start_char, end_char, embedding)
    VALUES (pg_temp.current_version(file), file, 'compatible/v1/2/m', 1, 1, 0, 0, 4, ARRAY[1,0]::real[]);
  INSERT INTO context.agents (user_id, agent_id, default_name, last_seen) VALUES (mom, repeat('a', 64), 'Helper', now());
  INSERT INTO context.agent_scopes VALUES (mom, repeat('a', 64), '{context:read}', now() + interval '1 hour');
  INSERT INTO context.agent_records VALUES (mom, repeat('a', 64), doc);
  INSERT INTO context.agent_circles VALUES (mom, repeat('a', 64), 'n_trip');
  WITH added AS (INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login)
    VALUES (mom, 'Mail', 'imap', '{}', decode('02' || repeat('00', 48), 'hex')) RETURNING id)
  INSERT INTO context.agent_accounts SELECT mom, repeat('a', 64), id, 'allow' FROM added;
  INSERT INTO context.record_grants (user_id, record_id, agent_id, asked, binding)
    VALUES (mom, file, repeat('a', 64), 'read', 'token') RETURNING id INTO approval;
  INSERT INTO context.action_requests (user_id, agent_id, access_revision, action, records)
    SELECT mom, agent_id, access_revision, '{"do":"leave"}', ARRAY[file] FROM context.agents WHERE user_id = mom
    RETURNING id INTO request;

  INSERT INTO attempts VALUES
    ('context.record_pages', format('INSERT INTO context.record_pages (version_id, record_id, extractor, page_no, body)
      VALUES (%L, %L, 1, 2, ''x'')', pg_temp.current_version(file), file)),
    ('context.record_chunks', format('INSERT INTO context.record_chunks
      (version_id, record_id, model, extractor, page_no, chunk_no, start_char, end_char, embedding)
      VALUES (%L, %L, ''compatible/v1/2/m'', 1, 1, 1, 0, 1, ARRAY[1,0]::real[])', pg_temp.current_version(file), file)),
    ('context.agents', 'UPDATE context.agents SET custom_name = ''Mine'''),
    ('context.records', format('UPDATE context.records SET archived_at = now() WHERE id = %L', file)),
    ('context.add_record(text,text,text,text,text[],text,boolean,timestamp with time zone,timestamp with time zone,text,text[],text,text,text,uuid,uuid,uuid,bytea)',
      format('SELECT context.add_record(''file'', ''n_mom'', ''new.txt'', p_mime => ''text/plain'', p_checksum => %L)', sha)),
    ('context.save_record(uuid,integer,timestamp with time zone,timestamp with time zone,text,text,text[],text,text[],bytea)',
      format('SELECT context.save_record(%L, 1, NULL, NULL, ''other.txt'')', file)),
    ('context.lock_to_edit(uuid,integer)', format('SELECT context.lock_to_edit(%L, 1)', file)),
    ('context.replace_file(uuid,integer,text,text,text,text,uuid)',
      format('SELECT context.replace_file(%L, 1, ''text/plain'', %L)', file, sha)),
    ('context.restore_version(uuid,integer,uuid)',
      format('SELECT context.restore_version(%L, 2, %L)', secret, (SELECT id FROM context.record_versions WHERE record_id = secret AND version = 1))),
    ('context.texts_to_convert(uuid[],integer[],boolean)', format('SELECT context.texts_to_convert(ARRAY[%L]::uuid[], ARRAY[2], false)', secret)),
    ('context.set_sensitive(uuid,integer,boolean,uuid[],integer[],uuid[],text[],bytea[])', format('SELECT context.set_sensitive(%L, 2, false)', secret)),
    ('context.remember_import(uuid,text[],text[],bytea[],timestamp with time zone[],text[],text[])',
      format('SELECT ''remembered'' FROM context.remember_import(%L, ''{}'', ''{}'', ''{}'', ''{}'', ''{}'', ''{}'')', file)),
    ('context.may_add(text,text,boolean)', 'SELECT context.may_add(''file'', ''n_mom'', false)'),
    ('context.check_may_add(text,text,boolean)', 'SELECT ''may add'' FROM context.check_may_add(''file'', ''n_mom'', false)'),
    ('context.may_read(uuid)', format('SELECT context.may_read(%L)', file)),
    ('context.may_change(uuid)', format('SELECT context.may_change(%L)', file)),
    ('context.may_archive(uuid)', format('SELECT context.may_archive(%L)', file)),
    ('context.may_edit(uuid)', format('SELECT context.may_edit(%L)', file)),
    ('context.may_share(uuid)', format('SELECT context.may_share(%L)', file)),
    ('context.may_see_trash(uuid)', format('SELECT context.may_see_trash(%L)', file)),
    ('context.move_to_trash(uuid,integer,integer,uuid)', format('SELECT context.move_to_trash(%L, 1, 30)', file)),
    ('context.restore_from_trash(uuid,uuid)', format('SELECT context.restore_from_trash(%L)', trashed)),
    ('context.delete_now(uuid,timestamp with time zone,uuid)', format('SELECT ''deleted'' FROM context.delete_now(%L, %L)', trashed, gone_on)),
    ('context.my_trash()', 'SELECT title FROM context.my_trash()'),
    ('context.my_overdue_trash()', 'SELECT since FROM context.my_overdue_trash()'),
    ('context.my_grant(uuid)', format('SELECT context.my_grant(%L)', file)),
    ('context.my_current_versions()', format('SELECT v FROM context.my_current_versions() v WHERE v = %L', pg_temp.current_version(file))),
    ('context.embedding_search_records()', format('SELECT r::text FROM context.embedding_search_records() r WHERE r::text LIKE ''%%%s%%''', file)),
    ('context.may_search_chunks(uuid)', format('SELECT context.may_search_chunks(%L)', file)),
    ('context.page_match(uuid,integer,integer,text)', format('SELECT context.page_match(%L, 1, 1, ''tent'')', file)),
    ('context.add_blob(text,bigint,text)', format('SELECT ''added'' FROM context.add_blob(%L, 1, ''store:s/v1/x'')', sha)),
    ('context.file_to_replace(uuid)', format('SELECT record_id FROM context.file_to_replace(%L)', file)),
    ('context.earlier_version(uuid,integer)', format('SELECT version_id FROM context.earlier_version(%L, 1)', file)),
    ('context.upload_readers(text,uuid)', format('SELECT space FROM context.upload_readers(''n_mom'', %L)', pg_temp.current_version(file))),
    ('context.has_contents(uuid,text)', format('SELECT context.has_contents(%L, %L)', doc, sha)),
    ('context.lock_embedding_page(uuid,uuid,integer,integer)',
      format('SELECT context.lock_embedding_page(uuidv7(), %L, 1, 1)', pg_temp.current_version(file))),
    ('context.upload_budget(boolean,uuid)', 'SELECT ''budget'' FROM context.upload_budget(true, NULL)'),
    ('context.agent_includes(text,uuid)', format('SELECT context.agent_includes(repeat(''a'', 64), %L)', doc)),
    ('context.answer_question(uuid,uuid[],text[],text[])', format('SELECT context.answer_question(question_id) FROM context.record_grants WHERE id = %L', approval)),
    ('context.ask_action(jsonb,uuid[],text,text,boolean)', format('SELECT status FROM context.ask_action(''{"do":"leave"}'', ARRAY[%L::uuid], NULL, NULL)', secret)),
    ('context.answer_request(uuid,boolean)', 'SELECT context.answer_request(uuidv7(), true)'),
    ('context.finish_request(uuid,uuid[],uuid[],timestamp with time zone,uuid[],uuid[])', 'SELECT context.finish_request(uuidv7(), ''{}'', ''{}'')'),
    ('context.request_result(uuid)', format('SELECT status FROM context.request_result(%L)', request)),
    ('context.end_denials(text)', 'SELECT context.end_denials(repeat(''a'', 64))'),
    ('context.end_approvals(uuid[])', format('SELECT context.end_approvals(ARRAY[%L::uuid])', approval)),
    ('context.ask_access(uuid[],uuid[],text)', format('SELECT status FROM context.ask_access(ARRAY[%L::uuid], NULL)', file)),
    ('context.read_approved(uuid,integer,boolean)', format('SELECT body FROM context.read_approved(%L)', secret)),
    ('context.approved_history(uuid,integer)', format('SELECT title FROM context.approved_history(%L, 9)', secret)),
    ('context.read_approved_pages(uuid)', format('SELECT context.read_approved_pages(%L)', pg_temp.current_version(secret))),
    ('context.log_opened(uuid)', format('SELECT ''logged'' FROM context.log_opened(%L)', pg_temp.current_version(secret))),
    ('context.record_reads(uuid)', format('SELECT person FROM context.record_reads(%L)', secret)),
    ('context.assistant_actions(text,boolean,uuid,integer)', 'SELECT action FROM context.assistant_actions()'),
    ('context.can_forget_agent(text)', 'SELECT context.can_forget_agent(repeat(''a'', 64))'),
    ('context.forget_agent(text)', 'SELECT context.forget_agent(repeat(''a'', 64))'),
    ('context.limit_new_agents(boolean)', 'SELECT context.limit_new_agents(true)'),
    ('context.new_agents_limited()', 'SELECT context.new_agents_limited()'),
    ('context.my_accounts()', 'SELECT name FROM context.my_accounts()'),
    ('context.issue_setup_draft(bytea,jsonb)', 'SELECT context.issue_setup_draft(sha256(''notes''), ''{}'')'),
    ('context.set_account_access(uuid,text)', 'SELECT context.set_account_access(uuidv7(), ''allow'')'),
    ('context.set_agent_account(text,uuid,text)', 'SELECT context.set_agent_account(repeat(''a'', 64), uuidv7(), ''allow'')'),
    ('context.set_agent_access(text,bigint,boolean,text,uuid[],text[])',
      'SELECT context.set_agent_access(repeat(''a'', 64), 0, false, ''edit'', ''{}'', ''{}'')');

  WITH granted AS (
    SELECT oid::regclass::text AS name FROM pg_class
    WHERE relnamespace = 'context'::regnamespace AND relkind IN ('r', 'v', 'm', 'p')
      AND has_any_column_privilege('myctx_request', oid, 'SELECT, INSERT, UPDATE')
    UNION ALL
    SELECT oid::regprocedure::text FROM pg_proc
    WHERE pronamespace = 'context'::regnamespace AND prorettype <> 'trigger'::regtype
      AND has_function_privilege('myctx_request', oid, 'EXECUTE')
  ), listed AS (
    SELECT name FROM hidden UNION SELECT name FROM open UNION SELECT name FROM attempts
  )
  SELECT string_agg(problem, E'\n') INTO got FROM (
    SELECT 'in no list: ' || name FROM granted WHERE name NOT IN (SELECT name FROM listed)
    UNION ALL
    SELECT 'listed but missing: ' || name FROM listed WHERE name NOT IN (SELECT name FROM granted)
  ) x (problem);
  IF got IS NOT NULL THEN RAISE EXCEPTION E'FAIL: tables and functions:\n%', got; END IF;

  SET LOCAL ROLE myctx_request;
  FOR item IN SELECT * FROM hidden LOOP
    PERFORM set_config('myctx.scopes', 'console:full', true);
    EXECUTE format('SELECT count(*) FROM %s WHERE %s', item.name, item.condition) INTO n USING ARRAY[file, secret];
    IF n = 0 THEN problems := problems || format(E'\n%s has no row to hide, add one', item.name); END IF;
    PERFORM set_config('myctx.scopes', 'context:read,context:write,sharing:write', true);
    EXECUTE format('SELECT count(*) FROM %s WHERE %s', item.name, item.condition) INTO n USING ARRAY[file, secret];
    IF n > 0 THEN problems := problems || format(E'\na token for notes read %s', item.name); END IF;
  END LOOP;

  FOR item IN SELECT * FROM attempts LOOP
    BEGIN
      got := NULL;
      IF starts_with(item.call, 'SELECT') THEN
        EXECUTE item.call INTO got;
      ELSE
        EXECUTE item.call;
        GET DIAGNOSTICS n = ROW_COUNT;
        got := nullif(n, 0) || ' rows';
      END IF;
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    IF got NOT IN ('false', 'denied') THEN problems := problems || format(E'\na token for notes got %s from %s', got, item.name); END IF;
  END LOOP;
  -- Only the assistant that asked gets a result, so try as that one too.
  PERFORM set_config('myctx.agent_id', repeat('a', 64), true);
  -- An identified assistant with context:write may ask the person to set up an account.
  ASSERT context.issue_setup_draft(sha256('notes'), '{}') IS NOT NULL;
  IF EXISTS (SELECT FROM context.request_result(request)) THEN
    problems := problems || E'\na token for notes got the result about a file';
  END IF;
  PERFORM set_config('myctx.scopes', 'vault:read', true);
  IF NOT EXISTS (SELECT FROM context.request_result(request)) THEN
    problems := problems || E'\nthere is no result to hide, add one';
  END IF;
  IF problems <> '' THEN RAISE EXCEPTION 'FAIL:%', problems; END IF;
END $$;

ROLLBACK;
