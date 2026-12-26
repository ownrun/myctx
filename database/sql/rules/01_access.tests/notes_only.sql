-- One role serves every request, so only the scopes keep a token for notes away from files, secrets
-- and assistants. The lists come from the catalog: a new table needs a row here, a new function a call.
BEGIN;
\ir ../../helpers/field.sql
\ir ../../helpers/blob.sql

INSERT INTO context.users (username) VALUES ('n_mom');
CREATE TEMP TABLE attempts (target text, call text) ON COMMIT DROP;
GRANT SELECT ON attempts TO myctx_user;

DO $$
DECLARE
  mom       uuid := context.resolve_user_id('n_mom');
  doc       uuid;
  empty_doc uuid;
  file      uuid;
  sha       text;
  approval  uuid;
  item      record;
  got       text;
  n         bigint;
  field uuid;
  secret_file uuid;
BEGIN
  PERFORM set_config('myctx.user_id', mom::text, true);
  PERFORM set_config('myctx.scopes', 'console:full', true);
  SET LOCAL ROLE myctx_user;
  INSERT INTO context.circles (name) VALUES ('n_trip');
  INSERT INTO context.documents (space, title) VALUES ('n_mom', 'Bank') RETURNING id INTO doc;
  INSERT INTO context.documents (space, title) VALUES ('n_mom', 'Empty') RETURNING id INTO empty_doc;
  field := pg_temp.field(doc, 'code', 'x');
  sha := pg_temp.blob('x');
  file := vault.save_file(doc, 'plan.txt', 'text/plain', sha);
  INSERT INTO vault.file_pages (file_id, checksum, extractor, page_no, body) VALUES (file, sha, 1, 1, 'Tent');
  secret_file := vault.save_file(doc, 'codes.txt', 'text/plain', sha, true);
  RESET ROLE;
  INSERT INTO vault.agents (user_id, agent_id, default_name, last_seen) VALUES (mom, repeat('a', 64), 'Helper', now());
  INSERT INTO vault.agent_scopes VALUES (mom, repeat('a', 64), '{context:read}', now() + interval '1 hour');
  INSERT INTO vault.agent_documents VALUES (mom, repeat('a', 64), doc);
  INSERT INTO vault.agent_circles VALUES (mom, repeat('a', 64), 'n_trip');
  INSERT INTO vault.secret_approvals (user_id, document_id, agent_id, binding, key_name, field_id)
    VALUES (mom, doc, repeat('a', 64), 'token', 'code', field) RETURNING id INTO approval;

  INSERT INTO attempts VALUES
    ('vault.file_versions', format('INSERT INTO vault.file_versions (entry_id, revision, filename, mime_type, checksum)
      VALUES (%L, 2, ''new.txt'', ''text/plain'', %L)', (SELECT entry_id FROM vault.file_versions WHERE id = file), sha)),
    ('vault.field_versions', format('INSERT INTO vault.field_versions (entry_id, revision, value)
      VALUES (%L, 2, ''v1:0000000000000000:x'')', (SELECT entry_id FROM vault.field_versions WHERE id = field))),
    ('vault.file_pages', format('INSERT INTO vault.file_pages (file_id, checksum, extractor, page_no, body)
      VALUES (%L, %L, 1, 2, ''x'')', file, sha)),
    ('vault.entries', format('INSERT INTO vault.entries (document_id, kind) VALUES (%L, ''file'')', empty_doc)),
    ('vault.save_file(uuid,text,text,text,boolean,text,text,uuid,uuid)',
      format('SELECT vault.save_file(%L, ''new.txt'', ''text/plain'', %L)', doc, sha)),
    ('vault.save_field(uuid,text,text,uuid)',
      format('SELECT vault.save_field(%L, ''new'', ''v1:0000000000000000:x'')', empty_doc)),
    ('vault.can_add_version(uuid)',
      format('SELECT vault.can_add_version(%L)', (SELECT entry_id FROM vault.file_versions WHERE id = file))),
    ('vault.add_blob(text,bigint,text)', format('SELECT ''added'' FROM vault.add_blob(%L, 1, ''store:s/v1/x'')', sha)),
    ('vault.agent_includes(text,uuid)', format('SELECT vault.agent_includes(repeat(''a'', 64), %L)', doc)),
    ('vault.decide_secret_request(uuid,text)', format('SELECT vault.decide_secret_request(%L, ''deny'')', approval)),
    ('vault.forget_agent(text)', 'SELECT vault.forget_agent(repeat(''a'', 64))'),
    ('vault.has_contents(uuid,text)', format('SELECT vault.has_contents(%L, %L)', doc, sha)),
    ('vault.limit_new_agents(boolean)', 'SELECT vault.limit_new_agents(true)'),
    ('vault.log_secret_read(uuid[])', format('SELECT ''logged'' FROM vault.log_secret_read(ARRAY[%L::uuid])', field)),
    ('vault.log_secret_file_read(uuid)', format('SELECT ''logged'' FROM vault.log_secret_file_read(%L)', secret_file)),
    ('vault.new_agents_limited()', 'SELECT vault.new_agents_limited()'),
    ('vault.redeem_secret_file(uuid,uuid)', format('SELECT filename FROM vault.redeem_secret_file(%L, %L)', file, approval)),
    ('vault.request_secret_key(uuid,text,uuid)',
      format('SELECT vault.request_secret_key(%L, ''code'', NULL) ->> ''status''', doc)),
    ('vault.request_secret_target(uuid,text,uuid,uuid)',
      format('SELECT vault.request_secret_target(%L, ''code'', NULL, NULL) ->> ''status''', doc)),
    ('vault.secret_reads(uuid,text)', format('SELECT person FROM vault.secret_reads(%L, ''console'')', doc)),
    ('vault.set_agent_access(text,bigint,boolean,boolean,uuid[],text[])',
      'SELECT vault.set_agent_access(repeat(''a'', 64), 0, false, true, ''{}'', ''{}'')'),
    -- These read the same tables from schema context.
    ('context.vault_parent_document_meta', format('SELECT id FROM context.vault_parent_document_meta(%L)', doc)),
    ('context.search_ordinary_files', format('SELECT id FROM context.search_ordinary_files(ARRAY[%L::uuid])', file)),
    ('context.entry_history_visible', format('SELECT context.entry_history_visible(NULL, %L)', file)),
    ('context.lock_embedding_page', format('SELECT context.lock_embedding_page(uuidv7(), %L, 1, 1)', file)),
    ('context.upload_budget', 'SELECT ''budget'' FROM context.upload_budget(true, NULL)'),
    ('context.target_embeddings', 'SELECT label FROM context.target_embeddings');

  SELECT string_agg(name, ', ') INTO got FROM (
    SELECT oid::regclass::text AS name FROM pg_class
    WHERE relnamespace = 'vault'::regnamespace AND relkind IN ('r', 'v', 'm', 'p')
      AND has_any_column_privilege('myctx_user', oid, 'INSERT')
    UNION ALL
    SELECT oid::regprocedure::text FROM pg_proc
    WHERE pronamespace = 'vault'::regnamespace AND prorettype <> 'trigger'::regtype
      AND has_function_privilege('myctx_user', oid, 'EXECUTE')
      -- One only hashes its input. The other needs the identity that the server sets for approvals.
      AND proname NOT IN ('secret_agent_id', 'remember_agent_name', 'request_reported_name')
  ) granted WHERE name NOT IN (SELECT target FROM attempts);
  IF got IS NOT NULL THEN RAISE EXCEPTION 'FAIL: add an attempt for %', got; END IF;

  SET LOCAL ROLE myctx_user;
  FOR item IN
    SELECT oid::regclass AS name,
      (SELECT attname FROM pg_attribute WHERE attrelid = c.oid AND attnum > 0 AND attgenerated = ''
         AND has_column_privilege('myctx_user', c.oid, attnum, 'UPDATE') LIMIT 1) AS writable
    FROM pg_class c
    WHERE relnamespace = 'vault'::regnamespace AND relkind IN ('r', 'v', 'm', 'p')
      AND has_any_column_privilege('myctx_user', oid, 'SELECT')
  LOOP
    PERFORM set_config('myctx.scopes', 'console:full', true);
    EXECUTE format('SELECT count(*) FROM %s', item.name) INTO n;
    IF n = 0 THEN RAISE EXCEPTION 'FAIL: % has no row to hide, add one', item.name; END IF;
    PERFORM set_config('myctx.scopes', 'context:read,context:write,sharing:write,sources:read,sources:write', true);
    EXECUTE format('SELECT count(*) FROM %s', item.name) INTO n;
    IF n > 0 THEN RAISE EXCEPTION 'FAIL: a token for notes read %', item.name; END IF;
    IF item.writable IS NOT NULL THEN
      -- Reads no column, so that the rules for reading cannot hide a missing one for writing.
      EXECUTE format('UPDATE %s SET %I = DEFAULT', item.name, item.writable);
      GET DIAGNOSTICS n = ROW_COUNT;
      IF n > 0 THEN RAISE EXCEPTION 'FAIL: a token for notes changed %', item.name; END IF;
    END IF;
  END LOOP;

  FOR item IN SELECT target, call FROM attempts LOOP
    BEGIN
      got := NULL;
      IF starts_with(item.call, 'INSERT') THEN
        EXECUTE item.call;
        got := 'a new row';
      ELSE
        EXECUTE item.call INTO got;
      END IF;
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    IF got NOT IN ('false', 'denied') THEN
      RAISE EXCEPTION 'FAIL: a token for notes got % from %', got, item.target;
    END IF;
  END LOOP;
END $$;

ROLLBACK;
