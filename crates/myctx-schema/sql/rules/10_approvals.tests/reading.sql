-- What an approval lets an assistant read, and who sees that a sensitive record was opened.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/files.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('r_mom'), ('r_dad'), ('r_lee');

-- Approve what the assistant that acts now asks for. Leaves the assistant acting.
CREATE FUNCTION pg_temp.approve(p_record uuid, p_level text, p_lasts text DEFAULT 'one_day') RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
  before jsonb := (SELECT jsonb_object_agg(name, current_setting(name, true)) FROM unnest(
    ARRAY['myctx.scopes', 'myctx.agent_id', 'myctx.secret_client', 'myctx.actor']) name);
  question uuid := (SELECT question_id FROM context.ask_access(
    CASE p_level WHEN 'read' THEN ARRAY[p_record] END, CASE p_level WHEN 'edit' THEN ARRAY[p_record] END));
BEGIN
  PERFORM pg_temp.console(context.acting_user_id());
  IF context.answer_question(question, ARRAY[p_record], ARRAY[p_level], ARRAY[p_lasts]) IS DISTINCT FROM ARRAY[p_record] THEN
    RAISE EXCEPTION 'FAIL: could not approve %', pg_temp.titled(p_record);
  END IF;
  PERFORM set_config(key, value, true) FROM jsonb_each_text(before);
END $$;
-- The text and contents that come back, or nothing.
CREATE FUNCTION pg_temp.read(p_id uuid, p_version integer DEFAULT null, p_is_version boolean DEFAULT false) RETURNS text
LANGUAGE sql AS $$
  SELECT string_agg(concat_ws('|', version, title, body || coalesce(pg_temp.unseal(sealed), ''), convert_from(data, 'UTF8')), ' and ') FROM context.read_approved(p_id, p_version, p_is_version)
$$;
-- The versions in the list of an approval.
CREATE FUNCTION pg_temp.versions(p_id uuid, p_limit integer DEFAULT 9) RETURNS text
LANGUAGE sql AS $$
  SELECT string_agg(concat_ws('|', version, title, changed_by), ' and ') FROM context.approved_history(p_id, p_limit)
$$;
-- What a list of versions says about each one, but not the text.
CREATE FUNCTION pg_temp.details(p_list text, p_id uuid) RETURNS text
LANGUAGE plpgsql AS $$
DECLARE
  got text;
BEGIN
  EXECUTE format('SELECT string_agg(concat_ws(''|'', version_id, version, changed_at, changed_by, actor_app, change_reason, title,
    ''fields:'' || changed_fields::text), E''\n'' ORDER BY version DESC) FROM %s', format(p_list, p_id)) INTO got;
  RETURN got;
END $$;
CREATE FUNCTION pg_temp.version_of(p_record uuid, p_version integer) RETURNS uuid
LANGUAGE sql SECURITY DEFINER AS $$
  SELECT id FROM context.record_versions WHERE record_id = p_record AND version = p_version
$$;

DO $$
DECLARE
  mom uuid := context.resolve_user_id('r_mom');
  dad uuid := context.resolve_user_id('r_dad');
  lee uuid := context.resolve_user_id('r_lee');
  bank uuid; scan uuid; other uuid; plain uuid; old uuid;
  attempt text;
  approved text;
  n bigint;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(mom);
  INSERT INTO context.circles (name) VALUES ('r_home');
  bank := context.add_record('document', 'r_mom', 'Bank', p_sensitive => true, p_sealed => pg_temp.seal('pin 1'));
  scan := context.add_record('file', 'r_mom', 'scan.txt', p_sensitive => true, p_sealed => pg_temp.seal('front'), p_mime => 'text/plain', p_checksum => pg_temp.blob('blurred'));
  other := context.add_record('document', 'r_mom', 'Other', p_sensitive => true, p_sealed => pg_temp.seal('pin 9'));
  plain := context.add_record('document', 'r_mom', 'Plain', 'text');
  old := uuidv7();
  PERFORM context.add_record('file', 'r_mom', 'old.txt', p_id => old, p_version => old, p_sensitive => true, p_sealed => pg_temp.seal('front'),
    p_mime => 'text/plain', p_checksum => pg_temp.blob('blurred'));
  PERFORM pg_temp.save(bank, p_body => 'pin 2');
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (bank, dad, 'write'), (scan, dad, 'write'), (other, dad, 'read'), (old, dad, 'read');
  PERFORM pg_temp.save(bank, p_body => 'pin 3');
  PERFORM pg_temp.replace_file(old, 'text/plain', pg_temp.blob('sharp')), pg_temp.replace_file(scan, 'text/plain', pg_temp.blob('sharp')), pg_temp.save(scan, p_title => 'front.txt', p_body => 'front side');

  -- Without an approval nothing comes back, also not with an open question or in the console.
  PERFORM pg_temp.assistant(dad, 'helper');
  PERFORM pg_temp.same('no approval', pg_temp.read(bank), NULL);
  PERFORM pg_temp.same('versions without an approval', pg_temp.versions(bank), NULL);
  PERFORM pg_temp.ask(ARRAY[bank]);
  PERFORM pg_temp.same('an open question', pg_temp.read(bank), NULL);
  PERFORM pg_temp.same('versions with an open question', pg_temp.versions(bank), NULL);
  PERFORM pg_temp.console(dad);
  PERFORM pg_temp.same('the console', pg_temp.read(bank), NULL);

  -- The approval opens this record, with the versions that the person can see, for this assistant.
  PERFORM pg_temp.assistant(dad, 'helper');
  PERFORM pg_temp.approve(bank, 'read'), pg_temp.approve(scan, 'read', 'until_ended'), pg_temp.approve(old, 'read');
  PERFORM pg_temp.same('current text', pg_temp.read(bank), '3|Bank|pin 3');
  PERFORM pg_temp.same('a version that Dad could see', pg_temp.read(bank, 2), '2|Bank|pin 2');
  PERFORM pg_temp.same('a version from before Dad got access', pg_temp.read(bank, 1), NULL);
  PERFORM pg_temp.same('the versions since Dad got access', pg_temp.versions(bank), '3|Bank|r_mom and 2|Bank|r_mom');
  PERFORM pg_temp.same('the newest version', pg_temp.versions(bank, 1), '3|Bank|r_mom');
  -- It says as much as the person's own history. What changed in version 2 is from before Dad got access.
  approved := pg_temp.details('context.approved_history(%L, 9)', bank);
  PERFORM pg_temp.same('versions that say what changed', (length(approved) - length(replace(approved, 'fields:{body}', '')))::text, '13');
  PERFORM pg_temp.console(dad);
  PERFORM pg_temp.same('the history of the person', approved, pg_temp.details('context.record_history WHERE record_id = %L', bank));
  PERFORM pg_temp.assistant(dad, 'helper');
  PERFORM pg_temp.same('the versions of a file', pg_temp.versions(scan), '3|front.txt|r_mom and 2|scan.txt|r_mom and 1|scan.txt|r_mom');
  PERFORM pg_temp.same('the versions of another record', pg_temp.versions(other), NULL);
  PERFORM pg_temp.same('the current version of a file', pg_temp.read(scan), '3|front.txt|front side|sharp');
  PERFORM pg_temp.same('an earlier version of a file', pg_temp.read(scan, 1), '1|scan.txt|front|blurred');
  PERFORM pg_temp.same('a version by its own ID', pg_temp.read(pg_temp.version_of(scan, 1), p_is_version => true), '1|scan.txt|front|blurred');
  PERFORM pg_temp.same('the first version of an old file, which has the ID of the file', pg_temp.read(old, p_is_version => true), '1|old.txt|front|blurred');
  PERFORM pg_temp.same('the current version of an old file', pg_temp.read(old), '2|old.txt|front|sharp');
  PERFORM pg_temp.same('another record', pg_temp.read(other), NULL);
  PERFORM pg_temp.same('a record that does not exist', pg_temp.read(uuidv7()), NULL);
  -- It does not open the tables, and reading is not changing.
  PERFORM pg_temp.same('rows of the text', (SELECT count(*)::text FROM context.record_texts WHERE record_id IN (bank, scan)), '0');
  PERFORM pg_temp.same('rows of versions', (SELECT count(*)::text FROM context.record_versions WHERE record_id IN (bank, scan)), '0');
  PERFORM pg_temp.same('rows of contents', (SELECT count(*)::text FROM context.blobs), '0');
  PERFORM pg_temp.same('a save with an approval to read', pg_temp.refusal(format('SELECT pg_temp.save(%L, p_body => ''x'')', bank)), '42501');
  PERFORM pg_temp.same('a new file with an approval to read',
    pg_temp.refusal(format('SELECT pg_temp.replace_file(%L, ''text/plain'', %L)', scan, pg_temp.blob('new'))), '42501');
  -- The sign-in must allow it, and only the assistant that asked has it.
  PERFORM pg_temp.assistant(dad, 'helper', 'context:read');
  PERFORM pg_temp.same('a file with a sign-in for notes', pg_temp.read(scan), NULL);
  PERFORM pg_temp.same('its versions with a sign-in for notes', pg_temp.versions(scan), NULL);
  PERFORM pg_temp.assistant(dad, 'helper', 'sources:read');
  PERFORM pg_temp.same('a document with a sign-in for connected accounts', pg_temp.read(bank), NULL);
  PERFORM pg_temp.assistant(dad, 'stranger');
  PERFORM pg_temp.same('another assistant', pg_temp.read(bank), NULL);
  PERFORM pg_temp.same('versions for another assistant', pg_temp.versions(bank), NULL);
  PERFORM pg_temp.assistant(mom, 'helper');
  PERFORM pg_temp.same('an assistant of another person', pg_temp.read(bank), NULL);
  PERFORM pg_temp.same('versions for an assistant of another person', pg_temp.versions(bank), NULL);

  -- An approval to edit changes the text and the contents. It cannot do what an owner does, also not for one.
  PERFORM pg_temp.assistant(mom, 'helper');
  PERFORM pg_temp.approve(bank, 'edit'), pg_temp.approve(scan, 'edit');
  PERFORM pg_temp.save(bank, 'Bank account', 'pin 4', '{money}', 'House'), pg_temp.replace_file(scan, 'text/plain', pg_temp.blob('new'));
  PERFORM pg_temp.same('after a save and a new file', pg_temp.read(bank) || ', ' || pg_temp.read(scan),
    '4|Bank account|pin 4, 4|front.txt|front side|new');
  FOREACH attempt IN ARRAY ARRAY[
    format('UPDATE context.records SET space = ''r_home'' WHERE id = %L', bank),
    format('INSERT INTO context.record_members (record_id, user_id, role) VALUES (%L, %L, ''read'')', bank, lee)
  ] LOOP
    BEGIN
      EXECUTE attempt;
      GET DIAGNOSTICS n = ROW_COUNT;
    EXCEPTION WHEN insufficient_privilege THEN n := 0;
    END;
    IF n > 0 THEN RAISE EXCEPTION 'FAIL: an approval to edit allowed %', attempt; END IF;
  END LOOP;
  -- Dad's approvals go on after these changes.
  PERFORM pg_temp.assistant(dad, 'helper');
  PERFORM pg_temp.same('after another title and version', pg_temp.read(bank), '4|Bank account|pin 4');
  -- They go on while the record is archived.
  PERFORM pg_temp.console(mom);
  UPDATE context.records SET archived_at = now() WHERE id = bank;
  PERFORM pg_temp.assistant(dad, 'helper');
  PERFORM pg_temp.same('archived', pg_temp.read(bank), '4|Bank account|pin 4');
  PERFORM pg_temp.console(mom);
  UPDATE context.records SET archived_at = NULL WHERE id = bank;
  PERFORM pg_temp.assistant(dad, 'helper');
  PERFORM pg_temp.same('restored', pg_temp.read(bank), '4|Bank account|pin 4');
  -- An earlier version in the trash is closed.
  RESET ROLE;
  UPDATE context.record_versions SET purge_at = now() + interval '1 day' WHERE record_id = bank AND version = 2;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.same('a version in the trash', pg_temp.read(bank, 2), NULL);
  PERFORM pg_temp.same('the list without the one in the trash', pg_temp.versions(bank), '4|Bank account|r_mom and 3|Bank|r_mom');

  -- The person ends one approval. Someone else cannot, and neither can the assistant.
  PERFORM pg_temp.same('an assistant ends an approval', pg_temp.refusal('SELECT context.end_approvals(''{}'')'), '42501');
  PERFORM pg_temp.console(dad);
  CREATE TEMP TABLE mine ON COMMIT DROP AS SELECT id, record_id, last_read_at FROM context.record_grants;
  PERFORM pg_temp.same('last read', (SELECT bool_and(last_read_at IS NOT NULL)::text FROM mine), 'true');
  PERFORM pg_temp.console(lee);
  PERFORM pg_temp.same('a stranger ends an approval', context.end_approvals(ARRAY(SELECT id FROM mine))::text, '0');
  PERFORM pg_temp.console(dad);
  PERFORM pg_temp.same('Dad ends an approval', context.end_approvals(ARRAY(SELECT id FROM mine WHERE record_id = bank))::text, '1');
  PERFORM pg_temp.assistant(dad, 'helper');
  PERFORM pg_temp.same('versions after the end', pg_temp.versions(bank), NULL);
  PERFORM pg_temp.same('after the end', concat_ws(', ', pg_temp.read(bank), pg_temp.read(scan)), '4|front.txt|front side|new');

  -- Every read of a document by the assistant is in the log, and of a file one for each version in 10 minutes. In the console, opening a version is one entry in 10 minutes, and only
  -- for a sensitive record that the person can see.
  PERFORM pg_temp.console(dad);
  UPDATE context.agents SET custom_name = 'private name' WHERE client_id = 'helper';
  PERFORM context.log_opened(pg_temp.version_of(bank, 4)), context.log_opened(pg_temp.version_of(bank, 4));
  PERFORM pg_temp.console(mom);
  PERFORM context.log_opened(pg_temp.version_of(plain, 1));
  PERFORM pg_temp.console(lee);
  FOR attempt IN SELECT format('SELECT context.log_opened(%L)', id)
    FROM (VALUES (pg_temp.version_of(bank, 4)), (uuidv7())) v (id) LOOP
    PERFORM pg_temp.same('a stranger logs a read', pg_temp.refusal(attempt), '42501');
  END LOOP;
  PERFORM pg_temp.console(dad);
  PERFORM pg_temp.same('a version from before the access', pg_temp.refusal(format('SELECT context.log_opened(%L)', pg_temp.version_of(bank, 1))), '42501');
  PERFORM pg_temp.assistant(dad, 'helper');
  PERFORM pg_temp.same('an assistant logs a read', pg_temp.refusal(format('SELECT context.log_opened(%L)', pg_temp.version_of(bank, 4))), '42501');

  -- Owners see who opened it. Nobody else does, and no assistant.
  PERFORM pg_temp.same('for an assistant', (SELECT count(*)::text FROM context.record_reads(bank)), '0');
  PERFORM pg_temp.console(dad);
  PERFORM pg_temp.same('for a writer', (SELECT count(*)::text FROM context.record_reads(bank)), '0');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('for the owner', (
    SELECT string_agg(concat_ws(' ', person, 'v' || version, actor_app, agent_name), ', ' ORDER BY read_at) FROM context.record_reads(bank)),
    'r_dad v3 helper helper, r_dad v2 helper helper, r_mom v4 helper helper, r_dad v4 helper helper, r_dad v4 helper helper, r_dad v4 helper helper, r_dad v4 console');
  PERFORM pg_temp.same('of a file', (
    SELECT string_agg(concat_ws(' ', person, 'v' || version, entries), ', ' ORDER BY person, version)
    FROM (SELECT person, version, count(*) AS entries FROM context.record_reads(scan) GROUP BY 1, 2) x),
    'r_dad v1 1, r_dad v3 1, r_dad v4 1, r_mom v4 1');
  RESET ROLE;
  UPDATE context.agents SET client_id = 'external-as', default_name = NULL, custom_name = NULL, fallback_name = false WHERE user_id = mom AND client_id = 'helper';
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.same('an app that cannot be identified', (
    SELECT string_agg(DISTINCT concat_ws(' ', person, CASE WHEN agent_id IS NULL THEN 'unknown' ELSE 'known' END), ', ')
    FROM context.record_reads(bank) WHERE actor_app = 'helper'), 'r_dad known, r_mom unknown');
  PERFORM pg_temp.same('of an ordinary record', (SELECT count(*)::text FROM context.record_reads(plain)), '0');
  -- An owner who joins later sees reads from then on. A new name of a person is shown, not one that was taken over.
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (bank, lee, 'owner');
  PERFORM pg_temp.console(lee);
  PERFORM pg_temp.same('from before the access', (SELECT count(*)::text FROM context.record_reads(bank)), '0');
  RESET ROLE;
  UPDATE context.users SET username = 'r_father' WHERE id = dad;
  INSERT INTO context.users (username) VALUES ('r_dad');
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('after a new name', (SELECT string_agg(DISTINCT person, ', ') FROM context.record_reads(bank)), 'r_father, r_mom');

  -- Two tokens of an app that cannot be identified have their own approvals. Reading uses one of them.
  PERFORM pg_temp.assistant(dad, 'external-as', p_token => 'first');
  PERFORM pg_temp.approve(other, 'read', 'ten_minutes');
  PERFORM pg_temp.assistant(dad, 'external-as', p_token => 'second');
  PERFORM pg_temp.approve(other, 'read', 'ten_minutes');
  PERFORM pg_temp.same('with the second token', pg_temp.read(other), '1|Other|pin 9');
  RESET ROLE;
  PERFORM pg_temp.same('the approval that was used', (
    SELECT string_agg(g.binding || CASE WHEN g.last_read_at IS NULL THEN ' new' ELSE ' used' END, ', ' ORDER BY g.binding)
    FROM context.record_grants g WHERE g.record_id = other), 'first new, second used');
END $$;
-- The pages of an ordinary scan, for an assistant that may only find files.
DO $$
DECLARE
  mom uuid := context.resolve_user_id('r_mom');
  dad uuid := context.resolve_user_id('r_dad');
  scan uuid;
  first uuid;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(mom);
  scan := context.add_record('file', 'r_mom', 'scan.pdf', p_mime => 'application/pdf', p_checksum => pg_temp.blob('pdf'));
  first := pg_temp.version_of(scan, 1);
  PERFORM pg_temp.page(scan, 2, 'second', 2), pg_temp.page(scan, 1, 'first', 2);
  PERFORM pg_temp.assistant(mom, 'finder');
  RESET ROLE;
  UPDATE context.agents SET level = 'find' WHERE user_id = mom AND client_id = 'finder';
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.same('pages without an approval', context.read_approved_pages(first), NULL);
  PERFORM pg_temp.approve(scan, 'read');
  PERFORM pg_temp.same('pages with an approval', context.read_approved_pages(first), E'first\n\nsecond');
  PERFORM pg_temp.same('the table stays closed', (SELECT count(*)::text FROM context.record_pages), '0');
  PERFORM pg_temp.assistant(dad, 'finder');
  PERFORM pg_temp.same('pages for another person', context.read_approved_pages(first), NULL);
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.replace_file(scan, 'application/pdf', pg_temp.blob('better pdf'));
  PERFORM pg_temp.assistant(mom, 'finder');
  PERFORM pg_temp.same('pages of an earlier version', context.read_approved_pages(first), NULL);
END $$;
ROLLBACK;
