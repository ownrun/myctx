-- What an assistant gets when it asks for records, and what the person can answer.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('q_mom'), ('q_dad');

DO $$
DECLARE
  mom uuid := context.resolve_user_id('q_mom');
  dad uuid := context.resolve_user_id('q_dad');
  passport uuid; visa uuid; scan uuid; old uuid; shopping uuid; hidden uuid; shared uuid;
  many uuid[];
  question uuid;
  later uuid;
  item record;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(dad);
  hidden := context.add_record('document', 'q_dad', 'Hidden', p_sensitive => true, p_sealed => pg_temp.seal(''));
  shared := context.add_record('document', 'q_dad', 'Shared', p_sensitive => true, p_sealed => pg_temp.seal(''));
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (shared, mom, 'read');
  PERFORM pg_temp.console(mom);
  passport := context.add_record('document', 'q_mom', 'Passport', p_sensitive => true, p_sealed => pg_temp.seal('Number 123'));
  visa := context.add_record('document', 'q_mom', 'Visa', p_sensitive => true, p_sealed => pg_temp.seal('Form'));
  scan := context.add_record('file', 'q_mom', 'Scan', p_sensitive => true, p_sealed => pg_temp.seal(''), p_mime => 'text/plain', p_checksum => pg_temp.blob('x'));
  old := context.add_record('document', 'q_mom', 'Old', p_sensitive => true, p_sealed => pg_temp.seal(''));
  UPDATE context.records SET archived_at = now() WHERE id = old;
  shopping := context.add_record('document', 'q_mom', 'Shopping');
  many := ARRAY(SELECT context.add_record('document', 'q_mom', 'Many ' || n, p_sensitive => true, p_sealed => pg_temp.seal('')) FROM generate_series(1, 21) n);

  -- Only an assistant asks, and for 1 to 20 records.
  PERFORM pg_temp.same('the console asks', pg_temp.refusal(format('SELECT context.ask_access(ARRAY[%L::uuid], NULL)', visa)), '42501');
  PERFORM pg_temp.assistant(mom, 'home');
  PERFORM pg_temp.same('21 records', pg_temp.refusal(format('SELECT context.ask_access(%L::uuid[], NULL)', many)), '22023');
  PERFORM pg_temp.same('no record', pg_temp.refusal('SELECT context.ask_access(NULL, NULL)'), '22023');

  -- One question holds all that need an answer. A record that the person cannot see looks like one that does not exist.
  PERFORM pg_temp.same('first question', pg_temp.ask(ARRAY[passport, scan, hidden, uuidv7()], ARRAY[visa, shared, old, shopping]),
    'Hidden not_found, Old archived, Passport pending, Scan pending, Shared not_allowed, Shopping approved, Visa pending, nothing not_found');
  SELECT DISTINCT a.question_id INTO STRICT question FROM context.ask_access(ARRAY[passport, scan], ARRAY[visa]) a;
  -- Asking again, also for less, gives the same question.
  SELECT DISTINCT a.question_id INTO STRICT later FROM context.ask_access(ARRAY[visa], NULL) a;
  PERFORM pg_temp.same('the same question', later::text, question::text);
  PERFORM pg_temp.same('one hour of waiting is not all', (
    SELECT bool_and(ends_at BETWEEN now() + interval '23 hours' AND now() + interval '25 hours')::text
    FROM context.ask_access(ARRAY[visa], NULL)), 'true');
  -- Something more is a new question, and the old one keeps the rest.
  SELECT DISTINCT a.question_id INTO STRICT later FROM context.ask_access(NULL, ARRAY[passport], 'To fix a letter') a;
  IF later = question THEN RAISE EXCEPTION 'FAIL: a question changed while the person could look at it'; END IF;
  RESET ROLE;
  PERFORM pg_temp.same('what each question holds', (
    SELECT string_agg(r.title || ' ' || g.asked || ' ' || g.why || CASE g.question_id WHEN later THEN ' (new)' ELSE '' END, ', ' ORDER BY r.title)
    FROM context.record_grants g JOIN context.records r ON r.id = g.record_id),
    'Passport edit To fix a letter (new), Scan read To help, Visa edit To help');
  SET LOCAL ROLE myctx_request;
  -- Asking for all of them makes one question again.
  SELECT DISTINCT a.question_id INTO STRICT question FROM context.ask_access(ARRAY[scan], ARRAY[passport, visa]) a;

  -- The assistant neither sees nor answers questions, and another person does not find them.
  PERFORM pg_temp.same('an assistant sees questions', (SELECT count(*)::text FROM context.record_grants), '0');
  PERFORM pg_temp.same('an assistant answers', pg_temp.refusal(format('SELECT context.answer_question(%L)', question)), '42501');
  PERFORM set_config('myctx.scopes', 'console:full', true);
  PERFORM pg_temp.same('an assistant with rights for the console answers',
    pg_temp.refusal(format('SELECT context.answer_question(%L)', question)), '42501');
  PERFORM pg_temp.console(dad);
  PERFORM pg_temp.same('another person sees questions', (SELECT count(*)::text FROM context.record_grants), '0');
  PERFORM pg_temp.same('another person answers', context.answer_question(question)::text, NULL);

  PERFORM pg_temp.console(mom);
  FOR item IN SELECT * FROM (VALUES
    ('a level that is none', format('ARRAY[%L::uuid]', visa), '{find}', '{one_day}'),
    ('a time that is none', format('ARRAY[%L::uuid]', visa), '{read}', '{one_month}'),
    ('no level', format('ARRAY[%L::uuid]', visa), '{}', '{one_day}'),
    ('too many times', format('ARRAY[%L::uuid]', visa), '{read}', '{one_day,one_day}'),
    ('two answers for one record', format('ARRAY[%L::uuid, %1$L]', visa), '{read,edit}', '{one_day,one_day}')
  ) c (what, records, levels, times) LOOP
    PERFORM pg_temp.same(item.what,
      pg_temp.refusal(format('SELECT context.answer_question(%L, %s, %L, %L)', question, item.records, item.levels, item.times)), '22023');
  END LOOP;

  -- The person decides about each record. What they do not name is denied, and other records are not touched.
  PERFORM pg_temp.same('the answer', context.answer_question(question, ARRAY[passport, visa, shared], '{read,edit,read}',
    '{ten_minutes,until_ended,one_day}')::text, ARRAY(SELECT unnest(ARRAY[passport, visa]) ORDER BY 1)::text);
  PERFORM pg_temp.same('a second answer', context.answer_question(question, ARRAY[scan], '{read}', '{one_day}')::text, NULL);
  PERFORM pg_temp.same('what the person sees', (
    SELECT string_agg(concat_ws(' ', r.title, g.level, CASE WHEN g.denied_at IS NOT NULL THEN 'denied' END,
      date_trunc('minute', g.ends_at - g.granted_at + interval '1 second')), ', ' ORDER BY r.title)
    FROM context.record_grants g JOIN context.records r ON r.id = g.record_id), 'Passport read 00:10:00, Scan denied, Visa edit');
  PERFORM pg_temp.assistant(mom, 'home');
  PERFORM pg_temp.same('after the answer', pg_temp.ask(ARRAY[passport, scan], ARRAY[visa]), 'Passport approved, Scan denied, Visa approved');
  PERFORM pg_temp.same('a denied record at another level', pg_temp.ask(NULL, ARRAY[scan]), 'Scan denied');
  PERFORM pg_temp.assistant(mom, 'other');
  PERFORM pg_temp.same('another assistant', pg_temp.ask(ARRAY[passport, scan]), 'Passport pending, Scan pending');

  -- While it may read, an assistant can ask to edit. No does not take away what it has.
  PERFORM pg_temp.assistant(mom, 'home');
  SELECT a.question_id INTO STRICT question FROM context.ask_access(NULL, ARRAY[passport]) a WHERE a.status = 'pending';
  PERFORM pg_temp.same('reading while a question is open', context.my_grant(passport), 'read');
  PERFORM pg_temp.console(mom);
  PERFORM context.answer_question(question);
  PERFORM pg_temp.assistant(mom, 'home');
  PERFORM pg_temp.same('reading after a denial to edit', pg_temp.ask(ARRAY[passport]) || ', ' || pg_temp.ask(NULL, ARRAY[passport]),
    'Passport approved, Passport denied');
  -- The person can let it ask again. The new answer replaces the old approval.
  PERFORM pg_temp.console(mom);
  PERFORM context.end_denials((SELECT agent_id FROM context.agents WHERE user_id = mom AND client_id = 'home'));
  PERFORM pg_temp.assistant(mom, 'home');
  PERFORM pg_temp.same('asking again', pg_temp.ask(ARRAY[scan], ARRAY[passport]), 'Passport pending, Scan pending');
  SELECT DISTINCT a.question_id INTO STRICT question FROM context.ask_access(ARRAY[scan], ARRAY[passport]) a;
  PERFORM pg_temp.console(mom);
  PERFORM context.answer_question(question, ARRAY[passport], '{edit}', '{one_day}');
  PERFORM pg_temp.same('one approval for one record', (
    SELECT string_agg(g.level, ',') FROM context.record_grants g JOIN context.agents a USING (user_id, agent_id)
    WHERE record_id = passport AND a.client_id = 'home'), 'edit');

  -- A denial, an approval and a question last as long as they say.
  RESET ROLE;
  UPDATE context.record_grants SET answer_until = now() - interval '1 second' WHERE denied_at IS NOT NULL;
  UPDATE context.record_grants SET ends_at = now() - interval '1 second' WHERE ends_at IS NOT NULL;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('what is over is not shown', (SELECT count(*)::text FROM context.record_grants WHERE level IS NOT NULL OR denied_at IS NOT NULL), '1');
  PERFORM pg_temp.assistant(mom, 'home');
  PERFORM pg_temp.same('after the time is over', pg_temp.ask(ARRAY[passport, scan, visa]), 'Passport pending, Scan pending, Visa approved');
  SELECT DISTINCT a.question_id INTO STRICT question FROM context.ask_access(ARRAY[passport, scan], NULL) a;
  RESET ROLE;
  UPDATE context.record_grants SET answer_until = now() - interval '1 second' WHERE question_id = question;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('an answer after one day', context.answer_question(question, ARRAY[scan], '{read}', '{one_day}')::text, NULL);

  -- An approval cannot replace the sign-in.
  PERFORM pg_temp.assistant(mom, 'home', 'context:read');
  PERFORM pg_temp.same('a sign-in for notes', pg_temp.ask(ARRAY[scan, passport], ARRAY[visa]), 'Passport pending, Scan not_allowed, Visa not_allowed');
  PERFORM pg_temp.assistant(mom, 'home', 'vault:read');
  PERFORM pg_temp.same('a sign-in for files', pg_temp.ask(ARRAY[scan, passport]), 'Passport not_found, Scan pending');
  PERFORM pg_temp.assistant(mom, 'home', 'sources:read');
  PERFORM pg_temp.same('a sign-in for connected accounts', pg_temp.ask(ARRAY[scan, passport]), 'Passport not_found, Scan not_found');

  -- A level below what an ordinary record needs is a reason to ask too.
  RESET ROLE;
  UPDATE context.agents SET level = 'read' WHERE user_id = mom AND client_id = 'home';
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.assistant(mom, 'home');
  PERFORM pg_temp.same('ordinary, level read', pg_temp.ask(ARRAY[shopping]) || ', ' || pg_temp.ask(NULL, ARRAY[shopping]),
    'Shopping approved, Shopping pending');

  -- An app that cannot be identified: 10 minutes for the token that asked. A denial holds for all of them.
  PERFORM pg_temp.assistant(mom, 'external-as', p_token => 'first');
  SELECT DISTINCT a.question_id INTO STRICT question FROM context.ask_access(ARRAY[passport, scan], NULL) a;
  PERFORM pg_temp.assistant(mom, 'external-as', p_token => 'second');
  SELECT DISTINCT a.question_id INTO STRICT later FROM context.ask_access(ARRAY[passport, scan], NULL) a;
  IF later = question THEN RAISE EXCEPTION 'FAIL: two tokens share a question'; END IF;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('one day for an unknown app',
    pg_temp.refusal(format('SELECT context.answer_question(%L, ARRAY[%L::uuid], ''{read}'', ''{one_day}'')', question, passport)), '22023');
  PERFORM pg_temp.same('10 minutes', context.answer_question(question, ARRAY[passport], '{read}', '{ten_minutes}')::text, ARRAY[passport]::text);
  PERFORM pg_temp.assistant(mom, 'external-as', p_token => 'second');
  PERFORM pg_temp.same('another token', pg_temp.ask(ARRAY[passport, scan]), 'Passport pending, Scan denied');
  PERFORM pg_temp.assistant(mom, 'external-as', p_token => 'first');
  PERFORM pg_temp.same('the same token', pg_temp.ask(ARRAY[passport, scan]), 'Passport approved, Scan denied');
  PERFORM set_config('myctx.secret_client', '', true);
  PERFORM pg_temp.same('no token', pg_temp.refusal(format('SELECT context.ask_access(ARRAY[%L::uuid], NULL)', passport)), '42501');

  -- 20 questions in 10 minutes for each assistant, also if each takes over the records of the one before.
  PERFORM pg_temp.assistant(mom, 'busy');
  PERFORM pg_temp.same('questions', (SELECT bool_or(pg_temp.ask(many[:n]) LIKE '%rate%') FROM generate_series(1, 20) n)::text, 'false');
  PERFORM pg_temp.same('one question too many', pg_temp.ask(ARRAY[many[21], many[1]]), 'Many 1 pending, Many 21 rate_limited');
  PERFORM pg_temp.assistant(mom, 'calm');
  PERFORM pg_temp.same('another assistant is not limited', (pg_temp.ask(many[:20]) LIKE '%rate%')::text, 'false');

  -- An answer allows no more than what is still possible then.
  PERFORM pg_temp.console(dad);
  UPDATE context.record_members SET role = 'write' WHERE record_id = shared AND user_id = mom;
  PERFORM pg_temp.assistant(mom, 'late');
  SELECT DISTINCT a.question_id INTO STRICT question FROM context.ask_access(ARRAY[scan], ARRAY[passport, shared]) a;
  PERFORM pg_temp.console(dad);
  UPDATE context.record_members SET role = 'read' WHERE record_id = shared AND user_id = mom;
  PERFORM pg_temp.console(mom);
  UPDATE context.records SET archived_at = now() WHERE id = passport;
  PERFORM pg_temp.same('an answer after the rights changed', context.answer_question(question, ARRAY[scan, passport, shared],
    '{read,edit,edit}', '{one_day,one_day,one_day}')::text, (SELECT array_agg(x ORDER BY x) FROM unnest(ARRAY[scan, passport]) x)::text);
  -- The sign-in counts too, but only while a token is valid. The next one can have other rights.
  FOR item IN SELECT * FROM (VALUES
    ('notes', 'context:read', 'edit', false, false), ('notes', 'context:read', 'read', false, true),
    ('expired', 'context:read', 'edit', true, true), ('writer', 'context:read,context:write', 'edit', false, true)
  ) c (app, scopes, level, expired, works) LOOP
    PERFORM pg_temp.assistant(mom, item.app || item.level, item.scopes);
    SELECT a.question_id INTO STRICT question FROM context.ask_access(ARRAY[visa], NULL) a;
    RESET ROLE;
    UPDATE context.agent_scopes SET expires_at = now() WHERE item.expired AND agent_id = current_setting('myctx.agent_id');
    SET LOCAL ROLE myctx_request;
    PERFORM pg_temp.console(mom);
    PERFORM pg_temp.same(format('%s to an app with %s, expired %s', item.level, item.scopes, item.expired),
      (visa = ANY(context.answer_question(question, ARRAY[visa], ARRAY[item.level], '{one_day}')))::text, item.works::text);
  END LOOP;

  -- It can ask to read an archived record, and the person can allow it.
  PERFORM pg_temp.assistant(mom, 'attic');
  SELECT DISTINCT a.question_id INTO STRICT later FROM context.ask_access(ARRAY[old], NULL) a WHERE a.status = 'pending';
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('an archived record', context.answer_question(later, ARRAY[old], '{read}', '{one_day}')::text, ARRAY[old]::text);
  PERFORM pg_temp.assistant(mom, 'attic');
  PERFORM pg_temp.same('read, but not edit', pg_temp.ask(ARRAY[old]) || ', ' || pg_temp.ask(NULL, ARRAY[old]), 'Old approved, Old archived');
  PERFORM pg_temp.same('read', (SELECT title FROM context.read_approved(old)), 'Old');

  -- The log says what happened, and holds no titles, words of the assistant or tokens.
  RESET ROLE;
  IF (SELECT array_agg(DISTINCT action::text) FROM mcp.auth_audit_log WHERE user_id = mom AND action LIKE 'approval.%')
     <> '{approval.allow,approval.ask,approval.ask_again,approval.deny}' THEN RAISE EXCEPTION 'FAIL: missing events'; END IF;
  IF EXISTS (SELECT FROM mcp.auth_audit_log WHERE user_id = mom AND details::text ~ 'Passport|To help|To fix|first|second')
     OR EXISTS (SELECT FROM mcp.auth_audit_log WHERE action LIKE 'approval.%' AND NOT details ?& '{record_id,question_id,level,agent_id,client_id}') THEN
    RAISE EXCEPTION 'FAIL: the log says too much or too little';
  END IF;
END $$;
ROLLBACK;
