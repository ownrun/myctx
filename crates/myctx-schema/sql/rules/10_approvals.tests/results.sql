-- What an assistant learns about a request that it made, and what a denial stops.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('s_mom'), ('s_dad');

-- Ask for something, and get the ID of the request.
CREATE FUNCTION pg_temp.want(p_action jsonb, p_records uuid[], p_circle text DEFAULT null) RETURNS uuid
LANGUAGE sql AS $$
  SELECT request_id FROM context.ask_action(p_action || jsonb_build_object('ids', p_records), p_records, p_circle, 'To help')
$$;
CREATE FUNCTION pg_temp.status(p_action jsonb, p_records uuid[], p_circle text DEFAULT null) RETURNS text
LANGUAGE sql AS $$
  SELECT status FROM context.ask_action(p_action || jsonb_build_object('ids', p_records), p_records, p_circle, 'To help', false)
$$;
CREATE FUNCTION pg_temp.result(p_request uuid) RETURNS text
LANGUAGE sql AS $$
  SELECT concat_ws(' ', status, records, files_left_out) FROM context.request_result(p_request)
$$;
-- Change the row as nobody else can.
CREATE FUNCTION pg_temp.older(p_request uuid, p_by interval) RETURNS void
LANGUAGE sql SECURITY DEFINER AS $$
  UPDATE context.action_requests SET answer_until = answer_until - p_by WHERE id = p_request
$$;
CREATE FUNCTION pg_temp.agent(p_name text) RETURNS text
LANGUAGE sql SECURITY DEFINER AS $$
  SELECT agent_id FROM context.agents WHERE client_id = p_name
$$;
-- Whether a request that the caller made up is open. It names Mom and her assistant.
CREATE FUNCTION pg_temp.moms(p_records uuid[], p_revisions integer[]) RETURNS context.action_requests
LANGUAGE sql SECURITY DEFINER AS $$
  SELECT jsonb_populate_record(NULL::context.action_requests, jsonb_build_object(
    'user_id', a.user_id, 'agent_id', a.agent_id, 'access_revision', a.access_revision, 'records', p_records,
    'revisions', p_revisions, 'action', '{"do":"mark_ordinary"}'::jsonb, 'answer_until', now() + interval '1 day'))
  FROM context.agents a WHERE a.client_id = 'bot' AND a.user_id = context.resolve_user_id('s_mom')
$$;
CREATE FUNCTION pg_temp.made_up(p_records uuid[], p_revisions integer[]) RETURNS text
LANGUAGE sql AS $$
  SELECT context.request_open(pg_temp.moms(p_records, p_revisions))::text
$$;
CREATE FUNCTION pg_temp.stored(p_request uuid) RETURNS text
LANGUAGE sql SECURITY DEFINER AS $$
  SELECT (to_jsonb(q) - 'why')::text FROM context.action_requests q WHERE id = p_request
$$;

DO $$
DECLARE
  mom uuid := context.resolve_user_id('s_mom');
  dad uuid := context.resolve_user_id('s_dad');
  bank uuid; visa uuid; scan uuid; far uuid; joint uuid;
  asked uuid; other uuid;
  n integer;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(mom);
  INSERT INTO context.circles (name) VALUES ('home'), ('away');
  bank := context.add_record('document', 's_mom', 'Bank', p_sensitive => true, p_sealed => pg_temp.seal('zqtext'));
  visa := context.add_record('document', 's_mom', 'Visa', p_sensitive => true, p_sealed => pg_temp.seal('6'));
  scan := context.add_record('document', 's_mom', 'Scan');
  far := context.add_record('document', 's_mom', 'Far');

  -- Only the assistant that asked learns something, whether or not the request exists.
  PERFORM pg_temp.assistant(mom, 'bot');
  asked := pg_temp.want('{"do":"restore"}', ARRAY[bank, visa]);
  PERFORM pg_temp.same('it waits', (SELECT status FROM context.request_result(asked)), 'pending');
  PERFORM pg_temp.same('nothing', pg_temp.result(gen_random_uuid()), NULL);
  PERFORM pg_temp.assistant(mom, 'another');
  PERFORM pg_temp.same('another assistant', pg_temp.result(asked), NULL);
  PERFORM pg_temp.assistant(dad, 'bot');
  PERFORM pg_temp.same('the assistant of somebody else', pg_temp.result(asked), NULL);
  -- Nobody finds out with a request that they made up if somebody else has a record.
  PERFORM pg_temp.console(dad);
  PERFORM pg_temp.same('a record of somebody else', pg_temp.made_up(ARRAY[bank], '{1}'), 'false');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('her own record', pg_temp.made_up(ARRAY[bank], '{1}'), 'true');
  PERFORM pg_temp.same('a record that is gone', pg_temp.made_up(ARRAY[bank, uuidv7()], '{1}'), 'false');
  PERFORM pg_temp.same('the console', pg_temp.result(asked), NULL);

  -- The result has the revisions from after the change. The console writes it, and only while it answers.
  PERFORM context.answer_request(asked, true);
  UPDATE context.records SET archived_at = now() WHERE id = bank;
  PERFORM pg_temp.assistant(mom, 'bot');
  PERFORM context.finish_request(asked, ARRAY[bank], ARRAY[scan]);
  PERFORM pg_temp.same('an assistant cannot write it', (SELECT files_left_out::text FROM context.request_result(asked)), '[]');
  PERFORM pg_temp.console(mom);
  PERFORM context.finish_request(asked, ARRAY[visa], ARRAY[scan, far], p_kept => ARRAY[visa, bank], p_files_stuck => ARRAY[far]);
  PERFORM pg_temp.same('no text is stored', (pg_temp.stored(asked) ~ 'zqtext|Bank|Visa|Scan')::text, 'false');
  PERFORM pg_temp.assistant(mom, 'bot');
  FOR n IN 1..2 LOOP
    PERFORM pg_temp.same('allowed ' || n, pg_temp.result(asked), format(
      'done [{"id": "%s", "kind": "document", "title": "Bank", "changed": true, "revision": 2}, '
      '{"id": "%s", "kind": "document", "title": "Visa", "changed": false, "revision": 1}] '
      '[{"id": "%s", "title": "Far", "sensitive": false, "cannot_change": true}, {"id": "%s", "title": "Scan", "sensitive": false}]', bank, visa, far, scan));
  END LOOP;
  PERFORM pg_temp.same('who keeps a higher role', (SELECT kept::text FROM context.request_result(asked)), ARRAY[visa, bank]::text);
  -- The same assistant with a sign-in for files, for documents or for neither.
  PERFORM pg_temp.assistant(mom, 'bot', 'vault:read,vault:write,sharing:write');
  PERFORM pg_temp.same('documents for a token for files', pg_temp.result(asked), NULL);
  PERFORM pg_temp.assistant(mom, 'bot', 'sources:read');
  PERFORM pg_temp.same('documents for a token for sources', pg_temp.result(asked), NULL);
  PERFORM pg_temp.assistant(mom, 'bot', 'context:read');
  PERFORM pg_temp.same('documents for a token for documents', (pg_temp.result(asked) IS NOT NULL)::text, 'true');
  -- With new limits it still gets the result, but no title of what it cannot find now.
  PERFORM pg_temp.console(mom);
  PERFORM context.set_agent_access(agent_id, access_revision, true, 'find', ARRAY[visa, scan], '{}')
    FROM context.agents WHERE client_id = 'bot';
  PERFORM pg_temp.assistant(mom, 'bot');
  PERFORM pg_temp.same('with new limits', pg_temp.result(asked), format(
    'done [{"id": "%s"}, {"id": "%s", "kind": "document", "title": "Visa", "changed": false, "revision": 1}] '
    '[{"id": "%s", "title": "Scan", "sensitive": false}]', bank, visa, scan));
  PERFORM pg_temp.same('and of what it finds', (SELECT kept::text FROM context.request_result(asked)), ARRAY[visa]::text);
  PERFORM pg_temp.older(asked, interval '23 hours 59 minutes');
  PERFORM pg_temp.same('at the end of the day', (pg_temp.result(asked) IS NOT NULL)::text, 'true');
  PERFORM pg_temp.older(asked, interval '1 minute');
  PERFORM pg_temp.same('after a day', pg_temp.result(asked), NULL);

  -- A deletion says until when an owner can restore it, and of the record only the ID.
  PERFORM pg_temp.assistant(mom, 'bin');
  asked := pg_temp.want('{"do":"delete"}', ARRAY[far]);
  PERFORM pg_temp.same('an assistant deletes', pg_temp.refusal(format('SELECT context.move_to_trash(%L, 1, 3)', far)), '42501');
  PERFORM pg_temp.console(mom);
  PERFORM context.answer_request(asked, true);
  PERFORM context.finish_request(asked, '{}', '{}', context.move_to_trash(far, 1, 3));
  PERFORM pg_temp.assistant(mom, 'bin');
  PERFORM pg_temp.same('after deleting', pg_temp.result(asked), format('done [{"id": "%s"}] []', far));
  PERFORM pg_temp.same('the last day', (SELECT (purge_at BETWEEN now() + interval '3 days' AND now() + interval '73 hours')::text
    FROM context.request_result(asked)), 'true');
  PERFORM pg_temp.console(mom);
  PERFORM context.restore_from_trash(far);

  -- A record that changed since the assistant asked cannot become ordinary or be deleted any more. Other changes do
  -- not care.
  PERFORM pg_temp.assistant(mom, 'late');
  asked := pg_temp.want('{"do":"mark_ordinary"}', ARRAY[visa]);
  other := pg_temp.want('{"do":"leave"}', ARRAY[visa]);
  PERFORM pg_temp.want('{"do":"delete"}', ARRAY[visa]);
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('both wait', (SELECT count(*)::text FROM context.action_requests
    WHERE id IN (asked, other) OR action ->> 'do' = 'delete'), '3');
  UPDATE context.records SET archived_at = now() WHERE id = visa;
  UPDATE context.records SET archived_at = NULL WHERE id IN (bank, visa);
  PERFORM pg_temp.same('one waits', (SELECT string_agg(id::text, ' ') FROM context.action_requests
    WHERE id IN (asked, other) OR action ->> 'do' = 'delete'), other::text);
  PERFORM pg_temp.same('allow what changed', context.answer_request(asked, true)::text, NULL);
  PERFORM pg_temp.assistant(mom, 'late');
  PERFORM pg_temp.same('its result', pg_temp.result(asked), NULL);
  PERFORM pg_temp.same('ask about the new one', (pg_temp.want('{"do":"mark_ordinary"}', ARRAY[visa]) <> asked)::text, 'true');

  -- It also ends when the person gives the record up, for her and for the assistant.
  PERFORM pg_temp.console(dad);
  joint := context.add_record('document', 's_dad', 'Joint');
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (joint, mom, 'owner');
  PERFORM pg_temp.assistant(mom, 'left');
  asked := pg_temp.want('{"do":"mark_ordinary"}', ARRAY[joint]);
  PERFORM pg_temp.same('while she owns it', (SELECT status FROM context.request_result(asked)), 'pending');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('she sees it', (SELECT count(*)::text FROM context.action_requests WHERE id = asked), '1');
  DELETE FROM context.record_members WHERE record_id = joint AND user_id = mom;
  PERFORM pg_temp.same('she no longer sees it', (SELECT count(*)::text FROM context.action_requests WHERE id = asked), '0');
  PERFORM pg_temp.assistant(mom, 'left');
  PERFORM pg_temp.same('after she left', pg_temp.result(asked), NULL);

  -- A request remembers the person. Somebody else who takes the name gets nothing.
  PERFORM pg_temp.assistant(mom, 'names');
  asked := pg_temp.want('{"do":"share","with":{"member":["s_dad","read"]}}', ARRAY[bank]);
  other := pg_temp.want('{"do":"unshare","with":{"member":"s_dad"}}', ARRAY[bank]);
  PERFORM pg_temp.want('{"do":"set_member_role","member":"s_dad"}', ARRAY[bank]);
  PERFORM pg_temp.want('{"do":"move","space":"s_mom"}', ARRAY[bank]);
  PERFORM pg_temp.same('names are not stored', (pg_temp.stored(asked) ~ 's_dad')::text, 'false');
  RESET ROLE;
  UPDATE context.users SET username = 's_father' WHERE id = dad;
  UPDATE context.users SET username = 's_mother' WHERE id = mom;
  INSERT INTO context.users (username) VALUES ('s_dad');
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('the new names', (SELECT string_agg((context.request_action(q) - 'ids' - 'do')::text, ' ' ORDER BY asked_at)
    FROM context.action_requests q JOIN context.agents a USING (user_id, agent_id) WHERE a.client_id = 'names'),
    '{"with": {"member": ["s_father", "read"]}} {"with": {"member": "s_father"}} {"member": "s_father"} {"space": "s_mother"}');
  PERFORM pg_temp.assistant(mom, 'names');
  PERFORM pg_temp.same('the same person', pg_temp.want('{"do":"share","with":{"member":["s_father","read"]}}', ARRAY[bank])::text, asked::text);
  PERFORM pg_temp.same('another person is another request',
    pg_temp.status('{"do":"share","with":{"member":["s_dad","read"]}}', ARRAY[bank]), 'new');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('allowed for the person', context.answer_request(asked, true) #>> '{with,member,0}', 's_father');

  -- A denial counts for the same record, no matter if for an approval or a click.
  PERFORM pg_temp.assistant(mom, 'denied');
  asked := pg_temp.want('{"do":"leave"}', ARRAY[bank]);
  other := (SELECT question_id FROM context.ask_access(ARRAY[visa], '{}'));
  PERFORM pg_temp.console(mom);
  PERFORM context.answer_request(asked, false);
  PERFORM context.answer_question(other);
  PERFORM pg_temp.assistant(mom, 'denied');
  PERFORM pg_temp.same('a denied click', (SELECT status FROM context.request_result(asked)), 'denied');
  PERFORM pg_temp.same('no approval after a denied click', pg_temp.ask(ARRAY[bank]), 'Bank denied');
  PERFORM pg_temp.same('for a day', (SELECT (ends_at > now() + interval '23 hours')::text FROM context.ask_access(ARRAY[bank], '{}')), 'true');
  PERFORM pg_temp.same('no click after a denied approval', pg_temp.status('{"do":"restore"}', ARRAY[visa]), 'denied');
  PERFORM pg_temp.same('another record', pg_temp.status('{"do":"restore"}', ARRAY[scan]), 'new');
  PERFORM pg_temp.assistant(mom, 'another');
  PERFORM pg_temp.same('another assistant asks', pg_temp.status('{"do":"restore"}', ARRAY[bank]), 'new');
  -- The person ends all denials at once, and nobody else does.
  PERFORM pg_temp.same('an assistant ends them', pg_temp.refusal(
    format('SELECT context.end_denials(%L)', current_setting('myctx.agent_id'))), '42501');
  PERFORM pg_temp.console(dad);
  PERFORM pg_temp.same('somebody else', context.end_denials(pg_temp.agent('denied'))::text, '0');
  -- One that is over already does not count.
  RESET ROLE;
  INSERT INTO context.action_requests (user_id, agent_id, access_revision, action, records, denied_at, answer_until)
    SELECT mom, agent_id, access_revision, '{"do":"leave"}', ARRAY[far], now(), now() FROM context.agents WHERE client_id = 'denied';
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('the person sees them', (SELECT count(*)::text FROM context.action_requests WHERE denied_at IS NOT NULL), '1');
  PERFORM pg_temp.same('the person', context.end_denials(pg_temp.agent('denied'))::text, '2');
  PERFORM pg_temp.assistant(mom, 'denied');
  PERFORM pg_temp.same('ask again', pg_temp.ask(ARRAY[bank]) || ' ' || pg_temp.status('{"do":"restore"}', ARRAY[visa]), 'Bank pending new');
  PERFORM pg_temp.same('the denied request is gone', pg_temp.result(asked), NULL);

  -- 5 links can wait, no matter of which kind.
  PERFORM pg_temp.assistant(mom, 'many');
  PERFORM pg_temp.want('{"do":"leave"}', ARRAY[bank]), pg_temp.want('{"do":"leave"}', ARRAY[visa]), pg_temp.want('{"do":"leave"}', ARRAY[scan]);
  PERFORM pg_temp.same('the 4th', pg_temp.ask(ARRAY[bank]), 'Bank pending');
  PERFORM pg_temp.same('the 5th', pg_temp.ask(ARRAY[visa]), 'Visa pending');
  PERFORM pg_temp.same('the 6th approval', pg_temp.ask('{}', ARRAY[scan]), 'Scan approved');
  PERFORM pg_temp.same('the 6th for a sensitive one', pg_temp.ask('{}', ARRAY[visa]), 'Visa rate_limited');
  PERFORM pg_temp.same('the 6th click', pg_temp.status('{"do":"leave"}', ARRAY[far]), 'rate_limited');
  PERFORM pg_temp.same('one that waits', pg_temp.status('{"do":"leave"}', ARRAY[scan]), 'pending');

  -- After 5 denials in a day it cannot ask for anything. A page where the person allowed something is not one of them.
  PERFORM pg_temp.assistant(mom, 'pushy');
  other := (SELECT question_id FROM context.ask_access(ARRAY[bank, visa], '{}') LIMIT 1);
  PERFORM pg_temp.console(mom);
  PERFORM context.answer_question(other, ARRAY[bank], '{read}', '{one_day}');
  PERFORM pg_temp.assistant(mom, 'pushy');
  other := pg_temp.want('{"do":"test_6"}', '{}');
  FOR n IN 1..5 LOOP
    PERFORM pg_temp.assistant(mom, 'pushy');
    PERFORM pg_temp.same('before denial ' || n, pg_temp.status('{"do":"restore"}', ARRAY[far]), 'new');
    asked := pg_temp.want(jsonb_build_object('do', 'test_' || n), '{}');
    PERFORM pg_temp.console(mom);
    PERFORM context.answer_request(asked, false);
  END LOOP;
  PERFORM pg_temp.assistant(mom, 'pushy');
  PERFORM pg_temp.same('a click', pg_temp.status('{"do":"restore"}', ARRAY[far]), 'denied');
  PERFORM pg_temp.same('its own rights', pg_temp.status(jsonb_build_object('do', 'set_assistant_access', 'assistant',
    current_setting('myctx.agent_id')), '{}'), 'denied');
  PERFORM pg_temp.same('an approval', pg_temp.ask(ARRAY[bank], ARRAY[visa]), 'Bank approved, Visa denied');
  RESET ROLE;
  -- The pause counts from the last denial, not from the first.
  UPDATE context.agents SET denials = ARRAY(SELECT x - interval '23 hours' FROM unnest(denials) x ORDER BY x) WHERE client_id = 'pushy';
  UPDATE context.action_requests SET answer_until = now() WHERE denied_at IS NOT NULL;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.assistant(mom, 'pushy');
  PERFORM pg_temp.same('almost a day later', pg_temp.status('{"do":"restore"}', ARRAY[far]), 'denied');
  -- One more denial during the pause does not end it, although the last 5 are then further apart.
  RESET ROLE;
  UPDATE context.agents SET denials = ARRAY(SELECT clock_timestamp() - x * interval '1 hour' FROM unnest('{25,25,25,25,2}'::integer[]) x)
    WHERE client_id = 'pushy';
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(mom);
  PERFORM context.answer_request(other, false);
  PERFORM pg_temp.assistant(mom, 'pushy');
  PERFORM pg_temp.same('a denial during the pause', pg_temp.status('{"do":"restore"}', ARRAY[far]), 'denied');
  RESET ROLE;
  UPDATE context.agents SET denials[1] = denials[1] - interval '1 day' WHERE client_id = 'pushy';
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.assistant(mom, 'pushy');
  PERFORM pg_temp.same('5 denials in more than a day', pg_temp.status('{"do":"restore"}', ARRAY[far]), 'new');
  RESET ROLE;
  UPDATE context.agents SET denials[1] = denials[5] WHERE client_id = 'pushy';
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(mom);
  PERFORM context.end_denials(pg_temp.agent('pushy'));
  PERFORM pg_temp.assistant(mom, 'pushy');
  PERFORM pg_temp.same('the person ends the pause', pg_temp.status('{"do":"restore"}', ARRAY[far]), 'new');
END $$;
ROLLBACK;
