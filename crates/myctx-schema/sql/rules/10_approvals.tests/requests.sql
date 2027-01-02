-- What an assistant gets when it asks the person for a change, and what the person can answer.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/assistants.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('r_mom'), ('r_dad');

CREATE FUNCTION pg_temp.want(p_do text, p_records uuid[], p_circle text DEFAULT null) RETURNS text
LANGUAGE sql AS $$
  SELECT status FROM context.ask_action(
    jsonb_build_object('do', p_do, 'ids', p_records, 'circle', p_circle), p_records, p_circle, 'To help')
$$;
CREATE FUNCTION pg_temp.request(p_do text) RETURNS uuid
LANGUAGE sql SECURITY DEFINER AS $$
  SELECT id FROM context.action_requests WHERE action ->> 'do' = p_do ORDER BY asked_at DESC LIMIT 1
$$;

DO $$
DECLARE
  mom uuid := context.resolve_user_id('r_mom');
  dad uuid := context.resolve_user_id('r_dad');
  bank uuid; visa uuid; dads uuid; scan uuid;
  attic uuid[];
  asked uuid;
  item record;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(dad);
  dads := context.add_record('document', 'r_dad', 'Hidden', p_sensitive => true, p_sealed => pg_temp.seal(''));
  PERFORM pg_temp.console(mom);
  INSERT INTO context.circles (name, created_by) VALUES ('family', mom);
  bank := context.add_record('document', 'r_mom', 'Bank', p_sensitive => true, p_sealed => pg_temp.seal('5'));
  visa := context.add_record('document', 'r_mom', 'Visa', p_sensitive => true, p_sealed => pg_temp.seal('6'));
  scan := context.add_record('file', 'r_mom', 'scan', p_mime => 'text/plain', p_checksum => pg_temp.blob('x'));
  PERFORM pg_temp.same('the console asks', pg_temp.refusal(format('SELECT pg_temp.want(''share'', ARRAY[%L::uuid])', bank)), '42501');

  -- The sign-in, the settings and the person must allow the same with an ordinary record.
  FOR item IN SELECT * FROM (VALUES
      ('share', bank, 'home', 'context:read,context:write,sharing:write', 'allowed'),
      ('share', bank, 'home', 'context:read,context:write', '42501'),
      ('share', dads, 'home', 'context:read,context:write,sharing:write', '42501'),
      ('mark_ordinary', bank, 'home', 'context:read,context:write', 'allowed'),
      ('delete', bank, 'bin', 'context:read,context:write', 'allowed'),
      ('delete', bank, 'bin', 'context:read,sharing:write', '42501'),
      ('delete', scan, 'bin', 'context:read,context:write', '42501'),
      ('delete', dads, 'bin', 'context:read,context:write', '42501')
    ) c (what, record, app, scopes, expected) LOOP
    PERFORM pg_temp.assistant(mom, item.app, item.scopes);
    PERFORM pg_temp.same(item::text, pg_temp.refusal(format('SELECT pg_temp.want(%L, ARRAY[%L::uuid])', item.what, item.record)), item.expected);
  END LOOP;

  -- A change of a circle needs the scopes for documents and files, but leaving one does not.
  FOR item IN SELECT * FROM (VALUES
      ('add_circle_member', 'context:read,context:write,vault:read,vault:write,sharing:write', 'allowed'),
      ('add_circle_member', 'context:read,context:write,vault:read,sharing:write', '42501'),
      ('restore_circle', 'context:read,vault:read,vault:write,sharing:write', '42501'),
      ('join_ownership', 'context:read,context:write,sharing:write', '42501'),
      ('leave_circle', 'context:read,context:write,sharing:write', 'allowed'),
      ('leave_circle', 'context:read,context:write,vault:read,vault:write', '42501')
    ) c (what, scopes, expected) LOOP
    PERFORM pg_temp.assistant(mom, 'circles', item.scopes);
    PERFORM pg_temp.same(item::text, pg_temp.refusal(format('SELECT context.ask_action(%L, ''{}'', ''family'', NULL, false)',
      jsonb_build_object('do', item.what))), item.expected);
  END LOOP;

  -- One record of a kind that the assistant may not change refuses the whole request, also beside a sensitive one.
  FOR item IN SELECT * FROM (VALUES
      ('context:read,context:write,vault:read,sharing:write', 'edit', '42501'),
      ('context:read,vault:read,vault:write,sharing:write', 'edit', '42501'),
      ('context:read,context:write,vault:read,vault:write,sharing:write', 'read', '42501'),
      ('context:read,context:write,vault:read,vault:write,sharing:write', 'edit', 'allowed')
    ) c (scopes, level, expected) LOOP
    PERFORM pg_temp.assistant(mom, 'mixed', item.scopes);
    RESET ROLE;
    UPDATE context.agents SET level = item.level WHERE user_id = mom AND agent_id = current_setting('myctx.agent_id');
    SET LOCAL ROLE myctx_request;
    PERFORM pg_temp.same(item::text, pg_temp.refusal(format('SELECT pg_temp.want(''move'', ARRAY[%L, %L]::uuid[])', bank, scan)), item.expected);
  END LOOP;

  -- The same request stays, and the assistant neither sees nor answers it.
  PERFORM pg_temp.assistant(mom, 'home');
  PERFORM pg_temp.same('looking first',
    (SELECT status FROM context.ask_action('{"do":"leave"}', ARRAY[visa], NULL, NULL, false)), 'new');
  PERFORM pg_temp.same('looking saves nothing', pg_temp.request('leave')::text, NULL);
  asked := pg_temp.request('share');
  PERFORM pg_temp.same('asking again', pg_temp.want('share', ARRAY[bank]), 'pending');
  PERFORM pg_temp.same('one request', pg_temp.request('share')::text, asked::text);
  PERFORM pg_temp.same('an assistant sees requests', (SELECT count(*)::text FROM context.action_requests), '0');
  PERFORM set_config('myctx.scopes', 'console:full', true);
  PERFORM pg_temp.same('an assistant answers', pg_temp.refusal(format('SELECT context.answer_request(%L, true)', asked)), '42501');
  PERFORM pg_temp.console(dad);
  PERFORM pg_temp.same('another person answers', context.answer_request(asked, true)::text, NULL);
  PERFORM pg_temp.same('another person sees requests', (SELECT count(*)::text FROM context.action_requests), '0');

  -- An answer works once. The same call is a new request then.
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('the person sees requests', (SELECT count(*)::text FROM context.action_requests), '4');
  PERFORM pg_temp.same('allow', context.answer_request(asked, true) ->> 'do', 'share');
  PERFORM pg_temp.same('the history says who asked', (current_setting('myctx.reason') ~ '^Asked by .+: To help$')::text, 'true');
  PERFORM pg_temp.same('allow twice', context.answer_request(asked, true)::text, NULL);
  PERFORM pg_temp.assistant(mom, 'home');
  PERFORM pg_temp.same('ask again', pg_temp.want('share', ARRAY[bank]), 'pending');
  PERFORM pg_temp.same('is a new request', (pg_temp.request('share') <> asked)::text, 'true');
  PERFORM pg_temp.assistant(mom, 'work');
  PERFORM pg_temp.same('another assistant', pg_temp.want('share', ARRAY[bank]), 'pending');

  -- The order of the records does not count, but which ones they are does.
  PERFORM pg_temp.same('two records', pg_temp.want('leave', ARRAY[bank, visa]), 'pending');
  asked := pg_temp.request('leave');
  PERFORM pg_temp.same('the other way round', pg_temp.want('leave', ARRAY[visa, bank]), 'pending');
  PERFORM pg_temp.same('still one request', pg_temp.request('leave')::text, asked::text);
  PERFORM pg_temp.same('one of them', pg_temp.want('leave', ARRAY[visa]), 'pending');
  PERFORM pg_temp.same('is another request', (pg_temp.request('leave') <> asked)::text, 'true');

  -- Only an owner can lock all approvals of a record.
  RESET ROLE;
  INSERT INTO context.record_grants (user_id, agent_id, record_id, asked)
    SELECT mom, agent_id, bank, 'read' FROM context.agents WHERE user_id = mom LIMIT 1;
  FOR item IN SELECT * FROM (VALUES (dad, 'false'), (mom, 'true')) c (person, expected) LOOP
    PERFORM pg_temp.console(item.person);
    SET LOCAL ROLE myctx_request;
    PERFORM context.lock_approvals(ARRAY[bank]);
    RESET ROLE;
    PERFORM pg_temp.same('locked by ' || item.person, (SELECT (xmax <> 0)::text FROM context.record_grants WHERE record_id = bank), item.expected);
  END LOOP;
  DELETE FROM context.record_grants WHERE record_id = bank;
  -- Somebody who has the record directly can give that up, which ends only their own approvals.
  INSERT INTO context.agents (user_id, agent_id, default_name) VALUES (dad, repeat('d', 64), 'Dad''s app');
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (visa, dad, 'read');
  INSERT INTO context.record_grants (user_id, agent_id, record_id, asked)
    SELECT DISTINCT ON (user_id) user_id, agent_id, visa, 'read' FROM context.agents WHERE user_id IN (mom, dad);
  PERFORM pg_temp.console(dad);
  SET LOCAL ROLE myctx_request;
  PERFORM context.lock_approvals(ARRAY[visa, bank]);
  RESET ROLE;
  PERFORM pg_temp.same('only his own', (SELECT string_agg((user_id = dad)::text, ' ') FROM context.record_grants
    WHERE record_id = visa AND xmax <> 0), 'true');
  DELETE FROM context.record_grants WHERE record_id = visa;
  DELETE FROM context.record_members WHERE record_id = visa AND user_id = dad;
  DELETE FROM context.agents WHERE user_id = dad AND agent_id = repeat('d', 64);
  -- The owner of a circle can also lock what others have in it, archived or not.
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(mom);
  INSERT INTO context.circles (name) VALUES ('attic');
  attic := ARRAY[context.add_record('document', 'attic', 'Lamp'),
    context.add_record('file', 'attic', 'lamp', p_mime => 'text/plain', p_checksum => pg_temp.blob('lamp'))];
  RESET ROLE;
  UPDATE context.records SET archived_at = now() - interval '1 day' WHERE id = attic[2];
  SET LOCAL ROLE myctx_request;
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('attic', dad, 'owner');
  RESET ROLE;
  INSERT INTO context.record_grants (user_id, agent_id, record_id, asked)
    SELECT mom, g.agent_id, a.id, 'read' FROM unnest(attic) a (id),
      (SELECT agent_id FROM context.agents WHERE user_id = mom LIMIT 1) g;
  PERFORM pg_temp.console(dad);
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.same('he finds', context.my_record_access(attic[1]) || ' ' || context.my_record_access(attic[2]), '2 2');
  PERFORM context.lock_approvals(attic, 'attic');
  RESET ROLE;
  PERFORM pg_temp.same('he locks', (SELECT string_agg((xmax <> 0)::text, ' ' ORDER BY array_position(attic, record_id))
    FROM context.record_grants WHERE record_id = ANY(attic)), 'true true');
  DELETE FROM context.record_grants WHERE record_id = ANY(attic);
  SET LOCAL ROLE myctx_request;

  -- A denial covers everything about the same record or circle, for this assistant.
  PERFORM pg_temp.console(mom);
  PERFORM context.answer_request(pg_temp.request('mark_ordinary'), false);
  PERFORM pg_temp.assistant(mom, 'home');
  PERFORM pg_temp.same('denied', pg_temp.want('move', ARRAY[visa, bank]), 'denied');
  PERFORM pg_temp.same('another record after a denial', pg_temp.want('move', ARRAY[visa]), 'pending');
  PERFORM pg_temp.same('a circle', pg_temp.want('restore_circle', '{}', 'family'), 'pending');
  PERFORM pg_temp.console(mom);
  PERFORM context.answer_request(pg_temp.request('restore_circle'), false);
  PERFORM pg_temp.assistant(mom, 'home');
  PERFORM pg_temp.same('the denied circle', pg_temp.want('add_circle_member', '{}', 'family'), 'denied');

  -- About assistants it can ask only for its own limits.
  FOR item IN SELECT * FROM (VALUES
      ('set_assistant_access', 'home', 'context:read', false, true, 'allowed'),
      ('set_assistant_access', 'home', 'sources:read', false, true, '42501'),
      ('set_assistant_access', 'home', 'context:read', false, false, '42501'),
      ('set_assistant_access', 'some', 'context:read', true, true, 'allowed'),
      ('set_assistant_access', 'some', 'context:read', true, false, '42501')
    ) c (what, app, scopes, chosen, own, expected) LOOP
    PERFORM pg_temp.assistant(mom, item.app, item.scopes);
    RESET ROLE;
    UPDATE context.agents SET selected_only = item.chosen WHERE user_id = mom AND agent_id = current_setting('myctx.agent_id');
    SET LOCAL ROLE myctx_request;
    PERFORM pg_temp.same(item::text, pg_temp.refusal(format(
      'SELECT context.ask_action(jsonb_build_object(''do'', %L, ''assistant'', %L), ''{}'', NULL, NULL)', item.what,
      CASE WHEN item.own THEN current_setting('myctx.agent_id') ELSE 'another' END)), item.expected);
  END LOOP;
  -- A request keeps no name that belongs to nobody.
  PERFORM pg_temp.assistant(mom, 'names');
  FOR item IN SELECT * FROM (VALUES
      ('{"do":"share","with":{"member":["r_dad","read"]}}', 'allowed'),
      ('{"do":"share","with":{"member":["r_nobody","read"]}}', '23514'),
      ('{"do":"unshare","with":{"member":"r_nobody"}}', '23514'),
      ('{"do":"set_member_role","member":"r_nobody"}', '23514'),
      ('{"do":"move","space":"r_nobody"}', '23514'),
      ('{"do":"move","space":"family"}', 'allowed')
    ) c (action, expected) LOOP
    PERFORM pg_temp.same(item::text, pg_temp.refusal(format(
      'SELECT status FROM context.ask_action(%L, ARRAY[%L::uuid], NULL, NULL)', item.action, visa)), item.expected);
  END LOOP;
  -- Below the level Edit it asks only for its own limits. With a selection it can make its own records ordinary.
  PERFORM pg_temp.assistant(mom, 'lower');
  FOR item IN SELECT * FROM (VALUES
      ('read', false, 'add_circle_member', '{}'::uuid[], '42501'),
      ('read', false, 'mark_ordinary', ARRAY[visa], '42501'),
      ('edit', false, 'add_circle_member', '{}', 'allowed'),
      ('edit', true, 'mark_ordinary', ARRAY[visa], 'allowed'),
      ('edit', true, 'mark_ordinary', ARRAY[bank], '42501'),
      ('read', false, 'delete', ARRAY[visa], '42501'),
      ('edit', true, 'delete', ARRAY[visa], 'allowed'),
      ('edit', true, 'delete', ARRAY[bank], '42501'),
      ('find', false, 'set_assistant_access', '{}', 'allowed')
    ) c (level, chosen, what, records, expected) LOOP
    RESET ROLE;
    UPDATE context.agents SET level = item.level, selected_only = item.chosen
      WHERE user_id = mom AND agent_id = current_setting('myctx.agent_id');
    INSERT INTO context.agent_records VALUES (mom, current_setting('myctx.agent_id'), visa) ON CONFLICT DO NOTHING;
    SET LOCAL ROLE myctx_request;
    PERFORM pg_temp.same(item::text, pg_temp.refusal(format('SELECT context.ask_action(%L, %L, NULL, NULL, false)',
      jsonb_build_object('do', item.what, 'assistant', current_setting('myctx.agent_id')), item.records)), item.expected);
  END LOOP;
  -- An app that cannot be identified gets a link for this, also for a circle that does not exist. Nothing is saved.
  PERFORM pg_temp.assistant(mom, 'external-as');
  PERFORM pg_temp.same('unidentified', (SELECT string_agg(a.status, ' ') FROM (VALUES
      ('{"do":"mark_ordinary"}'::jsonb, ARRAY[bank]),
      ('{"do":"set_assistant_access","limits":{"circles":["nowhere"]}}', '{}')
    ) c (action, records), context.ask_action(
      c.action || jsonb_build_object('assistant', current_setting('myctx.agent_id')), c.records, NULL, NULL) a), 'link link');
  PERFORM pg_temp.same('unidentified, not its record',
    pg_temp.refusal(format('SELECT pg_temp.want(''mark_ordinary'', ARRAY[%L::uuid])', dads)), '42501');
  RESET ROLE;
  UPDATE context.agents SET selected_only = true WHERE user_id = mom AND client_id = 'external-as';
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.same('unidentified with a selection, its rights', (SELECT a.status FROM context.ask_action(
      jsonb_build_object('do', 'set_assistant_access', 'assistant', current_setting('myctx.agent_id')), '{}', NULL, NULL) a), 'link');
  RESET ROLE;
  PERFORM pg_temp.same('unidentified, saved', (SELECT count(*)::text FROM context.action_requests q
    JOIN context.agents g USING (user_id, agent_id) WHERE g.client_id = 'external-as'), '0');
  SET LOCAL ROLE myctx_request;
  -- For its own rights it gets a link, also for what does not exist, so it does not learn what it cannot find.
  PERFORM pg_temp.assistant(mom, 'chosen', 'context:read');
  FOR item IN SELECT * FROM (VALUES
      ('circles', 'family'), ('circles', 'nowhere'), ('records', bank::text), ('records', dads::text), ('records', gen_random_uuid()::text)
    ) c (field, name) LOOP
    PERFORM pg_temp.same(item::text, (SELECT status FROM context.ask_action(jsonb_build_object(
      'do', 'set_assistant_access', 'assistant', current_setting('myctx.agent_id'),
      'limits', jsonb_build_object(item.field, jsonb_build_array(item.name))), '{}', NULL, NULL)), 'pending');
  END LOOP;
  -- A denial counts for the same kind.
  PERFORM pg_temp.assistant(mom, 'kinds');
  PERFORM pg_temp.want('one', '{}');
  PERFORM pg_temp.console(mom);
  PERFORM context.answer_request(pg_temp.request('one'), false);
  PERFORM pg_temp.assistant(mom, 'kinds');
  PERFORM pg_temp.same('denied kind', pg_temp.want('one', '{}'), 'denied');
  PERFORM pg_temp.same('another kind', pg_temp.want('another', '{}'), 'pending');

  -- Only 5 wait at the same time.
  PERFORM pg_temp.assistant(mom, 'many');
  PERFORM pg_temp.same('many', (SELECT string_agg(pg_temp.want('restore_version_' || n, ARRAY[visa]), ' ') FROM generate_series(1, 6) n),
    'pending pending pending pending pending rate_limited');

  -- A change of what the assistant may do ends its requests, and so does time.
  PERFORM pg_temp.console(mom);
  asked := pg_temp.request('restore_version_1');
  PERFORM pg_temp.same('new settings', context.set_agent_access(q.agent_id, q.access_revision, false, 'edit', '{}', '{}')::text, 'true')
    FROM context.action_requests q WHERE q.id = asked;
  PERFORM pg_temp.same('after new settings', context.answer_request(asked, true)::text, NULL);
  asked := pg_temp.request('move');
  RESET ROLE;
  UPDATE context.action_requests SET answer_until = now() WHERE id = asked;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.same('after a day', context.answer_request(asked, true)::text, NULL);
  RESET ROLE;
  PERFORM pg_temp.same('the log', (
    SELECT string_agg(DISTINCT action::text, ' ') FROM mcp.auth_audit_log WHERE user_id = mom AND action LIKE 'request.%'),
    'request.allow request.ask request.deny');
END $$;
ROLLBACK;
