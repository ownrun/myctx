-- The name of an assistant that reported none comes from its client ID.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('names_mom');

DO $$
DECLARE
  t record;
  label text;
BEGIN
  FOR t IN SELECT * FROM (VALUES
    ('app', 'app'),
    ('https://www.app.example/client.json', 'app.example'),
    ('dyn$one', 'Registered app'),
    (repeat('a', 65), 'Registered app'),
    (' app ', 'Registered app'),
    (E'app\n', 'Registered app'),
    (E'https://app\t.example/', 'Registered app'),
    ('https://' || repeat('a', 65) || '/', 'Registered app')
  ) AS cases (client_id, name) LOOP
    label := context.agent_label(uuidv7(), repeat('a', 64), t.client_id, NULL)::context.agent_name;
    ASSERT label = t.name, format('client %L is called %L', t.client_id, label);
  END LOOP;
END;
$$;

-- The console names registrations, independently of tokens and answers.
CREATE FUNCTION pg_temp.report(p_client text, p_token text, p_name text) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_temp.assistant(context.acting_user_id(), p_client, 'context:read', p_token);
  PERFORM context.remember_agent_name(p_name);
END;
$$;
CREATE FUNCTION pg_temp.names() RETURNS text
LANGUAGE sql AS $$
  SELECT string_agg(coalesce(custom_name, default_name), ', ' ORDER BY client_id) FROM context.agents
$$;

DO $$
DECLARE
  mom uuid := context.resolve_user_id('names_mom');
  one text;
  doc uuid;
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM pg_temp.console(mom);
  doc := context.add_record('document', 'names_mom', 'Passport', p_sensitive => true, p_sealed => pg_temp.seal(''));
  PERFORM pg_temp.same('direct access to reported names',
    has_table_privilege(current_user, 'context.agent_hints', 'SELECT,INSERT,UPDATE,DELETE')::text, 'false');
  PERFORM pg_temp.report('dyn$one', 'first', 'pi');
  one := current_setting('myctx.agent_id');
  UPDATE context.agents SET custom_name = 'Spoof';
  IF FOUND THEN RAISE EXCEPTION 'FAIL: an assistant renamed itself'; END IF;

  -- A question shows the name that came with the same token, never one of another token.
  PERFORM context.ask_access(ARRAY[doc], NULL);
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('the name with this token', (SELECT reported_name::text FROM context.record_grants), 'pi');
  PERFORM context.answer_question((SELECT question_id FROM context.record_grants));
  PERFORM context.end_approvals(ARRAY(SELECT id FROM context.record_grants));
  PERFORM pg_temp.assistant(mom, 'dyn$one', 'context:read', 'refreshed');
  PERFORM context.ask_access(ARRAY[doc], NULL);
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('no name with a new token', (SELECT reported_name::text FROM context.record_grants), NULL);
  UPDATE context.agents SET custom_name = 'Pi on laptop' WHERE agent_id = one AND default_name = 'Pi';

  -- A name that comes late replaces the general one. The first name counts, and a second assistant gets a number.
  PERFORM pg_temp.assistant(mom, 'dyn$two', 'context:read', 'second');
  PERFORM pg_temp.report('dyn$two', 'second', 'pi'), pg_temp.report('dyn$two', 'second', 'not the first hint');
  PERFORM pg_temp.assistant(mom, 'https://client.example.com/oauth/client-metadata.json', 'context:read', 'url');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('names', pg_temp.names(), 'Pi on laptop, Pi 2, client.example.com');
  PERFORM pg_temp.report('https://client.example.com/oauth/client-metadata.json', 'url', 'My CIMD App');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('names after a report', pg_temp.names(), 'Pi on laptop, Pi 2, My CIMD App');

  -- Forgetting an assistant forgets what it reported.
  PERFORM context.answer_question((SELECT question_id FROM context.record_grants));
  PERFORM context.end_approvals(ARRAY(SELECT id FROM context.record_grants));
  RESET ROLE;
  UPDATE context.agent_scopes SET expires_at = now() - interval '1 second';
  SET LOCAL ROLE myctx_user;
  PERFORM pg_temp.same('forgotten', context.forget_agent(one)::text, 'true');
  RESET ROLE;
  PERFORM pg_temp.same('reported names that are left', (SELECT count(*)::text FROM context.agent_hints WHERE agent_id = one), '0');
END;
$$;

ROLLBACK;
