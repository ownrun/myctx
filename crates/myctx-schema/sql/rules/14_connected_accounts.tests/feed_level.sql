-- Who can skip an item in the feed or show it again?
BEGIN;
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('feed_owner');

DO $$
DECLARE
  person uuid := context.resolve_user_id('feed_owner');
  account uuid;
  aid text;
  rev bigint;
  setting text;
  key text;
  hide text;
  show_again text;
BEGIN
  INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login)
  VALUES (person, 'Mail', 'imap', '{}', decode('02' || repeat('00', 48), 'hex')) RETURNING id INTO account;
  key := 'email:' || replace(account::text, '-', '') || ':' || repeat('a', 24);
  hide := format('INSERT INTO ingest.email_triage (owner_user_id, connected_account_id, external_key) VALUES (%L, %L, %L) ON CONFLICT DO NOTHING',
    person, account, key);
  show_again := format('DELETE FROM ingest.email_triage WHERE connected_account_id = %L AND external_key = %L', account, key);
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(person);
  PERFORM context.set_account_access(account, 'allow');
  EXECUTE hide;
  PERFORM pg_temp.assistant(person, 'app');
  aid := current_setting('myctx.agent_id');
  FOREACH setting IN ARRAY ARRAY['find', 'read', 'edit'] LOOP
    PERFORM pg_temp.console(person);
    SELECT access_revision INTO STRICT rev FROM context.agents WHERE agent_id = aid;
    PERFORM pg_temp.same('set the level', context.set_agent_access(aid, rev, false, setting, '{}', '{}')::text, 'true');
    PERFORM pg_temp.assistant(person, 'app');
    ASSERT EXISTS (SELECT FROM ingest.email_triage WHERE external_key = key), 'the mark is visible';
    IF setting = 'edit' THEN
      EXECUTE show_again;
      ASSERT NOT EXISTS (SELECT FROM ingest.email_triage WHERE external_key = key), 'edit shows the item';
      EXECUTE hide;
    ELSE
      PERFORM pg_temp.same(setting || ' shows a skipped item', pg_temp.attempt(show_again), 'assistant_cannot_change_feed');
      PERFORM pg_temp.same(setting || ' skips it twice', pg_temp.attempt(hide), 'assistant_cannot_change_feed');
      PERFORM pg_temp.console(person);
      EXECUTE show_again;
      ASSERT NOT EXISTS (SELECT FROM ingest.email_triage WHERE external_key = key), 'the console shows the item';
      PERFORM pg_temp.assistant(person, 'app');
      PERFORM pg_temp.same(setting || ' shows a new item', pg_temp.attempt(show_again), 'assistant_cannot_change_feed');
      PERFORM pg_temp.same(setting || ' skips a new item', pg_temp.attempt(hide), 'assistant_cannot_change_feed');
      PERFORM pg_temp.console(person);
      EXECUTE hide;
    END IF;
  END LOOP;
  PERFORM pg_temp.assistant(person, 'app', 'context:read');
  PERFORM pg_temp.same('edit without write scope', pg_temp.attempt(show_again), 'assistant_cannot_change_feed');
  PERFORM pg_temp.console(person);
  PERFORM set_config('myctx.caller', 'background', true), set_config('myctx.scopes', 'context:read,context:write', true);
  ASSERT EXISTS (SELECT FROM ingest.email_triage WHERE external_key = key), 'edit skipped the item';
  EXECUTE show_again;
  ASSERT NOT EXISTS (SELECT FROM ingest.email_triage WHERE external_key = key), 'a sync clears the mark';
  EXECUTE hide;
  ASSERT EXISTS (SELECT FROM ingest.email_triage WHERE external_key = key), 'a sync skips the item';
END;
$$;
ROLLBACK;
