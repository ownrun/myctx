-- Who may move mails in a mailbox, and what stays of it.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('m_mom'), ('m_dad');

CREATE FUNCTION pg_temp.begin(p_account uuid, p_id uuid) RETURNS text
LANGUAGE sql AS $$
  SELECT pg_temp.attempt(format('SELECT context.begin_mail_changes(%L, %L, ARRAY[%L]::uuid[], ARRAY[%L], ARRAY[NULL]::uuid[], ARRAY[%L]::bytea[], 60)',
    p_account, 'archive', p_id,
    'email:' || replace(p_account::text, '-', '') || ':' || repeat('a', 24), '\x02' || repeat('00', 48)))
$$;
-- What the caller sees.
CREATE FUNCTION pg_temp.changes() RETURNS text
LANGUAGE sql AS $$
  SELECT string_agg(concat_ws(' ', action, state, CASE WHEN sealed IS NULL THEN 'empty' END,
    CASE WHEN call_id IS NULL THEN 'by the person' END), ', ' ORDER BY id)
  FROM ingest.mail_changes
$$;

DO $$
DECLARE
  mom uuid := context.resolve_user_id('m_mom');
  dad uuid := context.resolve_user_id('m_dad');
  sealed bytea := decode('02' || repeat('00', 48), 'hex');
  mail uuid; foreign_mail uuid; aid text; rev bigint; item record;
  first uuid := uuidv7(); second uuid := uuidv7(); third uuid := uuidv7(); draft uuid := uuidv7(); keys text[];
BEGIN
  INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login) VALUES (mom, 'Mail', 'imap', '{}', sealed) RETURNING id INTO mail;
  INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login) VALUES (dad, 'Dad', 'imap', '{}', sealed) RETURNING id INTO foreign_mail;
  PERFORM pg_temp.same('a new account', (SELECT (changes_explained_at IS NOT NULL)::text FROM ingest.connected_accounts WHERE id = mail), 'true');
  -- As the upgrade leaves an account that was there before.
  UPDATE ingest.connected_accounts SET changes_explained_at = NULL WHERE id = mail;
  SET LOCAL ROLE myctx_user;

  PERFORM pg_temp.assistant(mom, 'app');
  aid := current_setting('myctx.agent_id');
  FOR item IN SELECT * FROM (VALUES ('ask', 'P0002'), ('deny', 'P0002'), ('allow', 'mail_changes_not_explained')) x (access, answer) LOOP
    PERFORM pg_temp.console(mom);
    PERFORM context.set_account_access(mail, item.access);
    PERFORM pg_temp.assistant(mom, 'app');
    PERFORM pg_temp.same('before the person knows, with ' || item.access, pg_temp.begin(mail, first), item.answer);
  END LOOP;

  -- Only the owner says that they saw the page, and only in the console.
  PERFORM context.explain_mail_changes(mail);
  PERFORM pg_temp.same('an assistant cannot say it', pg_temp.begin(mail, first), 'mail_changes_not_explained');
  PERFORM pg_temp.console(dad);
  PERFORM context.explain_mail_changes(mail);
  PERFORM pg_temp.assistant(mom, 'app');
  PERFORM pg_temp.same('somebody else cannot say it', pg_temp.begin(mail, first), 'mail_changes_not_explained');
  PERFORM pg_temp.console(mom);
  PERFORM context.explain_mail_changes(mail);

  -- Both the level and the sign-in must allow it, and the account the assistant.
  SELECT access_revision INTO rev FROM context.agents WHERE agent_id = aid;
  FOR item IN SELECT * FROM unnest(ARRAY['find', 'read']) level LOOP
    PERFORM pg_temp.console(mom);
    PERFORM pg_temp.same('set the level', context.set_agent_access(aid, rev, false, item.level, '{}', '{}')::text, 'true');
    rev := rev + 1;
    PERFORM pg_temp.assistant(mom, 'app');
    PERFORM pg_temp.same('with the level ' || item.level, pg_temp.begin(mail, first), 'assistant_cannot_change_mail');
  END LOOP;
  PERFORM pg_temp.console(mom);
  PERFORM context.set_agent_access(aid, rev, false, 'edit', '{}', '{}');
  PERFORM pg_temp.assistant(mom, 'app', 'context:read');
  PERFORM pg_temp.same('a sign-in that only reads', pg_temp.begin(mail, first), 'assistant_cannot_change_mail');
  PERFORM pg_temp.assistant(mom, 'external-as');
  PERFORM pg_temp.same('an app that nobody knows', pg_temp.begin(mail, first), 'P0002');
  PERFORM pg_temp.assistant(mom, 'app');
  PERFORM pg_temp.same('the account of somebody else', pg_temp.begin(foreign_mail, first), 'P0002');
  PERFORM set_config('myctx.agent_id', '', true), set_config('myctx.secret_client', '', true), set_config('myctx.actor', 'email-sync', true);
  PERFORM pg_temp.same('the sync', pg_temp.begin(mail, first), 'P0002');
  PERFORM pg_temp.same('nothing is saved', (SELECT count(*) FROM ingest.mail_changes)::text, '0');

  -- Nor in a paused account, also by the person.
  RESET ROLE;
  UPDATE ingest.connected_accounts SET enabled = false WHERE id = mail;
  SET LOCAL ROLE myctx_user;
  PERFORM pg_temp.assistant(mom, 'app');
  PERFORM pg_temp.same('a paused account', pg_temp.begin(mail, first), 'P0002');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('a paused account, for the person', pg_temp.begin(mail, first), 'P0002');
  RESET ROLE;
  UPDATE ingest.connected_accounts SET enabled = true WHERE id = mail;
  SET LOCAL ROLE myctx_user;

  -- One call, and then its result.
  PERFORM pg_temp.assistant(mom, 'app');
  PERFORM set_config('myctx.reason', 'Old news', true);
  keys := ARRAY['email:' || replace(mail::text, '-', '') || ':' || repeat('a', 24), 'email:' || replace(mail::text, '-', '') || ':' || repeat('b', 24)];
  PERFORM context.begin_mail_changes(mail, 'archive', ARRAY[first, second], keys, ARRAY[NULL, NULL]::uuid[], ARRAY[sealed, sealed], 60);
  PERFORM pg_temp.same('before the answer', pg_temp.changes(), 'archive unknown, archive unknown');
  PERFORM pg_temp.same('a second call for the same mail', pg_temp.begin(mail, third), '55P03');
  PERFORM pg_temp.console(dad);
  PERFORM context.end_mail_changes(ARRAY[first], ARRAY['failed'], ARRAY[sealed]);
  PERFORM pg_temp.same('somebody else sees nothing', pg_temp.changes(), NULL);
  -- The person takes the account away while the mail server works.
  PERFORM pg_temp.console(mom);
  PERFORM context.set_account_access(mail, 'deny');
  PERFORM pg_temp.assistant(mom, 'app');
  PERFORM pg_temp.same('without the account it sees nothing', pg_temp.changes(), NULL);
  PERFORM context.end_mail_changes(ARRAY[first, second], ARRAY['done', 'unknown'], ARRAY[sealed, sealed]);
  PERFORM pg_temp.same('and moves nothing more', pg_temp.begin(mail, third), 'P0002');
  PERFORM pg_temp.console(mom);
  PERFORM context.end_mail_changes(ARRAY[first, second], ARRAY['failed', 'failed'], ARRAY[sealed, sealed]);
  PERFORM pg_temp.same('a result stays', pg_temp.changes(), 'archive done, archive unknown');
  PERFORM pg_temp.same('nobody changes a row', pg_temp.refusal('UPDATE ingest.mail_changes SET state = ''failed'''), '42501');

  PERFORM pg_temp.same('one entry for the call', (SELECT string_agg(concat_ws(' | ', agent_name, action, became, reason, records::text), ', ')
    FROM context.assistant_actions()), 'app | archive_mail | Mail | Old news | []');
  PERFORM pg_temp.same('not about access', (SELECT count(*) FROM context.assistant_actions(p_access_only => true))::text, '0');
  PERFORM pg_temp.same('the entry names the rows', (SELECT count(*) FROM ingest.mail_changes c JOIN context.assistant_actions() a USING (call_id))::text, '2');
  PERFORM pg_temp.console(dad);
  PERFORM pg_temp.same('the list of somebody else', (SELECT count(*) FROM context.assistant_actions())::text, '0');
  PERFORM pg_temp.same('the log of somebody else', (SELECT count(*) FROM context.audit_log WHERE table_name = 'ingest.mail_changes')::text, '0');

  -- The person moves it back. That is nothing that an assistant did.
  PERFORM pg_temp.console(mom);
  PERFORM context.begin_mail_changes(mail, 'unarchive', ARRAY[third], keys[1:1], ARRAY[first], ARRAY[sealed], 0);
  PERFORM pg_temp.same('moved back', pg_temp.changes(), 'archive done, archive unknown, unarchive unknown by the person');
  PERFORM pg_temp.same('no entry of its own', (SELECT count(*) FROM context.assistant_actions())::text, '1');

  -- The server stopped before the result. After its time another call may go on.
  PERFORM pg_temp.same('after the time of the call', pg_temp.attempt(format(
    'SELECT context.begin_mail_changes(%L, ''unarchive'', ARRAY[%L]::uuid[], %L, ARRAY[%L]::uuid[], ARRAY[%L]::bytea[], 60)',
    mail, uuidv7(), keys[1:1], first, sealed)), 'allowed');

  -- A draft has no import key, and is an entry of its own.
  PERFORM context.set_account_access(mail, 'allow');
  PERFORM pg_temp.assistant(mom, 'app');
  PERFORM set_config('myctx.reason', 'An answer', true);
  PERFORM context.begin_mail_changes(mail, 'draft', ARRAY[draft], ARRAY[NULL], ARRAY[NULL]::uuid[], ARRAY[sealed], 60);
  PERFORM context.end_mail_changes(ARRAY[draft], ARRAY['done'], ARRAY[sealed]);
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('a draft', (SELECT string_agg(concat_ws(' | ', c.action, c.state, a.action, a.became, a.reason), ', ')
    FROM ingest.mail_changes c JOIN context.assistant_actions() a USING (call_id) WHERE c.id = draft), 'draft | done | draft_mail | Mail | An answer');

  -- After 90 days the details go, and the entry stays.
  RESET ROLE;
  DELETE FROM ingest.mail_changes WHERE id = draft;
  UPDATE ingest.mail_changes SET changed_at = now() - CASE id WHEN first THEN interval '91 days' ELSE interval '89 days' END;
  PERFORM context.purge_trash();
  PERFORM pg_temp.same('after 90 days', pg_temp.changes(), 'archive done empty, archive unknown, unarchive unknown by the person');
  PERFORM pg_temp.same('and the keys', (SELECT string_agg((external_key IS NULL)::text, ', ' ORDER BY id) FROM ingest.mail_changes), 'true, false, false');
END;
$$;
ROLLBACK;
