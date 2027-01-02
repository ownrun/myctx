-- What an assistant may do with each connected account: the setting of the account, its own one, and what a click
-- changes.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('a_mom'), ('a_dad');

CREATE FUNCTION pg_temp.want(p_do text, p_account uuid) RETURNS text
LANGUAGE sql AS $$
  SELECT status FROM context.ask_action(jsonb_build_object('do', p_do, 'connected_account_id', p_account)
    || CASE p_do WHEN 'show_password' THEN '{"item_id":"1","key":"totp"}'::jsonb
      ELSE jsonb_build_object('assistant', current_setting('myctx.agent_id')) END, '{}', NULL, 'To help')
$$;
CREATE FUNCTION pg_temp.request(p_do text) RETURNS uuid
LANGUAGE sql SECURITY DEFINER AS $$
  SELECT id FROM context.action_requests WHERE action ->> 'do' = p_do ORDER BY asked_at DESC LIMIT 1
$$;
-- What the caller learns about the accounts, and which it can use.
CREATE FUNCTION pg_temp.sees() RETURNS text
LANGUAGE sql AS $$
  SELECT concat_ws('; ', (SELECT string_agg(a.name || ' ' || a.access, ', ' ORDER BY a.name) FROM context.my_accounts() a),
    (SELECT 'uses ' || string_agg(c.name, ', ' ORDER BY c.name) FROM ingest.connected_accounts c))
$$;

DO $$
DECLARE
  mom uuid := context.resolve_user_id('a_mom');
  dad uuid := context.resolve_user_id('a_dad');
  sealed bytea := decode('02' || repeat('00', 48), 'hex');
  mail uuid; vault uuid; foreign_mail uuid; aid text; asked uuid; item record; rev bigint; revision text;
BEGIN
  INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login) VALUES (mom, 'Mail', 'imap', '{}', sealed) RETURNING id INTO mail;
  INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login) VALUES (mom, 'Vault', 'bitwarden', '{}', sealed) RETURNING id INTO vault;
  INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login) VALUES (dad, 'Dad', 'imap', '{}', sealed) RETURNING id INTO foreign_mail;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.assistant(mom, 'app');
  aid := current_setting('myctx.agent_id');
  PERFORM pg_temp.same('an account that nobody decided about', pg_temp.sees(), 'Mail ask, Vault ask');

  -- Each setting of the account with each one of the assistant. Its own one wins.
  FOR item IN SELECT account, own, coalesce(own, account) AS counts
    FROM unnest(ARRAY['allow', 'ask', 'deny']) account, unnest(ARRAY[NULL, 'allow', 'ask', 'deny']) own LOOP
    PERFORM pg_temp.console(mom);
    PERFORM pg_temp.same('set the account', context.set_account_access(mail, item.account)::text, 'true');
    PERFORM pg_temp.same('set the assistant', context.set_agent_account(aid, mail, item.own)::text, 'true');
    PERFORM pg_temp.assistant(mom, 'app');
    PERFORM pg_temp.same(format('%s with %s', item.account, item.own), pg_temp.sees(),
      'Mail ' || item.counts || ', Vault ask' || CASE item.counts WHEN 'allow' THEN '; uses Mail' ELSE '' END);
    PERFORM pg_temp.same(format('may use %s with %s', item.account, item.own), context.may_use_account(mail)::text, (item.counts = 'allow')::text);
    PERFORM pg_temp.same(format('ask for %s with %s', item.account, item.own),
      pg_temp.attempt(format('SELECT pg_temp.want(''use_account'', %L)', mail)), CASE item.counts WHEN 'ask' THEN 'allowed' ELSE 'assistant_cannot_ask' END);
    PERFORM pg_temp.same('ask for another assistant', pg_temp.attempt(format('SELECT context.ask_action(%L, ''{}'', NULL, ''x'')',
      jsonb_build_object('do', 'use_account', 'connected_account_id', mail, 'assistant', repeat('0', 64)))), 'assistant_cannot_ask');
    -- Another assistant has the setting of the account.
    PERFORM pg_temp.assistant(mom, 'other');
    PERFORM pg_temp.same(format('another one with %s', item.account), context.my_account_access(mail), item.account);
  END LOOP;

  PERFORM pg_temp.assistant(mom, 'app');
  PERFORM pg_temp.same('ask before the limit', pg_temp.want('use_account', vault), 'pending');
  asked := pg_temp.request('use_account');

  -- An assistant with a selection and an app that cannot be identified learn nothing, also not from a question.
  PERFORM pg_temp.console(mom);
  PERFORM context.set_account_access(mail, 'allow'), context.set_agent_account(aid, mail, NULL);
  SELECT access_revision INTO rev FROM context.agents WHERE agent_id = aid;
  PERFORM pg_temp.same('limit it', context.set_agent_access(aid, rev, true, 'edit', '{}', '{}')::text, 'true');
  PERFORM pg_temp.same('the limit ends its question', context.answer_request(asked, true)::text, NULL);
  FOR item IN SELECT * FROM (VALUES ('app', 'context:read,context:write'), ('external-as', 'context:read,context:write'),
      ('other', 'vault:read,vault:write')) x (app, scopes) LOOP
    PERFORM pg_temp.assistant(mom, item.app, item.scopes);
    PERFORM pg_temp.same(item.app || ' sees', pg_temp.sees(), '');
    PERFORM pg_temp.same(item.app || ' knows', context.my_account_access(mail), NULL);
    PERFORM pg_temp.same(item.app || ' uses', context.may_use_account(mail)::text, 'false');
    PERFORM pg_temp.same(item.app || ' asks', pg_temp.attempt(format('SELECT pg_temp.want(''use_account'', %L)', vault)), 'assistant_cannot_ask');
    PERFORM pg_temp.same(item.app || ' asks about nothing', pg_temp.attempt(format('SELECT pg_temp.want(''use_account'', %L)', uuidv7())), 'assistant_cannot_ask');
  END LOOP;
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('a setting for apps that cannot be identified', context.set_agent_account(
    (SELECT agent_id FROM context.agents WHERE client_id = 'external-as'), mail, 'allow')::text, 'false');
  -- Without the selection the settings count again.
  PERFORM context.set_agent_access(aid, rev + 1, false, 'edit', NULL, NULL);
  PERFORM pg_temp.same('the question stays ended', context.answer_request(asked, true)::text, NULL);
  PERFORM pg_temp.assistant(mom, 'app');
  PERFORM pg_temp.same('no selection any more', pg_temp.sees(), 'Mail allow, Vault ask; uses Mail');

  -- Only the person in the console decides, and only about their own accounts and assistants.
  PERFORM pg_temp.same('an assistant sets the account', context.set_account_access(vault, 'allow')::text, 'false');
  PERFORM pg_temp.same('an assistant sets itself', context.set_agent_account(aid, vault, 'allow')::text, 'false');
  PERFORM pg_temp.same('it reads who has a setting', (SELECT count(*)::text FROM context.agent_accounts), '0');
  PERFORM pg_temp.console(dad);
  PERFORM pg_temp.same('somebody else sets the account', context.set_account_access(mail, 'deny')::text, 'false');
  PERFORM pg_temp.same('somebody else sets the assistant', context.set_agent_account(aid, mail, 'deny')::text, 'false');
  PERFORM pg_temp.same('their account for an assistant of somebody else', context.set_agent_account(aid, foreign_mail, 'allow')::text, 'false');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('an account of somebody else', context.set_agent_account(aid, foreign_mail, 'allow')::text, 'false');
  PERFORM pg_temp.same('no such setting', pg_temp.refusal(format('SELECT context.set_account_access(%L, ''on'')', mail)), '23514');

  -- One click gives this assistant Allow, and the others still have to ask. It can still get the result.
  PERFORM pg_temp.assistant(mom, 'app');
  PERFORM pg_temp.same('ask', pg_temp.want('use_account', vault), 'pending');
  asked := pg_temp.request('use_account');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('the click', context.answer_request(asked, true) ->> 'connected_account_id', vault::text);
  PERFORM context.set_agent_account(aid, vault, 'allow');
  PERFORM pg_temp.assistant(mom, 'app');
  PERFORM pg_temp.same('after the click', pg_temp.sees(), 'Mail allow, Vault allow; uses Mail, Vault');
  PERFORM pg_temp.same('the result', (SELECT status FROM context.request_result(asked)), 'done');
  PERFORM pg_temp.assistant(mom, 'other');
  PERFORM pg_temp.same('the others', context.my_account_access(vault), 'ask');
  -- After a no it cannot ask about this account for a day, but about another one.
  PERFORM pg_temp.want('use_account', vault);
  PERFORM pg_temp.console(mom);
  PERFORM context.answer_request(pg_temp.request('use_account'), false), context.set_account_access(mail, 'ask');
  PERFORM pg_temp.assistant(mom, 'other');
  PERFORM pg_temp.same('after a no', pg_temp.want('use_account', vault), 'denied');
  PERFORM pg_temp.same('another account', pg_temp.want('use_account', mail), 'pending');
  -- A new setting ends the question, and so does deleting the account.
  asked := pg_temp.request('use_account');
  PERFORM pg_temp.console(mom);
  PERFORM context.set_account_access(mail, 'deny');
  PERFORM pg_temp.same('the question after Deny', context.answer_request(asked, true)::text, NULL);

  -- A secret that the person allowed goes with a stricter setting, also if they take that back.
  PERFORM pg_temp.assistant(mom, 'app');
  PERFORM pg_temp.want('show_password', vault);
  asked := pg_temp.request('show_password');
  PERFORM pg_temp.console(mom);
  PERFORM context.answer_request(asked, true), context.set_account_access(vault, 'deny');
  PERFORM pg_temp.assistant(mom, 'app');
  PERFORM pg_temp.same('its own setting wins', (SELECT count(*)::text FROM context.poll_password_request(asked)), '1');
  PERFORM pg_temp.console(mom);
  PERFORM context.set_agent_account(aid, vault, 'ask'), context.set_agent_account(aid, vault, 'allow');
  PERFORM pg_temp.assistant(mom, 'app');
  PERFORM pg_temp.same('the secret after a stricter setting', (SELECT count(*)::text FROM context.poll_password_request(asked)), '0');

  -- Forgetting an assistant must not give it more. A setting that allows more goes with it.
  RESET ROLE;
  DELETE FROM context.agent_scopes;
  DELETE FROM context.action_requests;
  SET LOCAL ROLE myctx_request;
  FOR item IN SELECT * FROM (VALUES ('allow', 'ask', false), ('allow', 'deny', false), ('ask', 'deny', false), ('ask', 'ask', true),
      ('deny', 'ask', true), ('ask', 'allow', true)) x (account, own, forget) LOOP
    PERFORM pg_temp.console(mom);
    PERFORM context.set_agent_account(aid, vault, 'allow'), context.set_agent_account(aid, mail, item.own), context.set_account_access(mail, item.account);
    PERFORM pg_temp.same(format('forget %s with %s', item.account, item.own), context.can_forget_agent(aid)::text, item.forget::text);
  END LOOP;

  -- A sync that runs goes on.
  PERFORM context.set_account_access(mail, 'deny');
  revision := (SELECT updated_at::text FROM ingest.connected_accounts WHERE id = mail);
  PERFORM context.set_account_access(mail, 'ask'), context.set_account_access(mail, 'ask'), context.set_agent_account(aid, mail, NULL);
  PERFORM pg_temp.same('the revision for the sync', (SELECT updated_at::text FROM ingest.connected_accounts WHERE id = mail), revision);
  UPDATE ingest.connected_accounts SET enabled = false WHERE id = mail;
  PERFORM pg_temp.same('another revision', (SELECT updated_at::text <> revision FROM ingest.connected_accounts WHERE id = mail)::text, 'true');
  PERFORM pg_temp.assistant(mom, 'app');
  PERFORM pg_temp.want('use_account', mail);
  asked := pg_temp.request('use_account');
  PERFORM pg_temp.console(mom);
  DELETE FROM ingest.connected_accounts WHERE id = mail;
  PERFORM pg_temp.same('the question without the account', context.answer_request(asked, true)::text, NULL);
  RESET ROLE;
  PERFORM pg_temp.same('the log', (SELECT count(*)::text FROM mcp.auth_audit_log
    WHERE action IN ('account.access', 'agent.account') AND actor = 'console' AND details ->> 'connected_account_id' = vault::text), '10');
END;
$$;
ROLLBACK;
