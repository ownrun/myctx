-- Only the person sees what their assistant hid and showed again.
BEGIN;
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('hide_alice'), ('hide_bob');

DO $$
DECLARE
  alice uuid := context.resolve_user_id('hide_alice');
  bob uuid := context.resolve_user_id('hide_bob');
  account uuid;
BEGIN
  INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login)
  VALUES (alice, 'Scans', 'paperless', '{}', decode('02' || repeat('00', 48), 'hex')) RETURNING id INTO account;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(alice);
  PERFORM context.set_account_access(account, 'allow');
  INSERT INTO ingest.audit_log (owner_user_id, owner_role, connected_account_id, action, actor, details)
  VALUES (alice, 'hide_alice', account, 'email.dismissed', 'console', '{"changed":true}');
  PERFORM pg_temp.assistant(alice, 'app');
  PERFORM set_config('myctx.reason', 'Filed already', true);
  INSERT INTO ingest.audit_log (owner_user_id, owner_role, connected_account_id, action, actor, details)
  VALUES (alice, 'hide_alice', account, 'email.dismissed', 'app', '{"changed":true,"external_key":"first"}'),
         (alice, 'hide_alice', account, 'email.dismissed', 'app', '{"changed":true,"external_key":"second"}');
  PERFORM pg_temp.assistant(alice, 'app');
  INSERT INTO ingest.audit_log (owner_user_id, owner_role, connected_account_id, action, actor, details)
  VALUES (alice, 'hide_alice', account, 'email.dismissed', 'app', '{"changed":false}');
  PERFORM pg_temp.assistant(alice, 'app');
  PERFORM set_config('myctx.reason', '', true);
  INSERT INTO ingest.audit_log (owner_user_id, owner_role, connected_account_id, action, actor, details)
  VALUES (alice, 'hide_alice', account, 'email.undismissed', 'app', '{"changed":true}');
  PERFORM pg_temp.same('the assistant', (SELECT count(*) FROM context.assistant_actions())::text, '0');
  PERFORM pg_temp.console(bob);
  PERFORM pg_temp.same('somebody else', (SELECT count(*) FROM context.assistant_actions())::text, '0');
  PERFORM pg_temp.console(alice);
  PERFORM pg_temp.same('one entry per change', (SELECT string_agg(concat_ws(' ', agent_name, action, item_count, became, reason), ', ' ORDER BY call_id DESC)
    FROM context.assistant_actions()), 'app undismiss 1 Scans, app dismiss 2 Scans Filed already');
  ASSERT (SELECT bool_and(feed_account IS NOT DISTINCT FROM account) FROM context.assistant_actions()), 'links to the account';
  UPDATE ingest.connected_accounts SET enabled = false WHERE id = account;
  ASSERT (SELECT count(*) = 2 AND bool_and(feed_account IS NULL) FROM context.assistant_actions()), 'paused account';
  PERFORM pg_temp.same('not about access', (SELECT count(*) FROM context.assistant_actions(p_access_only => true))::text, '0');
  RESET ROLE;
  ASSERT (SELECT count(*) = 3 AND bool_and(new_data = jsonb_build_object('account', 'Scans', 'account_id', account) AND old_data IS NULL AND NOT allowed)
    FROM context.audit_log WHERE table_name = 'ingest.email_triage'), 'only the account name and ID';
END;
$$;
ROLLBACK;
