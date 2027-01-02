-- One secret of a password manager: the person allows it in the console, their phone answers, one call gets it.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('s_mom'), ('s_dad');

CREATE FUNCTION pg_temp.want(p_connected_account uuid, p_item text, p_key text DEFAULT 'totp') RETURNS text
LANGUAGE sql AS $$
  SELECT status FROM context.ask_action(
    jsonb_build_object('do', 'show_password', 'connected_account_id', p_connected_account, 'item_id', p_item, 'key', p_key), '{}', NULL, 'To sign in')
$$;
CREATE FUNCTION pg_temp.request(p_item text) RETURNS uuid
LANGUAGE sql SECURITY DEFINER AS $$
  SELECT id FROM context.action_requests WHERE action ->> 'item_id' = p_item ORDER BY asked_at DESC LIMIT 1
$$;
-- What the assistant hears: over, ask the phone, wait or look.
CREATE FUNCTION pg_temp.poll(p_request uuid) RETURNS text
LANGUAGE sql AS $$
  SELECT coalesce((SELECT CASE WHEN sign_in IS NOT NULL THEN 'look' WHEN again_in BETWEEN 1 AND 4 THEN 'wait' WHEN again_in IS NULL THEN 'ask' END
    FROM context.poll_password_request(p_request)), 'over')
$$;
CREATE FUNCTION pg_temp.ask_phone(p_connected_account uuid, p_request uuid, p_sign_in bytea) RETURNS text
LANGUAGE sql AS $$
  SELECT pg_temp.refusal(format(
    'INSERT INTO ingest.password_sign_ins (connected_account_id, request_id, sign_in, ends_at) VALUES (%L, %L, %L, now() + interval ''15 minutes'')',
    p_connected_account, p_request, p_sign_in))
$$;
-- Whether the answer counts for a day from now, and not from when the assistant asked.
CREATE FUNCTION pg_temp.for_a_day(p_request uuid) RETURNS text
LANGUAGE sql SECURITY DEFINER AS $$
  SELECT (answer_until - clock_timestamp() BETWEEN interval '23:59' AND interval '24:00')::text
  FROM context.action_requests WHERE id = p_request
$$;
CREATE FUNCTION pg_temp.asked_long_ago(p_item text) RETURNS void
LANGUAGE sql SECURITY DEFINER AS $$
  UPDATE context.action_requests SET answer_until = clock_timestamp() + interval '1 minute' WHERE id = pg_temp.request(p_item)
$$;
-- The assistant asks and the person allows it.
CREATE FUNCTION pg_temp.allowed(p_mom uuid, p_connected_account uuid, p_item text) RETURNS uuid
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_temp.assistant(p_mom, 'home', 'context:read');
  PERFORM pg_temp.same('ask for ' || p_item, pg_temp.want(p_connected_account, p_item), 'pending');
  PERFORM pg_temp.asked_long_ago(p_item);
  PERFORM pg_temp.console(p_mom);
  PERFORM pg_temp.same('allow ' || p_item, context.answer_request(pg_temp.request(p_item), true) ->> 'do', 'show_password');
  PERFORM pg_temp.same('a day after the click for ' || p_item, pg_temp.for_a_day(pg_temp.request(p_item)), 'true');
  RETURN pg_temp.request(p_item);
END;
$$;

DO $$
DECLARE
  mom uuid := context.resolve_user_id('s_mom');
  dad uuid := context.resolve_user_id('s_dad');
  sealed bytea := decode('02' || repeat('00', 48), 'hex');
  vault uuid; other uuid; asked uuid; app text;
BEGIN
  INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login) VALUES (mom, 'Vault', 'bitwarden', '{}', sealed)
    RETURNING id INTO vault;
  INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login) VALUES (mom, 'Work', 'bitwarden', '{}', sealed)
    RETURNING id INTO other;

  -- Only for an account that it may use, and at any level.
  SET LOCAL ROLE myctx_request;
  FOREACH app IN ARRAY ARRAY['home', 'work'] LOOP
    PERFORM pg_temp.assistant(mom, app, 'context:read');
    PERFORM pg_temp.same('without Allow', pg_temp.refusal(format('SELECT pg_temp.want(%L, ''1'')', vault)), '42501');
    RESET ROLE;
    UPDATE context.agents SET level = 'read' WHERE user_id = mom;
    INSERT INTO context.agent_accounts SELECT mom, current_setting('myctx.agent_id'), c, 'allow' FROM unnest(ARRAY[vault, other]) c;
    SET LOCAL ROLE myctx_request;
  END LOOP;
  PERFORM pg_temp.assistant(mom, 'home', 'vault:read');
  PERFORM pg_temp.same('a sign-in for files', pg_temp.refusal(format('SELECT pg_temp.want(%L, ''1'')', vault)), '42501');

  -- Before the click nobody can ask the phone.
  PERFORM pg_temp.assistant(mom, 'home', 'context:read');
  PERFORM pg_temp.same('ask', pg_temp.want(vault, '1'), 'pending');
  asked := pg_temp.request('1');
  PERFORM pg_temp.same('before the click', pg_temp.poll(asked), 'over');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('the phone before the click', pg_temp.ask_phone(vault, asked, sealed), '42501');
  PERFORM context.answer_request(asked, true);
  PERFORM pg_temp.same('the person sees it after the click', (SELECT count(*)::text FROM context.action_requests), '1');
  PERFORM pg_temp.same('another connected account', pg_temp.ask_phone(other, asked, sealed), '42501');
  PERFORM pg_temp.console(dad);
  PERFORM pg_temp.same('another person', pg_temp.ask_phone(vault, asked, sealed), '42501');
  PERFORM pg_temp.assistant(mom, 'home', 'context:read');
  PERFORM pg_temp.same('an assistant asks the phone', pg_temp.ask_phone(vault, asked, sealed), '42501');
  PERFORM pg_temp.same('nobody asked the phone', pg_temp.poll(asked), 'ask');

  -- Only the assistant that asked hears the answer, and it does not ask the other server all the time.
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('ask the phone', pg_temp.ask_phone(vault, asked, sealed), 'allowed');
  INSERT INTO ingest.password_sign_ins (connected_account_id, sign_in, ends_at) VALUES (vault, sealed, now() + interval '15 minutes');
  PERFORM pg_temp.same('the person in the console', pg_temp.poll(asked), 'over');
  PERFORM pg_temp.assistant(mom, 'work', 'context:read');
  PERFORM pg_temp.same('another assistant', pg_temp.poll(asked), 'over');
  PERFORM pg_temp.same('another assistant ends it', context.end_password_sign_in(asked, sealed, 'approved')::text, 'false');
  PERFORM pg_temp.assistant(mom, 'home', 'context:read');
  PERFORM pg_temp.same('sees the request to the phone', (SELECT count(*)::text FROM ingest.password_sign_ins), '0');
  PERFORM pg_temp.same('first look', pg_temp.poll(asked), 'look');
  PERFORM pg_temp.same('second look', pg_temp.poll(asked), 'wait');

  -- One call gets it. A newer request to the phone stays.
  PERFORM pg_temp.same('an older sign-in', context.end_password_sign_in(asked, sealed || '\x00', 'approved')::text, 'false');
  PERFORM pg_temp.same('unknown answer', pg_temp.refusal(format('SELECT context.end_password_sign_in(%L, %L, ''yes'')', asked, sealed)), '22023');
  PERFORM pg_temp.same('gone', context.end_password_sign_in(asked, sealed, 'gone')::text, 'true');
  PERFORM pg_temp.same('after gone', pg_temp.poll(asked), 'ask');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('ask the phone again', pg_temp.ask_phone(vault, asked, sealed), 'allowed');
  PERFORM pg_temp.assistant(mom, 'home', 'context:read');
  PERFORM pg_temp.same('the first call', context.end_password_sign_in(asked, sealed, 'approved')::text, 'true');
  PERFORM pg_temp.same('the second call', context.end_password_sign_in(asked, sealed, 'approved')::text, 'false');
  PERFORM pg_temp.same('after the secret', pg_temp.poll(asked), 'over');
  PERFORM pg_temp.same('no result either', (SELECT count(*)::text FROM context.request_result(asked)), '0');
  RESET ROLE;
  PERFORM pg_temp.same('the log', (SELECT string_agg(action || ' ' || actor, ', ' ORDER BY id) FROM mcp.auth_audit_log
    WHERE details ->> 'request_id' = asked::text AND details ->> 'item_id' = '1' AND details ->> 'key' = 'totp'
      AND details ->> 'connected_account_id' = vault::text),
    'request.ask mcp, request.allow console, request.use mcp');
  PERFORM pg_temp.same('the request for the list stays', (SELECT count(*)::text FROM ingest.password_sign_ins), '1');

  -- A no on the phone counts like one in the console, for this item only.
  SET LOCAL ROLE myctx_request;
  asked := pg_temp.allowed(mom, vault, '2');
  PERFORM pg_temp.ask_phone(vault, asked, sealed);
  PERFORM pg_temp.assistant(mom, 'home', 'context:read');
  PERFORM pg_temp.asked_long_ago('2');
  PERFORM pg_temp.same('the phone says no', context.end_password_sign_in(asked, sealed, 'denied')::text, 'true');
  PERFORM pg_temp.same('after a no', pg_temp.poll(asked), 'over');
  PERFORM pg_temp.same('the result', (SELECT status FROM context.request_result(asked)), 'denied');
  PERFORM pg_temp.same('a day after the no', pg_temp.for_a_day(asked), 'true');
  PERFORM pg_temp.same('the same item', pg_temp.want(vault, '2'), 'denied');
  PERFORM pg_temp.same('another field', pg_temp.want(vault, '2', 'password'), 'denied');
  PERFORM pg_temp.same('the same ID in another connected account', pg_temp.want(other, '2'), 'pending');
  PERFORM pg_temp.same('another item', pg_temp.want(vault, '3'), 'pending');

  -- The person can still say no after the click, and that ends the request to the phone.
  asked := pg_temp.allowed(mom, vault, '7');
  PERFORM pg_temp.ask_phone(vault, asked, sealed);
  PERFORM pg_temp.asked_long_ago('7');
  PERFORM pg_temp.same('a no after the click', context.answer_request(asked, false) ->> 'do', 'show_password');
  PERFORM pg_temp.same('a day after that no', pg_temp.for_a_day(asked), 'true');
  PERFORM pg_temp.same('allow again', context.answer_request(asked, true)::text, NULL);
  PERFORM pg_temp.same('the phone after that no', (SELECT count(*)::text FROM ingest.password_sign_ins WHERE request_id = asked), '0');
  PERFORM pg_temp.assistant(mom, 'home', 'context:read');
  PERFORM pg_temp.same('the assistant after that no', context.end_password_sign_in(asked, sealed, 'approved')::text, 'false');
  PERFORM pg_temp.same('the result of that no', (SELECT status FROM context.request_result(asked)), 'denied');

  -- An approval that comes too late ends only the request to the phone.
  asked := pg_temp.allowed(mom, vault, '8');
  PERFORM pg_temp.ask_phone(vault, asked, sealed);
  RESET ROLE;
  UPDATE ingest.password_sign_ins SET ends_at = clock_timestamp() WHERE request_id = asked;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.assistant(mom, 'home', 'context:read');
  PERFORM pg_temp.same('too late', context.end_password_sign_in(asked, sealed, 'approved')::text, 'false');
  PERFORM pg_temp.same('after too late', pg_temp.poll(asked), 'ask');

  -- Any change of what the assistant may do ends what was allowed, also if it is the same as before.
  asked := pg_temp.allowed(mom, vault, '4');
  PERFORM pg_temp.ask_phone(vault, asked, sealed);
  RESET ROLE;
  UPDATE context.agents SET access_revision = access_revision + 1 WHERE user_id = mom;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.assistant(mom, 'home', 'context:read');
  PERFORM pg_temp.same('after a change', pg_temp.poll(asked), 'over');
  PERFORM pg_temp.same('the answer after a change', context.end_password_sign_in(asked, sealed, 'approved')::text, 'false');
  PERFORM pg_temp.same('the result after a change', (SELECT count(*)::text FROM context.request_result(asked)), '0');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('the phone after a change', pg_temp.ask_phone(vault, asked, sealed), '42501');

  -- A pause ends the request to the phone, and the person can ask it again. A day after the click all is over.
  asked := pg_temp.allowed(mom, vault, '5');
  PERFORM pg_temp.ask_phone(vault, asked, sealed);
  UPDATE ingest.connected_accounts SET enabled = false WHERE id = vault;
  UPDATE ingest.connected_accounts SET enabled = true WHERE id = vault;
  PERFORM pg_temp.assistant(mom, 'home', 'context:read');
  PERFORM pg_temp.same('after a pause', pg_temp.poll(asked), 'ask');
  PERFORM pg_temp.console(mom);
  PERFORM pg_temp.same('the phone after a pause', pg_temp.ask_phone(vault, asked, sealed), 'allowed');
  RESET ROLE;
  UPDATE context.action_requests SET answer_until = now() WHERE id = asked;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.assistant(mom, 'home', 'context:read');
  PERFORM pg_temp.same('a day later', pg_temp.poll(asked), 'over');
  -- The next question removes it, and what waits for the phone goes with it.
  PERFORM pg_temp.want(vault, '6');
  RESET ROLE;
  PERFORM pg_temp.same('nothing is left', (SELECT count(*)::text FROM ingest.password_sign_ins WHERE request_id = asked), '0');

  -- Without the connected account there is nothing to allow any more.
  SET LOCAL ROLE myctx_request;
  asked := pg_temp.allowed(mom, vault, '9');
  DELETE FROM ingest.connected_accounts WHERE id = vault;
  PERFORM pg_temp.assistant(mom, 'home', 'context:read');
  PERFORM pg_temp.same('without the connected account', pg_temp.poll(asked), 'over');
  PERFORM pg_temp.same('the result without the connected account', (SELECT count(*)::text FROM context.request_result(asked)), '0');
END;
$$;
ROLLBACK;
