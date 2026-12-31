-- Act as a person in the console or as an assistant of that person. Only tests need it. Each is a new call,
-- as if it were a transaction of its own.
CREATE FUNCTION pg_temp.console(p_user uuid) RETURNS void
LANGUAGE sql AS $$
  SELECT set_config('myctx.user_id', p_user::text, true), set_config('myctx.scopes', 'console:full', true),
    set_config('myctx.agent_id', '', true), set_config('myctx.secret_client', '', true), set_config('myctx.actor', 'console', true),
    set_config('myctx.call', '', true), set_config('myctx.asked_by', '', true)
$$;

CREATE FUNCTION pg_temp.client(p_name text) RETURNS jsonb
LANGUAGE sql AS $$
  SELECT jsonb_build_object('issuer', 'https://id.example', 'subject', 'someone', 'client_id', p_name)
$$;

-- p_name is the client ID of the app. external-as is what the server calls an app that it cannot identify.
CREATE FUNCTION pg_temp.assistant(
  p_user uuid, p_name text, p_scopes text DEFAULT 'context:read,context:write,vault:read,vault:write,sharing:write',
  p_token text DEFAULT 'token'
) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM set_config('myctx.user_id', p_user::text, true), set_config('myctx.scopes', p_scopes, true),
    set_config('myctx.actor', p_name, true), set_config('myctx.call', '', true), set_config('myctx.asked_by', '', true),
    set_config('myctx.secret_client', (pg_temp.client(p_name) || jsonb_build_object('binding', p_token))::text, true);
  PERFORM set_config('myctx.agent_id', o.id, true)
    FROM context.observe_agent(pg_temp.client(p_name), extract(epoch FROM now())::bigint + 3600) o;
END;
$$;

-- What the assistant learns when it asks, by title. Someone else has to look up the titles, because it cannot see all.
CREATE FUNCTION pg_temp.titled(p_record uuid) RETURNS text
LANGUAGE sql SECURITY DEFINER AS $$
  SELECT coalesce((SELECT title FROM context.records WHERE id = p_record), 'nothing')
$$;
CREATE FUNCTION pg_temp.ask(p_read uuid[], p_edit uuid[] DEFAULT '{}', p_why text DEFAULT 'To help') RETURNS text
LANGUAGE sql AS $$
  SELECT string_agg(pg_temp.titled(record_id) || ' ' || status, ', ' ORDER BY pg_temp.titled(record_id) COLLATE "C")
  FROM context.ask_access(p_read, p_edit, p_why)
$$;

CREATE FUNCTION pg_temp.same(p_what text, p_got text, p_expected text) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
  IF p_got IS DISTINCT FROM p_expected THEN
    RAISE EXCEPTION E'FAIL: %\n  got      %\n  expected %', p_what, p_got, p_expected;
  END IF;
END;
$$;
-- The SQLSTATE of a statement that must fail, or "allowed".
CREATE FUNCTION pg_temp.refusal(p_statement text) RETURNS text
LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE p_statement;
  RETURN 'allowed';
EXCEPTION WHEN OTHERS THEN
  RETURN SQLSTATE;
END;
$$;
-- The same with the reason, such as person_required, or "nothing" if a policy hides the row. It changes nothing.
CREATE FUNCTION pg_temp.attempt(p_statement text) RETURNS text
LANGUAGE plpgsql AS $$
DECLARE
  n integer;
  why text;
BEGIN
  EXECUTE p_statement;
  GET DIAGNOSTICS n = ROW_COUNT;
  RAISE EXCEPTION 'undo' USING DETAIL = CASE n WHEN 0 THEN 'nothing' ELSE 'allowed' END;
EXCEPTION WHEN OTHERS THEN
  GET STACKED DIAGNOSTICS why = PG_EXCEPTION_DETAIL;
  RETURN coalesce(nullif(why, ''), SQLSTATE);
END;
$$;
