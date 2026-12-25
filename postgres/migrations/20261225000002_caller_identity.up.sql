-- A transaction with scopes must say who acts: an assistant by its ID, the console by
-- console:full, or a server worker by the background label. A lost assistant ID used to mean
-- that no limits apply.
CREATE OR REPLACE FUNCTION context.acting_scopes() RETURNS text[] LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  aid text := nullif(current_setting('myctx.agent_id',true),'');
  granted text[] := context.token_scopes();
BEGIN
  IF aid IS NOT NULL THEN
    RETURN coalesce((SELECT context.agent_scope_subset(granted,selected_only,files_enabled)
      FROM vault.agents WHERE user_id = context.acting_user_id() AND agent_id = aid),'{}');
  END IF;
  IF cardinality(granted) > 0 AND NOT 'console:full' = ANY(granted)
     AND current_setting('myctx.caller',true) IS DISTINCT FROM 'background' THEN
    -- A server bug. 42501 would reach the client as a normal refusal.
    RAISE EXCEPTION 'Unidentified caller';
  END IF;
  RETURN granted;
END;
$$;

-- Registering an assistant is what creates its ID.
DO $$
DECLARE src text := pg_get_functiondef('context.observe_agent(jsonb,bigint)'::regprocedure);
BEGIN
  IF strpos(src,'context.acting_scopes()') = 0 THEN RAISE EXCEPTION 'observe_agent has changed'; END IF;
  EXECUTE replace(src,'context.acting_scopes()','context.token_scopes()');
END;
$$;
