DO $$
DECLARE src text := pg_get_functiondef('context.observe_agent(jsonb,bigint)'::regprocedure);
BEGIN
  IF strpos(src,'context.token_scopes()') = 0 THEN RAISE EXCEPTION 'observe_agent has changed'; END IF;
  EXECUTE replace(src,'context.token_scopes()','context.acting_scopes()');
END;
$$;

CREATE OR REPLACE FUNCTION context.acting_scopes() RETURNS text[] LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE aid text := nullif(current_setting('myctx.agent_id',true),'');
BEGIN
  IF aid IS NULL THEN RETURN context.token_scopes(); END IF;
  RETURN coalesce((SELECT context.agent_scope_subset(context.token_scopes(),selected_only,files_enabled)
    FROM vault.agents WHERE user_id = context.acting_user_id() AND agent_id = aid),'{}');
END;
$$;
