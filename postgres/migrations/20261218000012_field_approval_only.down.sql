DROP FUNCTION vault.log_secret_read(uuid,integer,text,text[]);
ALTER FUNCTION vault.log_approved_field(uuid,integer,text,text[]) RENAME TO log_secret_read;

CREATE OR REPLACE FUNCTION context.agent_scope_subset(original text[], limited boolean, files boolean)
RETURNS text[] LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
  SELECT ARRAY(
    SELECT DISTINCT CASE WHEN NOT files AND s = 'vault:read' THEN 'secrets:read' ELSE s END
    FROM unnest(original) s
    WHERE (files OR s <> 'vault:write')
      AND (NOT limited OR s NOT IN ('sharing:write','sources:read','sources:write'))
    ORDER BY 1
  )
$$;

DO $$
DECLARE
  gate regprocedure;
  src text;
  reader constant text := '(context.has_scope(''context:read'') OR context.has_scope(''vault:read''))';
BEGIN
  src := pg_get_functiondef('context.has_scope(text)'::regprocedure);
  IF strpos(src,'IF p_required IS NULL') = 0 THEN RAISE EXCEPTION 'Unknown scope gate'; END IF;
  EXECUTE replace(src,'IF p_required IS NULL',
    $body$IF p_required = 'secrets:read' THEN
    RETURN context.acting_scopes() && ARRAY['console:full','secrets:read','vault:read'];
  END IF;
  IF p_required IS NULL$body$);
  FOREACH gate IN ARRAY ARRAY['vault.request_secret_key(uuid,text,uuid)'::regprocedure,
                               'vault.remember_agent_name(text)'::regprocedure,
                               'vault.log_secret_read(uuid,integer,text,text[])'::regprocedure] LOOP
    src := pg_get_functiondef(gate);
    IF strpos(src,reader) = 0 THEN RAISE EXCEPTION 'Unknown approval check in %',gate; END IF;
    src := replace(src,'vault.log_approved_field(','vault.log_secret_read(');
    EXECUTE replace(src,reader,'context.has_scope(''secrets:read'')');
  END LOOP;
END;
$$;
SELECT context.grant_static_roles();
