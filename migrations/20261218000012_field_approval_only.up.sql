-- Record readers may ask for a field. No OAuth permission releases it.
-- Keep the existing per-client decision, version, replay and audit checks.
CREATE OR REPLACE FUNCTION context.agent_scope_subset(original text[], limited boolean, files boolean)
RETURNS text[] LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
  SELECT ARRAY(
    SELECT DISTINCT s FROM unnest(original) s
    WHERE s <> 'secrets:read'
      AND (files OR s NOT IN ('vault:read','vault:write'))
      AND (NOT limited OR s NOT IN ('sharing:write','sources:read','sources:write'))
    ORDER BY 1
  )
$$;

DO $$
DECLARE
  gate regprocedure;
  src text;
  old_check constant text := 'context.has_scope(''secrets:read'')';
  reader constant text := '(context.has_scope(''context:read'') OR context.has_scope(''vault:read''))';
  old_scope constant text := $body$IF p_required = 'secrets:read' THEN
    RETURN context.acting_scopes() && ARRAY['console:full','secrets:read','vault:read'];
  END IF;
  $body$;
BEGIN
  FOREACH gate IN ARRAY ARRAY['vault.request_secret_key(uuid,text,uuid)'::regprocedure,
                               'vault.remember_agent_name(text)'::regprocedure,
                               'vault.log_secret_read(uuid,integer,text,text[])'::regprocedure] LOOP
    src := pg_get_functiondef(gate);
    IF strpos(src,old_check) = 0 THEN RAISE EXCEPTION 'Unknown approval check in %',gate; END IF;
    IF gate = 'vault.request_secret_key(uuid,text,uuid)'::regprocedure THEN
      IF strpos(src,'vault.log_secret_read(') = 0 THEN RAISE EXCEPTION 'Unknown audit call'; END IF;
      src := replace(src,'vault.log_secret_read(','vault.log_approved_field(');
    END IF;
    EXECUTE replace(src,old_check,reader);
  END LOOP;
  src := pg_get_functiondef('context.has_scope(text)'::regprocedure);
  IF strpos(src,old_scope) = 0 THEN RAISE EXCEPTION 'Unknown scope gate'; END IF;
  EXECUTE replace(src,old_scope,'');
END;
$$;

-- Only the approval function can call the inner writer on a notes-only
-- transaction. Keep the original Console audit API behind its vault gate.
ALTER FUNCTION vault.log_secret_read(uuid,integer,text,text[]) RENAME TO log_approved_field;
DO $$
BEGIN
  IF to_regrole('myctx_vault') IS NOT NULL THEN
    REVOKE EXECUTE ON FUNCTION vault.log_approved_field(uuid,integer,text,text[]) FROM myctx_vault;
  END IF;
END;
$$;
CREATE FUNCTION vault.log_secret_read(p_item_id uuid,p_version integer,p_space text,p_keys text[])
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT context.has_scope('vault:read') THEN
    RAISE EXCEPTION 'permission denied for vault secret read audit' USING ERRCODE = '42501';
  END IF;
  PERFORM vault.log_approved_field(p_item_id,p_version,p_space,p_keys);
END;
$$;
REVOKE ALL ON FUNCTION vault.log_secret_read(uuid,integer,text,text[]) FROM PUBLIC;
SELECT context.grant_static_roles();
