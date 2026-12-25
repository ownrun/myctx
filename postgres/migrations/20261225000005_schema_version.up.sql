-- The server compares the applied migrations with its own before it starts.
ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_schema_version;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context.grant_roles_before_schema_version();
  -- The SQL demo applies these files with psql, which keeps no such table.
  IF to_regrole('myctx_mcp') IS NOT NULL AND to_regclass('public._sqlx_migrations') IS NOT NULL THEN
    GRANT SELECT (version, checksum, success) ON public._sqlx_migrations TO myctx_mcp;
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
