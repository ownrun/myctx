DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_schema_version() RENAME TO grant_static_roles;
DO $$
BEGIN
  IF to_regrole('myctx_mcp') IS NOT NULL AND to_regclass('public._sqlx_migrations') IS NOT NULL THEN
    REVOKE SELECT (version, checksum, success) ON public._sqlx_migrations FROM myctx_mcp;
  END IF;
END;
$$;
