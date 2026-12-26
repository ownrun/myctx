-- Remove every rule, so that the files after this one start clean. Runs before new migrations too.
-- Functions can name others that come later.
SET LOCAL check_function_bodies = off;
-- Nobody can call a function without a grant.
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM public;

DO $$
DECLARE
  statement text;
BEGIN
  FOR statement IN
    SELECT format('DROP POLICY %I ON %I.%I', policyname, schemaname, tablename)
    FROM pg_policies WHERE schemaname IN ('context', 'vault', 'mcp', 'ingest')
    UNION ALL
    SELECT format('DROP TRIGGER %I ON %s', t.tgname, t.tgrelid::regclass)
    FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
    WHERE NOT t.tgisinternal AND c.relnamespace::regnamespace::text IN ('context', 'vault', 'mcp', 'ingest')
  LOOP
    EXECUTE statement;
  END LOOP;

  -- One statement each, because they use each other. No CASCADE, so nothing else can go with them.
  SELECT 'DROP VIEW ' || string_agg(oid::regclass::text, ', ') INTO statement
  FROM pg_class WHERE relkind = 'v' AND relnamespace::regnamespace::text IN ('context', 'vault', 'mcp', 'ingest');
  IF statement IS NOT NULL THEN EXECUTE statement; END IF;

  -- Keep the functions that columns call. They belong to tables/01_schemas.sql.
  SELECT 'DROP FUNCTION ' || string_agg(oid::regprocedure::text, ', ') INTO statement
  FROM pg_proc p WHERE pronamespace::regnamespace::text IN ('context', 'vault', 'mcp', 'ingest')
    AND NOT EXISTS (SELECT FROM pg_depend WHERE refclassid = 'pg_proc'::regclass AND refobjid = p.oid
      AND classid IN ('pg_constraint'::regclass, 'pg_attrdef'::regclass));
  IF statement IS NOT NULL THEN EXECUTE statement; END IF;

  -- Versions up to v0.1.10 used a second role for files and secrets.
  IF to_regrole('myctx_vault') IS NOT NULL THEN
    REVOKE ALL ON SCHEMA context, vault, mcp, ingest FROM myctx_vault;
    REVOKE ALL ON ALL TABLES IN SCHEMA context, vault, mcp, ingest FROM myctx_vault;
    REVOKE ALL ON ALL SEQUENCES IN SCHEMA context, vault, mcp, ingest FROM myctx_vault;
    REVOKE ALL ON ALL FUNCTIONS IN SCHEMA context, vault, mcp, ingest FROM myctx_vault;
  END IF;
END;
$$;

REVOKE ALL ON SCHEMA context, vault, mcp, ingest FROM public, myctx_user, myctx_mcp;
REVOKE ALL ON ALL TABLES IN SCHEMA context, vault, mcp, ingest FROM public, myctx_user, myctx_mcp;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA context, vault, mcp, ingest FROM public, myctx_user, myctx_mcp;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA context, vault, mcp, ingest FROM public, myctx_user, myctx_mcp;
