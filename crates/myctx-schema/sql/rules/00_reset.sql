-- Remove every rule, so that the files after this one start clean. Runs before new migrations too.
-- Functions can name others that come later.
SET LOCAL check_function_bodies = off;
-- Nobody can call a function without a grant.
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM public;

DO $$
DECLARE
  ours text[] := ARRAY(SELECT nspname FROM pg_namespace WHERE nspname IN ('context', 'mcp', 'ingest'));
  statement text;
  name text;
BEGIN
  -- An autovacuum that starts now would wait for the changed rights, and a later migration for the autovacuum.
  SELECT 'LOCK TABLE ' || string_agg(oid::regclass::text, ', ' ORDER BY oid) INTO statement
  FROM pg_class WHERE relkind = 'r' AND relnamespace::regnamespace::text = ANY(ours);
  IF statement IS NOT NULL THEN EXECUTE statement; END IF;

  FOR statement IN
    SELECT format('DROP POLICY %I ON %I.%I', policyname, schemaname, tablename)
    FROM pg_policies WHERE schemaname = ANY(ours)
    UNION ALL
    SELECT format('DROP TRIGGER %I ON %s', t.tgname, t.tgrelid::regclass)
    FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
    WHERE NOT t.tgisinternal AND c.relnamespace::regnamespace::text = ANY(ours)
  LOOP
    EXECUTE statement;
  END LOOP;

  -- One statement each, because they use each other. No CASCADE, so nothing else can go with them.
  SELECT 'DROP VIEW ' || string_agg(oid::regclass::text, ', ') INTO statement
  FROM pg_class WHERE relkind = 'v' AND relnamespace::regnamespace::text = ANY(ours);
  IF statement IS NOT NULL THEN EXECUTE statement; END IF;

  -- Keep the functions that columns call. They belong to tables/01_schemas.sql.
  SELECT 'DROP FUNCTION ' || string_agg(oid::regprocedure::text, ', ') INTO statement
  FROM pg_proc p WHERE pronamespace::regnamespace::text = ANY(ours)
    AND NOT EXISTS (SELECT FROM pg_depend WHERE refclassid = 'pg_proc'::regclass AND refobjid = p.oid
      AND classid IN ('pg_constraint'::regclass, 'pg_attrdef'::regclass));
  IF statement IS NOT NULL THEN EXECUTE statement; END IF;

  FOREACH name IN ARRAY ours LOOP
    EXECUTE format('REVOKE ALL ON SCHEMA %I FROM public, myctx_request, myctx_runtime', name);
    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM public, myctx_request, myctx_runtime', name);
    EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA %I FROM public, myctx_request, myctx_runtime', name);
    EXECUTE format('REVOKE ALL ON ALL FUNCTIONS IN SCHEMA %I FROM public, myctx_request, myctx_runtime', name);
  END LOOP;
END;
$$;
