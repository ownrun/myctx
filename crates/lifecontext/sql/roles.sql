-- Static 4-role cluster bootstrap for lifecontext (PostgreSQL 18).
-- Run once per cluster as a role with CREATEROLE (e.g. postgres or managed PG admin)
-- connected to the target database (default: context).
-- Recommended order: run this file BEFORE `lifecontext migrate`.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'context') THEN
    CREATE ROLE context LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_user') THEN
    CREATE ROLE lifecontext_user NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_vault') THEN
    CREATE ROLE lifecontext_vault NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_mcp') THEN
    CREATE ROLE lifecontext_mcp
      LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS CONNECTION LIMIT 20;
  END IF;

  EXECUTE format('GRANT CONNECT ON DATABASE %I TO lifecontext_mcp', current_database());
END $$;

-- Capability inheritance: lifecontext_vault inherits lifecontext_user (cannot SET role downward).
GRANT lifecontext_user TO lifecontext_vault WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;

-- Runtime proxy can SET LOCAL ROLE to either capability role, with NOINHERIT.
GRANT lifecontext_user  TO lifecontext_mcp WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
GRANT lifecontext_vault TO lifecontext_mcp WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;

-- Public schema hardening
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- Session defaults on proxy role (ALTER ROLE SET does not fire on SET LOCAL ROLE)
ALTER ROLE lifecontext_mcp SET search_path = pg_catalog, context, public;
ALTER ROLE lifecontext_mcp SET statement_timeout = '10s';
ALTER ROLE lifecontext_mcp SET lock_timeout = '2s';
ALTER ROLE lifecontext_mcp SET idle_in_transaction_session_timeout = '30s';

-- Apply object grants immediately if migrations already ran and caller can execute grant_static_roles()
DO $$
DECLARE
  v_fn_oid OID;
BEGIN
  SELECT p.oid INTO v_fn_oid
  FROM pg_catalog.pg_proc p
  JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = 'context'
    AND p.proname = 'grant_static_roles'
    AND p.pronargs = 0;

  IF v_fn_oid IS NOT NULL THEN
    IF pg_catalog.has_schema_privilege('context', 'USAGE')
       AND pg_catalog.has_function_privilege(v_fn_oid, 'EXECUTE') THEN
      PERFORM context.grant_static_roles();
    ELSE
      RAISE NOTICE 'Run SELECT context.grant_static_roles(); as role context to apply object grants.';
    END IF;
  END IF;
END $$;

-- Also support role bootstrap after the embedding cache has been created.
DO $$
BEGIN
  IF to_regclass('context.item_embeddings') IS NOT NULL THEN
    GRANT SELECT, INSERT ON context.item_embeddings TO lifecontext_user;
  END IF;
END $$;

DO $$
BEGIN
  IF to_regprocedure('context.embedding_access(text)') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION context.embedding_access(TEXT) TO lifecontext_user;
  END IF;
END $$;

DO $$
BEGIN
  IF to_regclass('vault.file_pages') IS NOT NULL THEN
    GRANT SELECT, INSERT ON vault.file_pages TO lifecontext_vault;
  END IF;
END $$;

DO $$
BEGIN
  IF to_regprocedure('context.reserve_embedding_bytes(bigint,uuid)') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION context.reserve_embedding_bytes(BIGINT, UUID) TO lifecontext_user;
  END IF;
  IF to_regprocedure('context.upload_budget(boolean,uuid)') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION context.upload_budget(BOOLEAN, UUID) TO lifecontext_vault;
  END IF;
END $$;
