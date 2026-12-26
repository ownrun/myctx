-- Static 4-role cluster bootstrap for myctx (PostgreSQL 18).
-- Run once per cluster as a role with CREATEROLE (e.g. postgres or managed PG admin)
-- connected to the target database (default: context).
-- Run this file BEFORE `myctx db migrate`.

-- `context` owns the database and must not decide which functions the administrator calls.
SET search_path = pg_catalog;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'context') THEN
    CREATE ROLE context LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'myctx_user') THEN
    CREATE ROLE myctx_user NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'myctx_vault') THEN
    CREATE ROLE myctx_vault NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'myctx_mcp') THEN
    CREATE ROLE myctx_mcp
      LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS CONNECTION LIMIT 20;
  END IF;

  EXECUTE format('GRANT CONNECT ON DATABASE %I TO myctx_mcp', current_database());
  -- `myctx db migrate` does this too, but database grants are not part of a plain pg_dump.
  EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
END $$;

-- Capability inheritance: myctx_vault inherits myctx_user (cannot SET role downward).
GRANT myctx_user TO myctx_vault WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;

-- Runtime proxy can SET LOCAL ROLE to either capability role, with NOINHERIT.
GRANT myctx_user  TO myctx_mcp WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
GRANT myctx_vault TO myctx_mcp WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;

-- Public schema hardening
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- Session defaults on proxy role (ALTER ROLE SET does not fire on SET LOCAL ROLE)
ALTER ROLE myctx_mcp SET search_path = pg_catalog, context, public;
ALTER ROLE myctx_mcp SET statement_timeout = '10s';
ALTER ROLE myctx_mcp SET lock_timeout = '2s';
ALTER ROLE myctx_mcp SET idle_in_transaction_session_timeout = '30s';

-- `myctx db migrate` applies the object grants as `context`. Never run code owned by
-- `context` here, because this file runs as an administrator.
RESET search_path;
