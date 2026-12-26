-- Prepares a PostgreSQL 18 database for myctx: roles, extensions and the owner. Run it before
-- `myctx db migrate`, connected to the database of myctx, as a superuser or a role with
-- CREATEROLE that owns the database. Running it again corrects the settings below. It leaves
-- passwords, connection limits and disabled logins alone.

-- `context` owns the database and must not decide which functions the administrator calls.
-- Never call a function that `context` owns here.
SET search_path = pg_catalog;

DO $$
DECLARE
  statement text;
BEGIN
  IF current_database() IN ('postgres', 'template1') THEN
    RAISE EXCEPTION 'connect to the database of myctx, not to %', current_database();
  END IF;

  -- The owner. It migrates and runs maintenance.
  IF to_regrole('context') IS NULL THEN CREATE ROLE context LOGIN; END IF;
  -- The login of the server. It reaches records only by switching to one of the two roles below.
  IF to_regrole('myctx_mcp') IS NULL THEN CREATE ROLE myctx_mcp LOGIN NOINHERIT CONNECTION LIMIT 20; END IF;
  -- Notes, and the same with files and secrets. The rules decide which rows.
  IF to_regrole('myctx_user') IS NULL THEN CREATE ROLE myctx_user NOINHERIT; END IF;
  IF to_regrole('myctx_vault') IS NULL THEN CREATE ROLE myctx_vault; END IF;

  -- Only what is wrong, because some of these need a superuser.
  FOR statement IN
    SELECT format('ALTER ROLE %I %s', rolname, concat_ws(' ',
      CASE WHEN rolsuper THEN 'NOSUPERUSER' END,
      CASE WHEN rolcreatedb THEN 'NOCREATEDB' END,
      CASE WHEN rolcreaterole THEN 'NOCREATEROLE' END,
      CASE WHEN rolreplication THEN 'NOREPLICATION' END,
      CASE WHEN rolbypassrls THEN 'NOBYPASSRLS' END,
      CASE WHEN rolcanlogin AND rolname IN ('myctx_user', 'myctx_vault') THEN 'NOLOGIN' END,
      CASE WHEN rolinherit AND rolname IN ('myctx_mcp', 'myctx_user') THEN 'NOINHERIT' END))
    FROM pg_roles
    WHERE rolname IN ('context', 'myctx_mcp', 'myctx_user', 'myctx_vault')
      AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls
        OR rolcanlogin AND rolname IN ('myctx_user', 'myctx_vault')
        OR rolinherit AND rolname IN ('myctx_mcp', 'myctx_user'))
  LOOP
    EXECUTE statement;
  END LOOP;

  -- The rules do this too, but a plain pg_dump does not contain it.
  EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO myctx_mcp', current_database());

  GRANT myctx_user TO myctx_vault WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;
  GRANT myctx_user, myctx_vault TO myctx_mcp WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
END $$;

-- For queries outside of a user's transaction. Switching the role does not change these.
ALTER ROLE myctx_mcp SET search_path = pg_catalog, context, public;
ALTER ROLE myctx_mcp SET statement_timeout = '10s';
ALTER ROLE myctx_mcp SET lock_timeout = '2s';
ALTER ROLE myctx_mcp SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE context SET search_path = public;

REVOKE CREATE ON SCHEMA public FROM public;
CREATE EXTENSION IF NOT EXISTS pg_trgm SCHEMA public;
CREATE EXTENSION IF NOT EXISTS unaccent SCHEMA public;

-- Last, because an administrator without superuser gives up the database here.
DO $$
BEGIN
  IF (SELECT datdba <> 'context'::regrole FROM pg_database WHERE datname = current_database()) THEN
    -- Without superuser, only a member of the new owner can hand over the database.
    GRANT context TO CURRENT_USER WITH INHERIT FALSE, SET TRUE;
    EXECUTE format('ALTER DATABASE %I OWNER TO context', current_database());
    REVOKE context FROM CURRENT_USER;
  END IF;
END $$;

RESET search_path;
