-- Prepares a PostgreSQL 18 database for myctx: roles, extensions and the owner. Run it before
-- `myctx db migrate`, connected to the database of myctx. It needs a superuser, or a role that owns
-- the database and has CREATEROLE and CREATEDB. That role must run it again later, because only it
-- may change the roles it created. It checks this first, then changes all or nothing.
-- Running it again corrects the settings below. It leaves passwords, connection limits and disabled
-- logins alone.

-- `myctx_owner` owns the database and must not decide which functions the administrator calls.
-- Never call a function that `myctx_owner` owns here.
SET search_path = pg_catalog;

DO $$
DECLARE
  statement text;
  admin pg_roles;
  owner oid := (SELECT datdba FROM pg_database WHERE datname = current_database());
  first_setup boolean := owner IS DISTINCT FROM to_regrole('myctx_owner');
BEGIN
  SELECT * INTO admin FROM pg_roles WHERE rolname = current_user;
  IF current_setting('server_version_num')::integer < 180000 THEN
    RAISE EXCEPTION 'myctx needs PostgreSQL 18, this is %', current_setting('server_version');
  END IF;
  IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname IN ('context', 'myctx_mcp', 'myctx_user')) THEN
    RAISE EXCEPTION 'Found old database roles. Stop all clients and follow docs/decisions/0026-clean-up-in-the-worker.md section 6.2 before setup';
  END IF;
  IF current_database() IN ('postgres', 'template1') OR first_setup AND to_regnamespace('context') IS NULL
    AND EXISTS (SELECT FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema')) THEN
    RAISE EXCEPTION 'database % is not for myctx. Connect to an empty one', current_database();
  END IF;
  IF NOT admin.rolsuper AND EXISTS (SELECT FROM pg_roles
    WHERE rolname IN ('myctx_owner', 'myctx_runtime', 'myctx_request')
      AND NOT pg_has_role(admin.oid, oid, 'MEMBER WITH ADMIN OPTION')) THEN
    RAISE EXCEPTION 'another administrator created the roles of myctx. Use that one or a superuser, not %', current_user;
  END IF;
  IF NOT admin.rolsuper AND NOT (admin.rolcreaterole
    AND (NOT first_setup OR admin.rolcreatedb AND pg_has_role(admin.oid, owner, 'USAGE'))) THEN
    RAISE EXCEPTION 'role % must be a superuser, or own database % and have CREATEROLE and CREATEDB',
      current_user, current_database();
  END IF;

  -- The owner. It migrates and runs maintenance.
  IF to_regrole('myctx_owner') IS NULL THEN CREATE ROLE myctx_owner LOGIN; END IF;
  -- The login of the server. It reaches records only by switching to the role below.
  IF to_regrole('myctx_runtime') IS NULL THEN CREATE ROLE myctx_runtime LOGIN NOINHERIT CONNECTION LIMIT 20; END IF;
  -- Every request of a person. The rules decide which rows.
  IF to_regrole('myctx_request') IS NULL THEN CREATE ROLE myctx_request NOINHERIT; END IF;

  -- Only what is wrong, because some of these need a superuser.
  FOR statement IN
    SELECT format('ALTER ROLE %I %s', rolname, concat_ws(' ',
      CASE WHEN rolsuper THEN 'NOSUPERUSER' END,
      CASE WHEN rolcreatedb THEN 'NOCREATEDB' END,
      CASE WHEN rolcreaterole THEN 'NOCREATEROLE' END,
      CASE WHEN rolreplication THEN 'NOREPLICATION' END,
      CASE WHEN rolbypassrls THEN 'NOBYPASSRLS' END,
      CASE WHEN rolcanlogin AND rolname = 'myctx_request' THEN 'NOLOGIN' END,
      CASE WHEN rolinherit AND rolname IN ('myctx_runtime', 'myctx_request') THEN 'NOINHERIT' END))
    FROM pg_roles
    WHERE rolname IN ('myctx_owner', 'myctx_runtime', 'myctx_request')
      AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls
        OR rolcanlogin AND rolname = 'myctx_request'
        OR rolinherit AND rolname IN ('myctx_runtime', 'myctx_request'))
  LOOP
    EXECUTE statement;
  END LOOP;

  -- The rules do this too, but a plain pg_dump does not contain it.
  EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO myctx_runtime', current_database());

  GRANT myctx_request TO myctx_runtime WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;

  -- For queries outside of a user's transaction. Switching the role does not change these.
  ALTER ROLE myctx_runtime SET search_path = pg_catalog, context, public;
  ALTER ROLE myctx_runtime SET statement_timeout = '10s';
  ALTER ROLE myctx_runtime SET lock_timeout = '2s';
  ALTER ROLE myctx_runtime SET idle_in_transaction_session_timeout = '30s';
  ALTER ROLE myctx_owner SET search_path = public;

  REVOKE CREATE ON SCHEMA public FROM public;
  CREATE EXTENSION IF NOT EXISTS pg_trgm SCHEMA public;
  CREATE EXTENSION IF NOT EXISTS unaccent SCHEMA public;

  -- Last, because an administrator without superuser gives up the database here.
  IF first_setup THEN
    -- Without superuser, only a member of the new owner can hand over the database.
    GRANT myctx_owner TO CURRENT_USER WITH INHERIT TRUE, SET TRUE;
    EXECUTE format('ALTER DATABASE %I OWNER TO myctx_owner', current_database());
    -- It must still be able to connect, to run this again or to install extensions.
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO CURRENT_USER', current_database());
    REVOKE myctx_owner FROM CURRENT_USER;
  END IF;
END $$;

RESET search_path;
