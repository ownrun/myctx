-- Offline RC1 import into an empty installation at the base migration.
-- Run myctx migrate straight afterwards. See CHANGELOG.md.
\set ON_ERROR_STOP on
BEGIN;
-- Keep the new database's roles, schema and migration ledger intact.
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = off;
DO $$
DECLARE
  relation regclass;
  populated boolean;
BEGIN
  -- Checked first so the revert hint below never reaches a database with data.
  IF EXISTS (SELECT FROM context.users) THEN
    RAISE EXCEPTION 'Destination already contains data in context.users';
  END IF;
  IF (SELECT count(*) FROM public._sqlx_migrations) <> 1 OR NOT EXISTS (
      SELECT FROM public._sqlx_migrations WHERE version = 20261218000002 AND success
  ) THEN
    RAISE EXCEPTION 'Import requires an empty myctx database at the base migration'
      USING HINT = 'On this new, empty installation run as the database owner: myctx revert --to 20261218000002 --yes';
  END IF;
  FOR relation IN
    SELECT oid::regclass FROM pg_class
    WHERE relnamespace IN ('context'::regnamespace, 'vault'::regnamespace,
                           'mcp'::regnamespace, 'ingest'::regnamespace)
      AND relkind IN ('r', 'p')
    ORDER BY oid
  LOOP
    EXECUTE format('LOCK TABLE %s IN ACCESS EXCLUSIVE MODE', relation);
    IF relation = 'context.search_settings'::regclass THEN
      SELECT languages IS DISTINCT FROM '{english}'::regconfig[]
        INTO populated FROM context.search_settings;
    ELSE
      EXECUTE format('SELECT EXISTS (SELECT FROM %s)', relation) INTO populated;
    END IF;
    IF populated IS DISTINCT FROM false THEN
      RAISE EXCEPTION 'Destination already contains data in %', relation;
    END IF;
  END LOOP;
END $$;

DELETE FROM context.search_settings;

-- Use only a trusted, offline data dump of the four application schemas.
\i :dump_file

DO $$
BEGIN
  IF (SELECT count(*) FROM context.search_settings) <> 1 THEN
    RAISE EXCEPTION 'Missing RC1 search settings';
  END IF;
  IF EXISTS (SELECT FROM mcp.blob_uploads WHERE status NOT IN ('published', 'aborted')) THEN
    RAISE EXCEPTION 'Finish or abort uploads with RC1 before exporting';
  END IF;
  IF EXISTS (SELECT FROM vault.files WHERE starts_with(external_uri, 'store:')) THEN
    RAISE EXCEPTION 'Migrate encrypted files to local staging with RC1 before exporting';
  END IF;
END $$;

-- The new connector cipher requires owners to re-enter credentials.
UPDATE ingest.sources SET enabled = false WHERE enabled;
COMMIT;
\echo 'Imported. As the database owner run now: myctx migrate'
