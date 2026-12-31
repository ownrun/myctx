-- Only an unused installation may be reverted. Lock before inspecting data
-- so that a concurrent write cannot be lost between the check and DROP.
SET LOCAL row_security = off;
SET LOCAL search_path = pg_catalog, public;
-- Its rules apply to the owner too, which would hide rows from the check.
ALTER TABLE context.preview_passages NO FORCE ROW LEVEL SECURITY;

DO $$
DECLARE
  relation regclass;
  populated boolean;
  statement text;
BEGIN
  FOR relation IN
    SELECT oid::regclass FROM pg_class
    WHERE relnamespace::regnamespace::text IN ('context', 'vault', 'mcp', 'ingest') AND relkind = 'r'
    ORDER BY oid
  LOOP
    EXECUTE format('LOCK TABLE %s IN ACCESS EXCLUSIVE MODE', relation);
    IF relation = 'context.search_settings'::regclass THEN
      SELECT languages IS DISTINCT FROM '{english}'::regconfig[] INTO populated FROM context.search_settings;
    ELSE
      EXECUTE format('SELECT EXISTS (SELECT FROM %s)', relation) INTO populated;
    END IF;
    -- The baseline makes this random key itself.
    IF populated IS DISTINCT FROM false AND relation <> 'mcp.approval_binding_key'::regclass THEN
      RAISE EXCEPTION 'Cannot revert the initial schema with data in %', relation
        USING ERRCODE = '55000';
    END IF;
  END LOOP;

  -- No CASCADE, so anything outside the application that uses these tables blocks the revert.
  SELECT 'DROP TABLE ' || string_agg(oid::regclass::text, ', ') INTO statement FROM pg_class
    WHERE relnamespace::regnamespace::text IN ('context', 'vault', 'mcp', 'ingest') AND relkind = 'r';
  EXECUTE statement;
END;
$$;

DROP FUNCTION context.acting_user(), context.valid_tags(text[]), vault.request_reported_name();
DROP SCHEMA context, vault, mcp, ingest;
