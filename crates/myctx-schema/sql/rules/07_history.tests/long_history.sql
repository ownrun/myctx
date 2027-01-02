-- One page of a long history reads only that page: the version of a log entry is found by an index, and not by
-- reading all entries of the record for each version.
BEGIN;
\ir ../../helpers/records.sql
INSERT INTO context.users (username) VALUES ('lh_mom');

-- The blocks that a query reads, as myctx_request.
CREATE FUNCTION pg_temp.blocks(query text) RETURNS bigint
LANGUAGE plpgsql AS $$
DECLARE plan json;
BEGIN
  EXECUTE 'EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ' || query INTO plan;
  RETURN (plan -> 0 -> 'Plan' ->> 'Shared Hit Blocks')::bigint + (plan -> 0 -> 'Plan' ->> 'Shared Read Blocks')::bigint;
END;
$$;

DO $$
DECLARE
  doc uuid;
  blocks bigint;
BEGIN
  PERFORM set_config('myctx.scopes', 'console:full', true), set_config('myctx.user_id', context.resolve_user_id('lh_mom')::text, true);
  SET LOCAL ROLE myctx_request;
  doc := context.add_record('document', 'lh_mom', 'Diary');
  RESET ROLE;
  WITH v AS (
    INSERT INTO context.record_versions (record_id, kind, version, title, body, tags, created_at, replaced_at)
    SELECT doc, 'document', i, 'Diary', 'Day ' || i, '{}', clock_timestamp(), clock_timestamp() FROM generate_series(2, 1600) i
    RETURNING id, version
  )
  INSERT INTO context.audit_log (table_name, action, record_id, revision, version_id, space, changed_fields)
  SELECT 'context.records', 'UPDATE', doc, version, id, 'lh_mom', '{body}' FROM v;
  ANALYZE context.record_versions, context.audit_log;
  SET LOCAL ROLE myctx_request;
  IF (SELECT count(*) FROM context.record_history WHERE record_id = doc AND (version = 1 OR changed_fields = '{body}')) <> 1600 THEN
    RAISE EXCEPTION 'FAIL: wrong history';
  END IF;
  -- About 50 blocks for each of the 50 versions, mostly for the rules about who can read it.
  blocks := pg_temp.blocks(format(
    'SELECT * FROM context.record_history WHERE record_id = %L ORDER BY version DESC LIMIT 50', doc));
  IF blocks > 5000 THEN RAISE EXCEPTION 'FAIL: a page of versions reads % blocks', blocks; END IF;
  blocks := pg_temp.blocks(format(
    'SELECT id, new_data FROM context.audit_log WHERE record_id = %L ORDER BY changed_at DESC, id DESC LIMIT 50', doc));
  IF blocks > 5000 THEN RAISE EXCEPTION 'FAIL: a page of the log reads % blocks', blocks; END IF;
END $$;
ROLLBACK;
