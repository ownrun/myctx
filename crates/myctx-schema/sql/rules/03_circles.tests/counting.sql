-- The circles of a person count their documents and files in one pass.
BEGIN;
INSERT INTO context.users (username) VALUES ('cc_mom');

CREATE FUNCTION pg_temp.rows_read(query text) RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE
  counted constant text := 'SELECT seq_tup_read + coalesce(idx_tup_fetch, 0) FROM pg_stat_xact_all_tables
    WHERE relid = ''context.record_circles''::regclass';
  before bigint;
  after bigint;
BEGIN
  EXECUTE counted INTO before;
  EXECUTE query;
  EXECUTE counted INTO after;
  RETURN after - before;
END $$;

DO $$
DECLARE
  once bigint;
  circles bigint;
BEGIN
  PERFORM set_config('myctx.scopes', 'console:full', true), set_config('myctx.keyword_search', 'on', true),
    set_config('myctx.user_id', context.resolve_user_id('cc_mom')::text, true);
  SET LOCAL ROLE myctx_request;
  INSERT INTO context.circles (name) VALUES ('cc_home'), ('cc_empty');
  PERFORM context.add_record('document', 'cc_home', 'Note ' || n) FROM generate_series(1, 50) n;
  IF (SELECT array_agg((circle, document_count, file_count)::text ORDER BY circle) FROM context.my_circles())
    IS DISTINCT FROM ARRAY['(cc_empty,0,0)', '(cc_home,50,0)'] THEN
    RAISE EXCEPTION 'FAIL: wrong counts';
  END IF;
  once := pg_temp.rows_read('SELECT count(*) FROM context.record_circles l JOIN context.records r ON r.id = l.record_id');
  circles := pg_temp.rows_read('SELECT context.my_circles()');
  IF circles > once THEN RAISE EXCEPTION 'FAIL: read % rows to count what takes %', circles, once; END IF;
END $$;
ROLLBACK;
