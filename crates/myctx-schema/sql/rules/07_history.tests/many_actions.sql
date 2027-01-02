-- One page of a long list reads only the entries of its calls, and a bulk change reads nothing more for each record.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('ma_mom'), ('ma_dad');

-- The rows that a query reads in our tables, also inside functions.
CREATE FUNCTION pg_temp.rows_read(query text) RETURNS bigint
LANGUAGE plpgsql AS $$
DECLARE
  counted constant text := 'SELECT sum(seq_tup_read + coalesce(idx_tup_fetch, 0)) FROM pg_stat_xact_all_tables
    WHERE schemaname IN (''context'', ''mcp'', ''ingest'')';
  before bigint;
  after bigint;
BEGIN
  EXECUTE counted INTO before;
  EXECUTE query;
  EXECUTE counted INTO after;
  RETURN after - before;
END;
$$;

DO $$
DECLARE
  mom uuid := context.resolve_user_id('ma_mom');
  dad uuid := context.resolve_user_id('ma_dad');
  bot text;
  doc uuid;
  middle uuid;
  last_entry bigint;
  n bigint;
  without bigint;
  insert_100 text;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(mom);
  doc := context.add_record('document', 'ma_mom', 'Diary');
  PERFORM pg_temp.assistant(mom, 'bot');
  bot := current_setting('myctx.agent_id');
  -- 1000 calls of Mom's assistant with two entries each, as many of Dad's, and as many entries without an assistant.
  RESET ROLE;
  PERFORM pg_temp.console(mom);
  INSERT INTO context.audit_log (table_name, action, record_id, space, changed_by, changed_fields, agent_id, call_id, call_action, allowed)
  SELECT 'context.records', 'UPDATE', doc, 'ma_mom', person, '{title}', agent, id, action, false
  FROM (SELECT uuidv7() AS hers, uuidv7() AS his FROM generate_series(1, 1000)) i
  CROSS JOIN LATERAL (VALUES (mom, bot, hers, 'update'), (dad, bot, his, 'update'), (mom, NULL, NULL, NULL)) c (person, agent, id, action),
    generate_series(1, 2);
  ANALYZE context.audit_log;

  SET LOCAL ROLE myctx_request;
  SELECT call_id INTO middle FROM context.assistant_actions(p_limit => 100) ORDER BY call_id LIMIT 1;
  n := pg_temp.rows_read('SELECT * FROM context.assistant_actions(p_limit => 20)');
  IF n > 1000 THEN RAISE EXCEPTION 'FAIL: the first page reads % rows', n; END IF;
  n := pg_temp.rows_read(format('SELECT * FROM context.assistant_actions(p_before => %L, p_limit => 20)', middle));
  IF n > 1000 THEN RAISE EXCEPTION 'FAIL: a later page reads % rows', n; END IF;

  -- The trigger that names the assistant reads no table: an entry reads what it reads without an assistant.
  insert_100 := format('INSERT INTO context.audit_log (table_name, action, record_id, space, changed_by, changed_fields)
    SELECT ''context.records'', ''UPDATE'', %L, ''ma_mom'', %L, ''{title}'' FROM generate_series(1, 100)', doc, mom);
  PERFORM pg_temp.console(mom);
  RESET ROLE;
  without := pg_temp.rows_read(insert_100);
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.assistant(mom, 'bot');
  RESET ROLE;
  SELECT max(id) INTO last_entry FROM context.audit_log;
  n := pg_temp.rows_read(insert_100);
  IF n <> without THEN RAISE EXCEPTION 'FAIL: 100 entries read % rows, and % without an assistant', n, without; END IF;
  PERFORM pg_temp.same('one call', (SELECT concat_ws(' ', count(*), count(DISTINCT call_id)) FROM context.audit_log WHERE id > last_entry AND agent_id = bot), '100 1');
END $$;
ROLLBACK;
