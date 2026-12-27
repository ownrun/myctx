-- PostgreSQL must never get the value of a secret field, not even for a moment. Watch the tables that the upgrade
-- creates from the moment they exist.
CREATE TABLE test.leaks (place text);
CREATE TABLE test.traps (place text PRIMARY KEY);
CREATE FUNCTION test.trap() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  INSERT INTO test.leaks SELECT TG_TABLE_NAME FROM test.field_values f
  WHERE f.value LIKE '%zq%' AND strpos(replace(to_jsonb(NEW)::text, '\n', E'\n'), f.value) > 0;
  RETURN NULL;
END $$;
CREATE FUNCTION test.set_traps() RETURNS event_trigger LANGUAGE plpgsql AS $$
DECLARE
  watched text;
BEGIN
  FOREACH watched IN ARRAY ARRAY['context.record_texts', 'context.record_versions', 'pg_temp.field_values'] LOOP
    IF to_regclass(watched) IS NOT NULL AND NOT EXISTS (SELECT FROM test.traps t WHERE t.place = watched) THEN
      EXECUTE format('CREATE TRIGGER trap AFTER INSERT OR UPDATE ON %s FOR EACH ROW EXECUTE FUNCTION test.trap()', watched);
      INSERT INTO test.traps VALUES (watched);
    END IF;
  END LOOP;
END $$;
GRANT USAGE ON SCHEMA test TO context;
GRANT SELECT, INSERT ON test.traps TO context;
CREATE EVENT TRIGGER traps ON ddl_command_end WHEN TAG IN ('CREATE TABLE') EXECUTE FUNCTION test.set_traps();
