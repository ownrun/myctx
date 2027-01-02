-- The login of the server can read the encrypted key and not change it. People and assistants cannot read it.
BEGIN;
DO $$
DECLARE
  attempt record;
  n integer;
  problems text := '';
BEGIN
  INSERT INTO mcp.database_key (sealed, proof) VALUES ('sealed', decode(repeat('00', 32), 'hex'));
  FOR attempt IN SELECT * FROM (VALUES
      ('myctx_runtime', 'SELECT count(*) FROM mcp.sealed_database_key()', true),
      ('myctx_runtime', 'SELECT count(*) FROM mcp.database_key', false),
      ('myctx_runtime', 'WITH x AS (UPDATE mcp.database_key SET sealed = ''other'' RETURNING 1) SELECT count(*) FROM x', false),
      ('myctx_runtime', 'WITH x AS (DELETE FROM mcp.database_key RETURNING 1) SELECT count(*) FROM x', false),
      ('myctx_request', 'SELECT count(*) FROM mcp.sealed_database_key()', false),
      ('myctx_request', 'SELECT count(*) FROM mcp.database_key', false)
    ) a (person, query, allowed) LOOP
    PERFORM set_config('role', attempt.person, true);
    BEGIN
      EXECUTE attempt.query INTO n;
    EXCEPTION WHEN insufficient_privilege THEN n := 0;
    END;
    RESET ROLE;
    IF (n = 1) <> attempt.allowed THEN problems := problems || format(E'\n%s: %s', attempt, n); END IF;
  END LOOP;
  BEGIN
    INSERT INTO mcp.database_key (sealed, proof) VALUES ('second', decode(repeat('00', 32), 'hex'));
    problems := problems || E'\na second key was accepted';
  EXCEPTION WHEN unique_violation THEN NULL;
  END;
  IF problems <> '' THEN RAISE EXCEPTION 'FAIL:%', problems; END IF;
END $$;
ROLLBACK;
