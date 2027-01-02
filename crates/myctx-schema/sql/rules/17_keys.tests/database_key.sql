-- Only the server may register an ID. It can neither change it nor claim to have proved a copy.
BEGIN;
INSERT INTO mcp.database_key (sealed, proof) VALUES ('sealed', decode(repeat('00', 32), 'hex'));
SET LOCAL ROLE myctx_runtime;
DO $$
BEGIN
  BEGIN
    PERFORM mcp.database_key_status('12345678');
    RAISE EXCEPTION 'accepted a new key over a sealed key' USING ERRCODE = 'XX000';
  EXCEPTION WHEN raise_exception THEN NULL;
  END;
END;
$$;
RESET ROLE;
DELETE FROM mcp.database_key;

-- Like the payload of a new type of action request, unknown when the registration function was written.
SET LOCAL ROLE myctx_owner;
CREATE TABLE context.test_actions (payload context.sealed_value);
INSERT INTO context.test_actions VALUES (decode('02' || repeat('00', 48), 'hex'));
RESET ROLE;
SET LOCAL ROLE myctx_runtime;
DO $$
BEGIN
  BEGIN
    PERFORM mcp.database_key_status('12345678');
    RAISE EXCEPTION 'ignored an encrypted action' USING ERRCODE = 'XX000';
  EXCEPTION WHEN raise_exception THEN NULL;
  END;
END;
$$;
RESET ROLE;
DROP TABLE context.test_actions;

SET LOCAL ROLE myctx_runtime;
DO $$
DECLARE
  status record;
BEGIN
  BEGIN
    PERFORM mcp.database_key_status('1234567');
    RAISE EXCEPTION 'accepted a short database key ID';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  SELECT * INTO STRICT status FROM mcp.database_key_status('12345678');
  IF status.key_id <> '12345678' OR status.copy_proved OR status.sensitive THEN
    RAISE EXCEPTION 'wrong first key status';
  END IF;
  SELECT * INTO STRICT status FROM mcp.database_key_status('87654321');
  IF status.key_id <> '12345678' THEN RAISE EXCEPTION 'a second server replaced the key'; END IF;
END;
$$;
RESET ROLE;

DO $$
DECLARE
  attempt record;
BEGIN
  FOR attempt IN SELECT * FROM (VALUES
      ('myctx_runtime', 'SELECT * FROM mcp.database_key'),
      ('myctx_runtime', 'SELECT * FROM mcp.database_key_id'),
      ('myctx_runtime', 'UPDATE mcp.database_key_id SET copy_proved = true'),
      ('myctx_runtime', 'DELETE FROM mcp.database_key_id'),
      ('myctx_runtime', 'DELETE FROM mcp.database_key'),
      ('myctx_runtime', 'SELECT mcp.require_database_key(NULL)'),
      ('myctx_request', 'SELECT * FROM mcp.database_key_status(NULL)'),
      ('myctx_request', 'SELECT * FROM mcp.database_key_id'),
      ('myctx_request', 'SELECT * FROM mcp.database_key')
    ) a (person, query) LOOP
    PERFORM set_config('role', attempt.person, true);
    BEGIN
      EXECUTE attempt.query;
      RAISE EXCEPTION 'allowed %', attempt;
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    RESET ROLE;
  END LOOP;
END;
$$;
ROLLBACK;
