-- PostgreSQL refuses a secret value that the server did not encrypt.
BEGIN;
INSERT INTO context.users (username, display_name) VALUES ('sealer', 'Sealer');
INSERT INTO context.documents (space, title) VALUES ('sealer', 'Door');
DO $$
DECLARE
  doc uuid := (SELECT id FROM context.documents WHERE space = 'sealer');
  sample text;
  good CONSTANT jsonb := '{"pin":"v1:00000000000000aa:x-_9"}';
BEGIN
  FOREACH sample IN ARRAY ARRAY[
    '{"pin":"1234"}', '{"pin":1234}', '{"pin":null}', '{"pin":{"a":"v1:00000000000000aa:x"}}',
    '{"pin":["v1:00000000000000aa:x"]}', '{"pin":"v1:00000000000000aa:"}', '{"pin":"v1:00aa:x"}',
    '{"pin":"v1:00000000000000aa:x\n1234"}', '{"pin":" v1:00000000000000aa:x"}',
    '{"ok":"v1:00000000000000aa:x","pin":"1234"}'
  ] LOOP
    BEGIN
      INSERT INTO vault.secrets(document_id, data) VALUES (doc, sample::jsonb);
      RAISE EXCEPTION 'accepted %', sample;
    EXCEPTION WHEN check_violation THEN NULL;
    END;
  END LOOP;
  IF EXISTS (SELECT FROM mcp.secret_key_ids()) THEN RAISE EXCEPTION 'a key without values'; END IF;

  INSERT INTO vault.secrets(document_id, data) VALUES (doc, good);
  BEGIN
    UPDATE vault.secrets SET data = data || '{"code":"1234"}' WHERE document_id = doc;
    RAISE EXCEPTION 'an update stored a readable value';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  UPDATE vault.secrets SET data = '{"pin":"v1:00000000000000bb:y"}' WHERE document_id = doc;
  -- The history counts too.
  IF ARRAY(SELECT id FROM mcp.secret_key_ids() id ORDER BY id) <> ARRAY['00000000000000aa','00000000000000bb'] THEN
    RAISE EXCEPTION 'wrong key IDs';
  END IF;
  IF EXISTS (SELECT FROM pg_constraint WHERE conname IN ('secrets_encrypted','secret_versions_encrypted') AND NOT convalidated) THEN
    RAISE EXCEPTION 'a new database must start with validated rules';
  END IF;
END;
$$;
ROLLBACK;
