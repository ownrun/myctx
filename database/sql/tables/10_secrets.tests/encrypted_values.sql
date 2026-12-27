-- PostgreSQL refuses a secret value that the server did not encrypt.
BEGIN;
\ir ../../helpers/field.sql
INSERT INTO context.users (username, display_name) VALUES ('sealer', 'Sealer');
INSERT INTO context.documents (space, title) VALUES ('sealer', 'Door');
DO $$
DECLARE
  doc uuid := (SELECT id FROM context.documents WHERE space = 'sealer');
  sample text;
  n integer;
BEGIN
  FOREACH sample IN ARRAY ARRAY[
    '1234', '', 'v1:00000000000000aa:', 'v1:00aa:x', E'v1:00000000000000aa:x\n1234', ' v1:00000000000000aa:x', NULL
  ] LOOP
    BEGIN
      PERFORM vault.save_field(doc, 'pin', sample);
      RAISE EXCEPTION 'accepted %', sample;
    EXCEPTION WHEN check_violation OR not_null_violation THEN NULL;
    END;
  END LOOP;
  IF EXISTS (SELECT FROM mcp.secret_key_ids()) THEN RAISE EXCEPTION 'a key without values'; END IF;

  PERFORM vault.save_field(doc, 'code', 'v1:00000000000000aa:x-_9');
  UPDATE vault.entries SET archived_at = now() WHERE name = 'code';
  PERFORM pg_temp.field(doc, 'pin', 'y');
  -- Removed values count too.
  IF ARRAY(SELECT id FROM mcp.secret_key_ids() id ORDER BY id) <> ARRAY['0000000000000000','00000000000000aa'] THEN
    RAISE EXCEPTION 'wrong key IDs';
  END IF;

  -- An entry is a file or a field. A field is always secret and has a name.
  BEGIN
    INSERT INTO vault.entries (document_id, kind, name, is_secret) VALUES (doc, 'link', 'x', true);
    RAISE EXCEPTION 'accepted an unknown kind';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  BEGIN
    INSERT INTO vault.entries (document_id, kind, name) VALUES (doc, 'field', 'open');
    RAISE EXCEPTION 'accepted a field that is not secret';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  BEGIN
    INSERT INTO vault.entries (document_id, kind, is_secret) VALUES (doc, 'field', true);
    RAISE EXCEPTION 'accepted a field without a name';
  EXCEPTION WHEN check_violation THEN NULL;
  END;

  -- The fields of a document have a total size. A field that comes back counts as well.
  PERFORM pg_temp.field(doc, 'big', repeat('x', 60000));
  BEGIN
    PERFORM pg_temp.field(doc, 'too_big', repeat('x', 60000));
    RAISE EXCEPTION 'accepted more than the limit for all fields';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  UPDATE vault.entries SET archived_at = now() WHERE name = 'big';
  PERFORM pg_temp.field(doc, 'other', repeat('x', 60000));
  BEGIN
    UPDATE vault.entries SET archived_at = NULL WHERE name = 'big';
    RAISE EXCEPTION 'restored more than the limit for all fields';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  -- Names count too. These values alone would fit.
  BEGIN
    FOR n IN 1..300 LOOP PERFORM pg_temp.field(doc, lpad(n::text, 128, 'n'), 'x'); END LOOP;
    RAISE EXCEPTION 'accepted names above the limit';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
END;
$$;
ROLLBACK;
