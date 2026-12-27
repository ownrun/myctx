-- An owner who leaves or steps down does not keep the record in their personal space.
BEGIN;
\ir ../../helpers/records.sql
INSERT INTO context.users (username) VALUES ('gu_mom'), ('gu_dad'), ('gu_lee');

CREATE FUNCTION pg_temp.act(who text) RETURNS void LANGUAGE sql AS $$
  SELECT set_config('myctx.scopes', 'console:full', true), set_config('myctx.user_id', context.resolve_user_id(who)::text, true) $$;
-- Mom makes a record in her own space and shares it.
CREATE FUNCTION pg_temp.shared(p_space text, p_key text, VARIADIC p_owners text[]) RETURNS uuid LANGUAGE plpgsql AS $$
DECLARE doc uuid;
BEGIN
  PERFORM pg_temp.act('gu_mom');
  doc := context.add_record('document', p_space, 'Lease', p_key => p_key);
  INSERT INTO context.record_members (record_id, user_id, role) SELECT doc, context.resolve_user_id(o), 'owner' FROM unnest(p_owners) o;
  RETURN doc;
END $$;
CREATE FUNCTION pg_temp.is_in(doc uuid, wanted text, what text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE place text := (SELECT space FROM context.records WHERE id = doc);
BEGIN
  IF place IS DISTINCT FROM wanted THEN RAISE EXCEPTION 'FAIL: %: it is in %, not in %', what, place, wanted; END IF;
END $$;

DO $$
DECLARE
  mom uuid := context.resolve_user_id('gu_mom');
  dad uuid := context.resolve_user_id('gu_dad');
  doc uuid;
  import_key text;
BEGIN
  INSERT INTO ingest.sources (owner_user_id, aad_owner, name, kind, config, credentials_enc, credentials_nonce)
  VALUES (mom, 'gu_mom', 'Mailbox', 'imap', '{"host":"imap.example.com","port":993,"folders":["INBOX"]}',
    '\x01020304', '\x000102030405060708090a0b')
  RETURNING 'email:' || replace(id::text, '-', '') || ':0123456789abcdef01234567' INTO import_key;
  SET LOCAL ROLE myctx_user;

  doc := pg_temp.shared('gu_mom', NULL, 'gu_lee', 'gu_dad');
  DELETE FROM context.record_members WHERE record_id = doc AND user_id = mom;
  PERFORM pg_temp.act('gu_dad'), pg_temp.is_in(doc, 'gu_dad', 'Mom left');
  -- It is not in his space, so nothing moves when he leaves it to Lee after that.
  PERFORM pg_temp.act('gu_lee');
  UPDATE context.records SET space = 'gu_lee' WHERE id = doc;
  PERFORM pg_temp.act('gu_dad');
  DELETE FROM context.record_members WHERE record_id = doc AND user_id = dad;
  PERFORM pg_temp.act('gu_lee'), pg_temp.is_in(doc, 'gu_lee', 'Dad left');

  -- Mom still reads it, but it is no longer hers. It goes first to who made it, here nobody who is left.
  doc := pg_temp.shared('gu_mom', NULL, 'gu_dad');
  UPDATE context.record_members SET role = 'read' WHERE record_id = doc AND user_id = mom;
  PERFORM pg_temp.is_in(doc, 'gu_dad', 'Mom stepped down');
  IF context.my_record_access(doc) <> 1 THEN RAISE EXCEPTION 'FAIL: she cannot read it any more'; END IF;

  -- The one who made it comes before others.
  doc := pg_temp.shared('gu_mom', NULL, 'gu_dad', 'gu_lee');
  PERFORM pg_temp.act('gu_lee');
  UPDATE context.records SET space = 'gu_lee' WHERE id = doc;
  DELETE FROM context.record_members WHERE record_id = doc AND user_id = context.acting_user_id();
  PERFORM pg_temp.act('gu_mom'), pg_temp.is_in(doc, 'gu_mom', 'Lee left');

  -- In a circle it stays where it is.
  INSERT INTO context.circles (name) VALUES ('gu_home');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('gu_home', dad, 'write');
  doc := pg_temp.shared('gu_home', NULL, 'gu_dad');
  DELETE FROM context.record_members WHERE record_id = doc AND user_id = mom;
  PERFORM pg_temp.act('gu_dad'), pg_temp.is_in(doc, 'gu_home', 'Mom left a record of a circle');

  -- An import key that is in use there already gets an ending.
  doc := pg_temp.shared('gu_mom', import_key, 'gu_dad');
  DELETE FROM context.record_members WHERE record_id = doc AND user_id = mom;
  doc := pg_temp.shared('gu_mom', import_key, 'gu_dad');
  DELETE FROM context.record_members WHERE record_id = doc AND user_id = mom;
  PERFORM pg_temp.act('gu_dad'), pg_temp.is_in(doc, 'gu_dad', 'Mom left a second import');
  IF (SELECT external_key FROM context.records WHERE id = doc) NOT LIKE import_key || ':detached:%' THEN
    RAISE EXCEPTION 'FAIL: two records have the same import key';
  END IF;
END $$;
ROLLBACK;
