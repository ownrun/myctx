-- What people see of a record that moves into a circle, and what it keeps when it comes home.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/assistants.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('mv_mom'), ('mv_dad');

DO $$
DECLARE
  mom uuid := context.resolve_user_id('mv_mom');
  dad uuid := context.resolve_user_id('mv_dad');
  doc uuid;
  file uuid;
  twin uuid;
  import_key text;
  item record;
BEGIN
  INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login)
  VALUES (mom, 'Mailbox', 'imap', '{"host":"imap.example.com","port":993,"folders":["INBOX"]}',
    decode('02' || repeat('00', 48), 'hex'))
  RETURNING 'email:' || replace(id::text, '-', '') || ':0123456789abcdef01234567' INTO import_key;
  PERFORM set_config('myctx.scopes', 'console:full', true), set_config('myctx.user_id', mom::text, true);
  SET LOCAL ROLE myctx_request;
  INSERT INTO context.circles (name) VALUES ('mv_home');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('mv_home', dad, 'write');

  -- Whoever can move a record into a circle can lock it, others cannot. Without triggers, nothing else locks a new circle.
  RESET ROLE;
  FOR item IN SELECT * FROM (VALUES
      ('mv_read', 'read', 'console', 'console:full', false, false),
      ('mv_write', 'write', 'console', 'console:full', false, true),
      ('mv_app', 'write', 'app', 'context:read,context:write,sharing:write', false, true),
      ('mv_unshared', 'write', 'app', 'context:read,context:write', false, false),
      ('mv_other', 'write', 'limited', 'context:read,context:write,sharing:write', true, false)
    ) c (circle, role, app, scopes, limited, locks) LOOP
    SET LOCAL session_replication_role = replica;
    INSERT INTO context.circles (name, created_by, acl_ready) VALUES (item.circle, mom, true);
    INSERT INTO context.circle_members (circle, user_id, role) VALUES (item.circle, dad, item.role);
    SET LOCAL session_replication_role = origin;
    IF item.app = 'console' THEN
      PERFORM pg_temp.console(dad);
    ELSE
      PERFORM pg_temp.assistant(dad, item.app, item.scopes);
      UPDATE context.agents SET selected_only = item.limited
        WHERE user_id = dad AND agent_id = current_setting('myctx.agent_id');
    END IF;
    SET LOCAL ROLE myctx_request;
    PERFORM context.lock_circle(item.circle);
    RESET ROLE;
    PERFORM pg_temp.same('locks ' || item.circle, (SELECT (xmax <> 0)::text FROM context.circles WHERE name = item.circle),
      item.locks::text);
  END LOOP;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.console(mom);

  -- She takes the password out and moves the document in the same transaction. The file does not follow.
  doc := context.add_record('document', 'mv_mom', 'Wi-Fi', 'The password is 1234.', p_key => import_key);
  file := context.add_record('file', 'mv_mom', 'router.pdf', p_mime => 'application/pdf', p_checksum => pg_temp.blob('scan'),
    p_attach_to => doc);
  PERFORM pg_temp.save(doc, p_body => 'Ask me.');
  UPDATE context.records SET space = 'mv_home' WHERE id = doc;
  IF (SELECT space FROM context.records WHERE id = file) <> 'mv_mom' THEN RAISE EXCEPTION 'FAIL: the file moved too'; END IF;
  PERFORM set_config('myctx.user_id', dad::text, true);
  IF ARRAY(SELECT body FROM context.record_versions WHERE record_id = doc) <> ARRAY['Ask me.'] THEN
    RAISE EXCEPTION 'FAIL: he can read the text from before the move';
  END IF;
  IF context.my_record_access(file) <> 0 THEN RAISE EXCEPTION 'FAIL: he can find the file'; END IF;

  -- A document in the trash does not hold its import key, so the one that comes home keeps it.
  PERFORM set_config('myctx.user_id', mom::text, true);
  twin := context.add_record('document', 'mv_mom', 'Old Wi-Fi');
  RESET ROLE;
  UPDATE context.records SET external_key = import_key, deleted_at = now(), purge_at = now() + interval '1 day' WHERE id = twin;
  SET LOCAL ROLE myctx_request;
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('mv_home', dad, 'owner')
    ON CONFLICT (circle, user_id) DO UPDATE SET role = 'owner';
  DELETE FROM context.circle_members WHERE circle = 'mv_home' AND user_id = mom;
  IF NOT EXISTS (SELECT FROM context.records WHERE id = doc AND space = 'mv_mom' AND external_key = import_key) THEN
    RAISE EXCEPTION 'FAIL: wrong space or key after leaving';
  END IF;
END $$;
ROLLBACK;
