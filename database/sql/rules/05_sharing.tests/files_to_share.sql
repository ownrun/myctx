-- The offer to share the files of a document counts only files that the caller can share, says who has them, and
-- whether taking away the share would hide them.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('of_mom'), ('of_dad'), ('of_bob');

DO $$
DECLARE
  mom uuid := context.resolve_user_id('of_mom');
  dad uuid := context.resolve_user_id('of_dad');
  bob uuid := context.resolve_user_id('of_bob');
  sha text := pg_temp.blob('scan');
  every text := 'context:read,context:write,vault:read,vault:write,sharing:write';
  doc uuid;
  attempt record;
  got text;
BEGIN
  INSERT INTO context.agents (user_id, agent_id, default_name) VALUES (mom, repeat('a', 64), 'Helper');
  UPDATE context.agents SET documents_level = 'edit', files_level = 'edit';
  PERFORM set_config('myctx.scopes', 'console:full', true), set_config('myctx.user_id', mom::text, true);
  SET LOCAL ROLE myctx_user;
  INSERT INTO context.circles (name) VALUES ('of_home');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('of_home', bob, 'read');
  doc := context.add_record('document', 'of_mom', 'Passport');
  FOREACH got IN ARRAY ARRAY['alone', 'archived', 'bob', 'home', 'secret'] LOOP
    PERFORM context.add_record('file', 'of_mom', got, p_mime => 'text/plain', p_checksum => sha, p_attach_to => doc,
      p_sensitive => got = 'secret', p_sealed => CASE WHEN got = 'secret' THEN pg_temp.seal('') END);
  END LOOP;
  UPDATE context.records SET archived_at = now() WHERE title = 'archived';
  INSERT INTO context.record_members (record_id, user_id, role) SELECT id, bob, 'read' FROM context.records WHERE title = 'bob';
  INSERT INTO context.record_circles (record_id, circle, access) SELECT id, 'of_home', 'read' FROM context.records WHERE title = 'home';
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (doc, dad, 'owner'), (doc, bob, 'read');
  PERFORM set_config('myctx.user_id', dad::text, true);
  PERFORM context.add_record('file', 'of_dad', 'dads', p_mime => 'text/plain', p_checksum => sha, p_attach_to => doc);
  RESET ROLE;

  FOR attempt IN SELECT * FROM (VALUES
    (mom, 'console:full', '', bob, NULL, 'alone:ff bob:tt home:tf secret:ff'),
    (mom, 'console:full', '', dad, NULL, 'alone:ff bob:ff home:ff secret:ff'),
    (mom, 'console:full', '', NULL, 'of_home', 'alone:ff bob:ff home:tt secret:ff'),
    (dad, 'console:full', '', bob, NULL, 'dads:ff'),
    -- He can read two of the files, but share none.
    (bob, 'console:full', '', dad, NULL, NULL),
    -- An assistant can share no sensitive file, and none without the rights for files and for sharing.
    (mom, every, repeat('a', 64), bob, NULL, 'alone:ff bob:tt home:tf'),
    (mom, 'context:read,context:write,vault:read,sharing:write', '', bob, NULL, NULL),
    (mom, 'context:read,context:write,vault:read,vault:write', '', bob, NULL, NULL)
  ) a (caller, scopes, agent, person, circle, expected) LOOP
    PERFORM set_config('myctx.user_id', attempt.caller::text, true), set_config('myctx.scopes', attempt.scopes, true),
      set_config('myctx.agent_id', attempt.agent, true);
    SET LOCAL ROLE myctx_user;
    SELECT string_agg(r.title || ':' || left(f.shared::text, 1) || left(f.can_stop::text, 1), ' ' ORDER BY r.title) INTO got
      FROM context.files_to_share(doc, attempt.person, attempt.circle) f JOIN context.records r ON r.id = f.record_id;
    RESET ROLE;
    IF got IS DISTINCT FROM attempt.expected THEN RAISE EXCEPTION 'FAIL: % got %', attempt, got; END IF;
  END LOOP;
END $$;
ROLLBACK;
