-- The page of an upload link says who will be able to open the file.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/files.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('r_alice'), ('r_bob'), ('r_carol'), ('r_dan'), ('r_gone');
DO $$
DECLARE
  alice uuid := context.resolve_user_id('r_alice');
  bob uuid := context.resolve_user_id('r_bob');
  carol uuid := context.resolve_user_id('r_carol');
  doc uuid; file uuid; version uuid; got record;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.scopes', 'console:full', true), set_config('myctx.user_id', bob::text, true);
  INSERT INTO context.circles (name) VALUES ('r_club');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('r_club', carol, 'write'), ('r_club', context.resolve_user_id('r_dan'), 'read');
  PERFORM set_config('myctx.user_id', alice::text, true);
  INSERT INTO context.circles (name) VALUES ('r_home');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('r_home', bob, 'read'), ('r_home', context.resolve_user_id('r_gone'), 'read');
  RESET ROLE;
  UPDATE context.users SET enabled = false WHERE username = 'r_gone';
  SET LOCAL ROLE myctx_request;

  SELECT * INTO got FROM context.upload_readers('r_alice', NULL);
  ASSERT (got.space, got.sensitive, got.people, got.others) IS NOT DISTINCT FROM ('r_alice', false, ARRAY['r_alice'], 0::bigint), got;
  SELECT * INTO got FROM context.upload_readers('r_home', NULL);
  ASSERT (got.space, got.people, got.others) IS NOT DISTINCT FROM ('r_home', ARRAY['r_alice', 'r_bob'], 0::bigint), got;
  ASSERT NOT EXISTS (SELECT FROM context.upload_readers('r_club', NULL)), 'a circle that she is not in';
  ASSERT NOT EXISTS (SELECT FROM context.upload_readers('r_bob', NULL)), 'the space of someone else';

  -- A new version of a file. Bob also shared it with a circle that Alice is not in.
  doc := context.add_record('document', 'r_alice', 'Trip');
  file := pg_temp.file(doc, 'scan.pdf', 'application/pdf', pg_temp.blob('x'), true);
  version := pg_temp.current_version(file);
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (file, bob, 'owner');
  PERFORM set_config('myctx.user_id', bob::text, true);
  INSERT INTO context.record_circles (record_id, circle, access) VALUES (file, 'r_club', 'write');
  PERFORM set_config('myctx.user_id', alice::text, true);
  SELECT * INTO got FROM context.upload_readers(NULL, version);
  ASSERT (got.space, got.sensitive, got.people, got.others) IS NOT DISTINCT FROM ('r_alice', true, ARRAY['r_alice', 'r_bob'], 2::bigint), got;

  -- Nothing for someone who cannot replace it, and nothing without the scope for files.
  PERFORM set_config('myctx.user_id', context.resolve_user_id('r_dan')::text, true);
  ASSERT NOT EXISTS (SELECT FROM context.upload_readers(NULL, version)), 'someone who only reads it';
  -- An assistant opens the page too, and learns no name that it cannot see elsewhere.
  PERFORM set_config('myctx.user_id', alice::text, true);
  file := pg_temp.file(doc, 'plan.pdf', 'application/pdf', pg_temp.blob('x'));
  version := pg_temp.current_version(file);
  INSERT INTO context.record_circles (record_id, circle, access) VALUES (file, 'r_home', 'read');
  PERFORM pg_temp.assistant(alice, 'pi', 'vault:read,vault:write');
  SELECT * INTO got FROM context.upload_readers('r_home', NULL);
  ASSERT (got.people, got.others) IS NOT DISTINCT FROM (ARRAY['r_alice'], 1::bigint), got;
  PERFORM pg_temp.assistant(alice, 'pi');
  SELECT * INTO got FROM context.upload_readers(NULL, version);
  ASSERT (got.people, got.others) IS NOT DISTINCT FROM (ARRAY['r_alice', 'r_bob'], 0::bigint), got;
  RESET ROLE;
  UPDATE context.agents SET selected_only = true WHERE user_id = alice;
  INSERT INTO context.agent_records (user_id, agent_id, record_id) SELECT user_id, agent_id, file FROM context.agents WHERE user_id = alice;
  SET LOCAL ROLE myctx_request;
  SELECT * INTO got FROM context.upload_readers(NULL, version);
  ASSERT (got.people, got.others) IS NOT DISTINCT FROM (ARRAY['r_alice'], 1::bigint), got;
  PERFORM pg_temp.assistant(alice, 'other', 'context:read');
  ASSERT NOT EXISTS (SELECT FROM context.upload_readers('r_home', NULL)), 'without vault:write';
END $$;
ROLLBACK;
