-- Owners see who read a secret, with the agent's own name. New agents can start limited.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql

INSERT INTO context.users (username) VALUES ('v_mom'), ('v_dad'), ('v_lee');

DO $$
DECLARE
  v_mom    uuid := context.resolve_user_id('v_mom');
  v_dad    uuid := context.resolve_user_id('v_dad');
  v_lee    uuid := context.resolve_user_id('v_lee');
  client   jsonb := jsonb_build_object('issuer','https://idp.example','subject','dad','client_id','helper',
                                       'binding','token','connection_until',extract(epoch FROM now())::bigint + 600);
  v_doc    uuid;
  v_file   uuid;
  v_plain  uuid;
  v_pin    uuid;
  v_ask    jsonb;
  v_reads  record;
  v_aid    text;
  v_new    text;
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.scopes', 'console:full', true);
  PERFORM set_config('myctx.actor', 'console', true);
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  v_doc := context.add_record('document', 'v_mom', 'Bank');
  v_file := pg_temp.file(v_doc, 'codes.txt', 'text/plain', pg_temp.blob('x'), true);
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (v_doc, v_dad, 'write');

  -- Dad's agent downloads the file. Its private name must not reach Mom.
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  PERFORM set_config('myctx.scopes', 'context:read,vault:read', true);
  PERFORM set_config('myctx.secret_client', client::text, true);
  PERFORM set_config('myctx.reported_name', 'Helper', true);
  v_ask := context.request_secret_target(v_doc, NULL, NULL, v_file);
  PERFORM set_config('myctx.scopes', 'console:full', true);
  IF NOT context.decide_secret_request((v_ask->>'review_id')::uuid, 'once') THEN RAISE EXCEPTION 'FAIL: approval'; END IF;
  UPDATE context.agents SET custom_name = 'private name' WHERE user_id = v_dad;
  PERFORM set_config('myctx.scopes', 'context:read,vault:read', true);
  IF NOT EXISTS (SELECT FROM context.redeem_secret_file(v_file, (v_ask->>'review_id')::uuid)) THEN
    RAISE EXCEPTION 'FAIL: approved download';
  END IF;

  PERFORM set_config('myctx.scopes', 'console:full', true);
  IF EXISTS (SELECT FROM context.secret_reads(v_doc, 'console')) THEN RAISE EXCEPTION 'FAIL: a writer saw the reads'; END IF;
  PERFORM set_config('myctx.user_id', v_lee::text, true);
  IF EXISTS (SELECT FROM context.secret_reads(v_doc, 'console')) THEN RAISE EXCEPTION 'FAIL: a stranger saw the reads'; END IF;
  -- A hidden file and a missing one give the same answer.
  FOREACH v_plain IN ARRAY ARRAY[v_file, uuidv7()] LOOP
    BEGIN
      PERFORM context.log_secret_file_read(v_plain);
      RAISE EXCEPTION 'FAIL: recorded a read of a file that a stranger cannot see';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  END LOOP;
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  SELECT * INTO v_reads FROM context.secret_reads(v_doc, 'console');
  IF (v_reads.person, v_reads.keys, v_reads.filename, v_reads.in_console, v_reads.agent_name)
     IS DISTINCT FROM ('v_dad'::text, NULL::text[], 'codes.txt'::text, false, 'Helper'::text) THEN
    RAISE EXCEPTION 'FAIL: the owner saw %', v_reads;
  END IF;
  -- Agents never see the reads and cannot change the setting.
  PERFORM set_config('myctx.scopes', 'context:read,context:write,vault:read,vault:write,sharing:write', true);
  IF EXISTS (SELECT FROM context.secret_reads(v_doc, 'console')) THEN RAISE EXCEPTION 'FAIL: an agent saw the reads'; END IF;
  IF context.limit_new_agents(true) THEN RAISE EXCEPTION 'FAIL: an agent changed the setting'; END IF;

  -- An owner who joins later sees reads from then on.
  PERFORM set_config('myctx.scopes', 'console:full', true);
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (v_doc, v_lee, 'owner');
  PERFORM set_config('myctx.user_id', v_lee::text, true);
  IF EXISTS (SELECT FROM context.secret_reads(v_doc, 'console')) THEN RAISE EXCEPTION 'FAIL: reads before access'; END IF;

  -- Only an agent seen for the first time starts limited.
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  IF NOT context.limit_new_agents(true) THEN RAISE EXCEPTION 'FAIL: setting refused'; END IF;
  IF NOT context.new_agents_limited() THEN RAISE EXCEPTION 'FAIL: setting not saved'; END IF;
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.scopes', 'context:read', true);
  SELECT id INTO v_aid FROM context.observe_agent(client - 'binding', extract(epoch FROM now())::bigint + 600);
  SELECT id INTO v_new FROM context.observe_agent(client - 'binding' || '{"client_id":"new"}', extract(epoch FROM now())::bigint + 600);
  RESET ROLE;
  -- An unused agent with only the starting limit can be forgotten. A chosen limit keeps it.
  UPDATE context.agent_scopes SET expires_at = now() - interval '1 second' WHERE user_id = v_dad;
  IF v_new IS NULL OR v_new = v_aid THEN RAISE EXCEPTION 'FAIL: expected two agents'; END IF;
  IF (SELECT selected_only FROM context.agents WHERE user_id = v_dad AND agent_id = v_aid) THEN
    RAISE EXCEPTION 'FAIL: a known agent was limited';
  END IF;
  IF NOT (SELECT selected_only FROM context.agents WHERE user_id = v_dad AND agent_id = v_new) THEN
    RAISE EXCEPTION 'FAIL: a new agent started without limits';
  END IF;

  INSERT INTO context.agent_records (user_id, agent_id, record_id) VALUES (v_dad, v_new, v_doc);
  PERFORM set_config('myctx.scopes', 'console:full', true);
  IF context.forget_agent(v_new) THEN RAISE EXCEPTION 'FAIL: forgot an agent with a selection'; END IF;
  DELETE FROM context.agent_records WHERE user_id = v_dad;
  PERFORM context.limit_new_agents(false);
  IF context.forget_agent(v_new) THEN RAISE EXCEPTION 'FAIL: forgot a limited agent that could return without limits'; END IF;
  PERFORM context.limit_new_agents(true);
  IF NOT context.forget_agent(v_new) THEN RAISE EXCEPTION 'FAIL: could not forget an unused agent'; END IF;

  -- Dad reads in the console and is renamed. Then someone else takes the old name.
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  v_pin := pg_temp.field(v_doc, 'pin', '1');
  v_plain := pg_temp.file(v_doc, 'plan.txt', 'text/plain', pg_temp.blob('plan'));
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  PERFORM context.log_secret_read(ARRAY[v_pin]);
  -- A viewer loads a file in several requests. That is one read. Other files are not recorded.
  PERFORM context.log_secret_file_read(v_file), context.log_secret_file_read(v_file), context.log_secret_file_read(v_plain);
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  PERFORM context.log_secret_read(ARRAY[v_pin]);
  IF (SELECT count(*) FROM context.audit_log WHERE record_id = v_doc AND action = 'READ') <> 3 THEN
    RAISE EXCEPTION 'FAIL: an owner misses reads in the audit log';
  END IF;
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  IF (SELECT array_agg(DISTINCT changed_by) FROM context.audit_log WHERE record_id = v_doc AND action = 'READ')
    IS DISTINCT FROM ARRAY[v_dad] THEN RAISE EXCEPTION 'FAIL: a writer sees who else read a secret'; END IF;
  RESET ROLE;
  UPDATE context.users SET username = 'v_father' WHERE id = v_dad;
  INSERT INTO context.users (username) VALUES ('v_dad');
  -- The oldest entries use an earlier key for the document. This one is from a forgotten agent.
  INSERT INTO mcp.auth_audit_log (occurred_at, user_id, action, actor, details)
    VALUES (clock_timestamp(), v_dad, 'secret.read', 'mcp',
            jsonb_build_object('item_id', v_doc, 'agent_id', 'gone', 'key', 'old'));
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  SELECT * INTO v_reads FROM context.secret_reads(v_doc, 'console') WHERE keys = ARRAY['pin'] AND person <> 'v_mom';
  IF v_reads.person IS DISTINCT FROM 'v_father' THEN RAISE EXCEPTION 'FAIL: read shown under a reused name: %', v_reads; END IF;
  IF (SELECT array_agg(filename) FROM context.secret_reads(v_doc, 'console') WHERE in_console AND keys IS NULL)
    IS DISTINCT FROM ARRAY['codes.txt'] THEN RAISE EXCEPTION 'FAIL: wrong file reads in the console'; END IF;
  SELECT * INTO v_reads FROM context.secret_reads(v_doc, 'console') WHERE keys = ARRAY['old'];
  IF (v_reads.agent_id, v_reads.agent_name) IS DISTINCT FROM ('gone'::text, NULL::text) THEN RAISE EXCEPTION 'FAIL: old entry: %', v_reads; END IF;
  RESET ROLE;

END $$;

ROLLBACK;
