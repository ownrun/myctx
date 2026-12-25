-- Owners see who read a secret, with the agent's own name. New agents can start limited.
BEGIN;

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
  v_ask    jsonb;
  v_reads  record;
  v_aid    text;
  v_new    text;
BEGIN
  SET LOCAL ROLE myctx_vault;
  PERFORM set_config('myctx.scopes', 'console:full', true);
  PERFORM set_config('myctx.actor', 'console', true);
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  INSERT INTO context.documents (space, title) VALUES ('v_mom', 'Bank') RETURNING id INTO v_doc;
  INSERT INTO vault.files (document_id, filename, mime_type, data, is_secret)
    VALUES (v_doc, 'codes.txt', 'text/plain', 'x', true) RETURNING id INTO v_file;
  INSERT INTO context.document_members (document_id, user_id, role) VALUES (v_doc, v_dad, 'write');

  -- Dad's agent downloads the file. Its private name must not reach Mom.
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  PERFORM set_config('myctx.scopes', 'context:read,vault:read', true);
  PERFORM set_config('myctx.secret_client', client::text, true);
  PERFORM set_config('myctx.reported_name', 'Helper', true);
  v_ask := vault.request_secret_target(v_doc, NULL, NULL, v_file);
  PERFORM set_config('myctx.scopes', 'console:full', true);
  IF NOT vault.decide_secret_request((v_ask->>'review_id')::uuid, 'once') THEN RAISE EXCEPTION 'FAIL: approval'; END IF;
  UPDATE vault.agents SET custom_name = 'private name' WHERE user_id = v_dad;
  PERFORM set_config('myctx.scopes', 'context:read,vault:read', true);
  IF NOT EXISTS (SELECT FROM vault.redeem_secret_file(v_file, (v_ask->>'review_id')::uuid)) THEN
    RAISE EXCEPTION 'FAIL: approved download';
  END IF;

  PERFORM set_config('myctx.scopes', 'console:full', true);
  IF EXISTS (SELECT FROM vault.secret_reads(v_doc, 'console')) THEN RAISE EXCEPTION 'FAIL: a writer saw the reads'; END IF;
  PERFORM set_config('myctx.user_id', v_lee::text, true);
  IF EXISTS (SELECT FROM vault.secret_reads(v_doc, 'console')) THEN RAISE EXCEPTION 'FAIL: a stranger saw the reads'; END IF;
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  SELECT * INTO v_reads FROM vault.secret_reads(v_doc, 'console');
  IF (v_reads.person, v_reads.target, v_reads.is_file, v_reads.agent)
     IS DISTINCT FROM ('v_dad'::text, 'codes.txt'::text, true, 'Helper'::text) THEN
    RAISE EXCEPTION 'FAIL: the owner saw %', v_reads;
  END IF;
  -- Agents never see the reads and cannot change the setting.
  PERFORM set_config('myctx.scopes', 'context:read,context:write,vault:read,vault:write,sharing:write', true);
  IF EXISTS (SELECT FROM vault.secret_reads(v_doc, 'console')) THEN RAISE EXCEPTION 'FAIL: an agent saw the reads'; END IF;
  IF vault.limit_new_agents(true) THEN RAISE EXCEPTION 'FAIL: an agent changed the setting'; END IF;

  -- An owner who joins later sees reads from then on.
  PERFORM set_config('myctx.scopes', 'console:full', true);
  INSERT INTO context.document_members (document_id, user_id, role) VALUES (v_doc, v_lee, 'owner');
  PERFORM set_config('myctx.user_id', v_lee::text, true);
  IF EXISTS (SELECT FROM vault.secret_reads(v_doc, 'console')) THEN RAISE EXCEPTION 'FAIL: reads before access'; END IF;

  -- Only an agent seen for the first time starts limited.
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  IF NOT vault.limit_new_agents(true) THEN RAISE EXCEPTION 'FAIL: setting refused'; END IF;
  IF NOT vault.new_agents_limited() THEN RAISE EXCEPTION 'FAIL: setting not saved'; END IF;
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.scopes', 'context:read', true);
  SELECT id INTO v_aid FROM context.observe_agent(client - 'binding', extract(epoch FROM now())::bigint + 600);
  SELECT id INTO v_new FROM context.observe_agent(client - 'binding' || '{"client_id":"new"}', extract(epoch FROM now())::bigint + 600);
  RESET ROLE;
  IF v_new IS NULL OR v_new = v_aid THEN RAISE EXCEPTION 'FAIL: expected two agents'; END IF;
  IF (SELECT selected_only FROM vault.agents WHERE user_id = v_dad AND agent_id = v_aid) THEN
    RAISE EXCEPTION 'FAIL: a known agent was limited';
  END IF;
  IF NOT (SELECT selected_only FROM vault.agents WHERE user_id = v_dad AND agent_id = v_new) THEN
    RAISE EXCEPTION 'FAIL: a new agent started without limits';
  END IF;

  RAISE NOTICE 'PASS: 38_secret_visibility.sql';
END $$;

ROLLBACK;
