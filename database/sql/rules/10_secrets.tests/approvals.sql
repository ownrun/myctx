-- Exercise the database boundary independently of HTTP and MCP.
BEGIN;
DO $$
BEGIN
  IF NOT has_table_privilege('myctx_mcp','mcp.approval_binding_key','SELECT') OR
     has_table_privilege('myctx_mcp','mcp.approval_binding_key','INSERT,UPDATE,DELETE') OR
     has_table_privilege('myctx_user','mcp.approval_binding_key','SELECT') OR
     has_table_privilege('myctx_user','mcp.approval_binding_key','SELECT') THEN
    RAISE EXCEPTION 'unexpected binding key privileges';
  END IF;
END $$;
INSERT INTO context.users (username) VALUES ('approval_owner'), ('approval_reader');

CREATE FUNCTION pg_temp.fail_secret_audit() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.table_name = 'context.entries' AND NEW.action = 'READ'
     AND current_setting('test.block_audit',true) = 'yes' THEN
    RAISE EXCEPTION 'test audit failure' USING ERRCODE = 'P1234';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER test_block_audit BEFORE INSERT ON context.audit_log
FOR EACH ROW EXECUTE FUNCTION pg_temp.fail_secret_audit();

DO $$
DECLARE
  expiry bigint := extract(epoch FROM now() + interval '1 hour')::bigint;
  owner_id uuid := context.resolve_user_id('approval_owner');
  reader_id uuid := context.resolve_user_id('approval_reader');
  doc uuid;
  other uuid;
  pending jsonb;
  sibling jsonb;
  linked jsonb;
  req uuid;
  review uuid;
  client jsonb := '{"issuer":"https://id.example","subject":"alice","client_id":"agent"}';
  bound jsonb := client || '{"binding":"token-a","client_id":"external-as"}';
  answer jsonb;
  k integer;
BEGIN
  client := client || jsonb_build_object('binding','token-c','connection_until',expiry);
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  PERFORM set_config('myctx.scopes','console:full',true);
  doc := context.add_record('document', 'approval_owner', 'Document');
  other := context.add_record('document', 'approval_owner', 'Other');
  PERFORM pg_temp.field(doc,'pin','123'), pg_temp.field(doc,'other','hidden');
  INSERT INTO context.record_members(record_id,user_id,role) VALUES (doc,reader_id,'read');

  PERFORM set_config('myctx.scopes','vault:read,vault:write',true);
  IF EXISTS (SELECT FROM context.entries) THEN
    RAISE EXCEPTION 'MCP saw direct values';
  END IF;
  BEGIN
    INSERT INTO context.record_grants(user_id,record_id,agent_id,key_name,decision)
    VALUES (owner_id,doc,'agent','pin','always');
    RAISE EXCEPTION 'MCP minted its own approval';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM pg_temp.field(other,'pin','456');
    RAISE EXCEPTION 'MCP wrote secrets';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  IF context.request_secret_key(doc,'pin',NULL)->>'status' <> 'denied' THEN
    RAISE EXCEPTION 'missing identity accepted';
  END IF;

  PERFORM set_config('myctx.secret_client',bound::text,true);
  pending := context.request_secret_key(doc,'pin',NULL);
  req := (pending->>'request_id')::uuid;
  review := (pending->>'review_id')::uuid;
  IF pending->>'status' <> 'pending' OR pending ? 'value' OR
     pending <> context.request_secret_key(doc,'pin',NULL) OR
     context.request_secret_key(doc,'missing',NULL)->>'status' <> 'pending' OR
     EXISTS (SELECT FROM context.record_grants) OR context.decide_secret_request(review,'once') THEN
    RAISE EXCEPTION 'bad pending request or decision permissions';
  END IF;
  PERFORM set_config('myctx.scopes','console:full',true);
  IF context.decide_secret_request(review,'connection') OR context.decide_secret_request(review,'always')
     OR NOT context.decide_secret_request(review,'once') THEN
    RAISE EXCEPTION 'unsupported approval without an OAuth client ID';
  END IF;

  PERFORM set_config('myctx.scopes','vault:read',true);
  PERFORM set_config('myctx.secret_client',(client || '{"binding":"token-b"}')::text,true);
  IF context.request_secret_key(doc,'pin',req)->>'status' <> 'denied' THEN
    RAISE EXCEPTION 'one-time access survived token change';
  END IF;
  PERFORM set_config('myctx.secret_client',bound::text,true);
  IF context.request_secret_key(doc,'other',req)->>'status' <> 'denied'
     OR context.request_secret_key(other,'pin',req)->>'status' <> 'denied' THEN
    RAISE EXCEPTION 'wrong key or record';
  END IF;

  PERFORM set_config('test.block_audit','yes',true);
  BEGIN
    PERFORM context.request_secret_key(doc,'pin',req);
    RAISE EXCEPTION 'read did not require audit';
  EXCEPTION WHEN SQLSTATE 'P1234' THEN NULL;
  END;
  PERFORM set_config('test.block_audit','no',true);
  answer := context.request_secret_key(doc,'pin',req);
  IF answer <> '{"status":"approved","key":"pin","value":"v1:0000000000000000:123"}'::jsonb OR
     context.request_secret_key(doc,'pin',req)->>'status' <> 'denied' THEN
    RAISE EXCEPTION 'audit rollback or single consumption failed';
  END IF;

  -- Pending requests expire independently of the grant duration.
  pending := context.request_secret_key(doc,'pin',NULL);
  review := (pending->>'review_id')::uuid;
  req := (pending->>'request_id')::uuid;
  RESET ROLE;
  UPDATE context.record_grants SET request_until = now() - interval '1 second' WHERE id = review;
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.scopes','console:full',true);
  IF context.decide_secret_request(review,'once') THEN RAISE EXCEPTION 'expired prompt approved'; END IF;
  PERFORM set_config('myctx.scopes','vault:read',true);
  IF context.request_secret_key(doc,'pin',req)->>'status' <> 'denied' THEN
    RAISE EXCEPTION 'expired request still active';
  END IF;

  PERFORM set_config('myctx.secret_client',client::text,true);
  pending := context.request_secret_key(doc,'pin',NULL);
  req := (pending->>'request_id')::uuid;
  review := (pending->>'review_id')::uuid;
  PERFORM set_config('myctx.scopes','console:full',true);
  SET LOCAL myctx.scopes = 'vault:read';
  PERFORM set_config('myctx.secret_client',(client || '{"binding":"second-token"}')::text,true);
  sibling := context.request_secret_key(doc,'pin',NULL);
  PERFORM set_config('myctx.secret_client',(client || '{"subject":"other"}')::text,true);
  linked := context.request_secret_key(doc,'pin',NULL);
  IF sibling->>'status' IS DISTINCT FROM 'pending' OR linked->>'status' IS DISTINCT FROM 'pending'
    OR sibling = pending THEN RAISE EXCEPTION 'missing separate prompts'; END IF;
  SET LOCAL myctx.scopes = 'console:full';
  IF context.decide_secret_request(review,'month') OR context.decide_secret_request(review,'connection')
     OR NOT context.decide_secret_request(review,'always') THEN
    RAISE EXCEPTION 'OAuth client approval failed';
  END IF;
  PERFORM pg_temp.field(doc,'other','changed');
  IF EXISTS (SELECT FROM context.record_grants WHERE id = (sibling->>'review_id')::uuid)
     OR NOT EXISTS (SELECT FROM context.record_grants WHERE id = (linked->>'review_id')::uuid)
     OR NOT EXISTS (SELECT FROM context.record_grants WHERE id = review AND decision = 'always') THEN
    RAISE EXCEPTION 'incorrect sibling cleanup or another field invalidated access';
  END IF;
  SET LOCAL myctx.scopes = 'vault:read';
  PERFORM set_config('myctx.secret_client',(client || '{"binding":"second-token"}')::text,true);
  IF context.request_secret_key(doc,'pin',(sibling->>'request_id')::uuid)->>'status' IS DISTINCT FROM 'denied'
     OR context.request_secret_key(doc,'pin',NULL)->>'status' IS DISTINCT FROM 'approved' THEN
    RAISE EXCEPTION 'redundant prompt must close without transferring its retry handle';
  END IF;
  RESET ROLE;
  IF (SELECT count(*) FROM mcp.auth_audit_log WHERE user_id = owner_id
      AND action = 'secret.invalidate' AND actor = 'system') <> 1 THEN
    RAISE EXCEPTION 'unexpected system invalidation count';
  END IF;
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.scopes','vault:read',true);
  PERFORM set_config('myctx.secret_client',(client || jsonb_build_object(
    'binding','renewed','connection_until',expiry+60))::text,true);
  IF context.request_secret_key(doc,'pin',req)->>'status' IS DISTINCT FROM 'denied' OR
     context.request_secret_key(doc,'pin',NULL)->>'status' IS DISTINCT FROM 'approved' THEN
    RAISE EXCEPTION 'renewal must preserve only the grant, never the retry handle';
  END IF;
  PERFORM set_config('myctx.secret_client',(client || '{"connection_until":1}')::text,true);
  IF context.request_secret_key(doc,'pin',NULL)->>'status' IS DISTINCT FROM 'denied' THEN
    RAISE EXCEPTION 'persistent grant accepted expired token';
  END IF;
  PERFORM set_config('myctx.secret_client',(client || '{"client_id":"another-agent"}')::text,true);
  IF context.request_secret_key(doc,'pin',NULL)->>'status' IS DISTINCT FROM 'pending' THEN
    RAISE EXCEPTION 'different OAuth client inherited grant';
  END IF;
  PERFORM set_config('myctx.secret_client',(client || '{"issuer":"https://other.example"}')::text,true);
  IF context.request_secret_key(doc,'pin',NULL)->>'status' IS DISTINCT FROM 'pending' THEN
    RAISE EXCEPTION 'different issuer inherited grant';
  END IF;
  PERFORM set_config('myctx.secret_client',(client || '{"subject":"other"}')::text,true);
  pending := context.request_secret_key(doc,'pin',NULL);
  IF pending->>'status' IS DISTINCT FROM 'pending' THEN
    RAISE EXCEPTION 'different subject inherited grant';
  END IF;
  SET LOCAL myctx.scopes = 'console:full';
  IF NOT context.decide_secret_request((pending->>'review_id')::uuid,'always') THEN
    RAISE EXCEPTION 'second subject approval failed';
  END IF;
  IF (SELECT count(DISTINCT agent_id) FROM context.record_grants WHERE decision = 'always') <> 2
     OR context.forget_agent(context.secret_agent_id(owner_id,client)) THEN
    RAISE EXCEPTION 'linked subjects must have independent grants';
  END IF;
  RESET ROLE;
  IF (SELECT count(DISTINCT details->>'agent_id') FROM mcp.auth_audit_log
      WHERE user_id = owner_id AND action = 'secret.always') <> 2 OR EXISTS (
        SELECT FROM mcp.auth_audit_log WHERE user_id = owner_id AND action LIKE 'secret.%'
          AND (details ?| ARRAY['subject','binding','value','request_id'] OR NOT details ? 'audit_id')
      ) THEN RAISE EXCEPTION 'missing or unsafe audit identity'; END IF;
  SET LOCAL ROLE myctx_user;
  IF NOT context.decide_secret_request((pending->>'review_id')::uuid,'revoke') THEN
    RAISE EXCEPTION 'linked account revoke failed';
  END IF;
  SET LOCAL myctx.scopes = 'vault:read';
  PERFORM set_config('myctx.secret_client',client::text,true);
  RESET ROLE;
  -- A remembered grant outlives the original retry handle.
  UPDATE context.record_grants SET request_until = now() - interval '1 second' WHERE id = review;
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.scopes','vault:read',true);
  IF context.request_secret_key(doc,'pin',req)->>'status' IS DISTINCT FROM 'denied' OR
     context.request_secret_key(doc,'pin',NULL)->>'status' IS DISTINCT FROM 'approved' THEN
    RAISE EXCEPTION 'retry expiry and remembered access must be independent';
  END IF;
  RESET ROLE;
  IF NOT EXISTS (SELECT FROM context.record_grants WHERE id = review AND granted_at IS NOT NULL AND decision = 'always') THEN
    RAISE EXCEPTION 'missing grant timestamp';
  END IF;
  IF NOT EXISTS (SELECT FROM mcp.auth_audit_log WHERE user_id = owner_id AND action = 'secret.always')
     OR EXISTS (SELECT FROM mcp.auth_audit_log WHERE user_id = owner_id AND details ?| ARRAY['binding','request_id','value']) THEN
    RAISE EXCEPTION 'bad approval audit';
  END IF;
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.scopes','console:full',true);
  IF NOT context.decide_secret_request(review,'revoke') THEN RAISE EXCEPTION 'revoke refused'; END IF;
  IF EXISTS(SELECT FROM context.record_grants WHERE id=review) THEN
    RAISE EXCEPTION 'revocation failed';
  END IF;
  PERFORM set_config('myctx.scopes','vault:read',true);
  IF context.request_secret_key(doc,'pin',req)->>'status' <> 'denied' THEN RAISE EXCEPTION 'revoked retry'; END IF;
  PERFORM set_config('myctx.secret_client',(client || '{"connection_until":1}')::text,true);
  IF context.request_secret_key(doc,'pin',NULL)->>'status' <> 'denied' THEN RAISE EXCEPTION 'expired connection'; END IF;
  PERFORM set_config('myctx.secret_client',client::text,true);

  pending := context.request_secret_key(doc,'pin',NULL);
  req := (pending->>'request_id')::uuid;
  review := (pending->>'review_id')::uuid;
  PERFORM set_config('myctx.scopes','console:full',true);
  IF NOT context.decide_secret_request(review,'always') THEN RAISE EXCEPTION 'approval failed'; END IF;
  PERFORM set_config('myctx.scopes','vault:read',true);
  PERFORM set_config('myctx.secret_client',(client || '{"client_id":"different"}')::text,true);
  IF context.request_secret_key(doc,'pin',req)->>'status' <> 'denied' THEN RAISE EXCEPTION 'wrong client'; END IF;
  PERFORM set_config('myctx.secret_client',client::text,true);
  PERFORM set_config('myctx.user_id',reader_id::text,true);
  IF context.request_secret_key(doc,'pin',req)->>'status' <> 'denied' THEN RAISE EXCEPTION 'wrong user'; END IF;
  pending := context.request_secret_key(doc,'pin',NULL);
  PERFORM set_config('myctx.scopes','console:full',true);
  IF NOT context.decide_secret_request((pending->>'review_id')::uuid,'always') THEN
    RAISE EXCEPTION 'reader approval failed';
  END IF;
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  INSERT INTO context.circles(name) VALUES ('approval_circle');
  INSERT INTO context.circle_members(circle,user_id,role) VALUES ('approval_circle',reader_id,'read');
  INSERT INTO context.record_circles(record_id,circle,access) VALUES (doc,'approval_circle','read');
  DELETE FROM context.record_members WHERE record_id = doc AND user_id = reader_id;
  PERFORM set_config('myctx.user_id',reader_id::text,true);
  SET LOCAL myctx.scopes = 'vault:read';
  IF context.request_secret_key(doc,'pin',NULL)->>'status' IS DISTINCT FROM 'approved' THEN
    RAISE EXCEPTION 'lost approval while circle access remained';
  END IF;
  SET LOCAL myctx.scopes = 'console:full';
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  DELETE FROM context.circle_members WHERE circle = 'approval_circle' AND user_id = reader_id;
  PERFORM set_config('myctx.user_id',reader_id::text,true);
  PERFORM set_config('myctx.scopes','vault:read',true);
  IF context.request_secret_key(doc,'pin',NULL)->>'status' <> 'denied' THEN
    RAISE EXCEPTION 'grant survived lost record access';
  END IF;
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  PERFORM set_config('myctx.scopes','console:full',true);
  INSERT INTO context.record_members(record_id,user_id,role) VALUES (doc,reader_id,'read');
  PERFORM set_config('myctx.user_id',reader_id::text,true);
  SET LOCAL myctx.scopes = 'vault:read';
  pending := context.request_secret_key(doc,'pin',NULL);
  SET LOCAL myctx.scopes = 'console:full';
  IF pending->>'status' IS DISTINCT FROM 'pending' OR
     NOT context.decide_secret_request((pending->>'review_id')::uuid,'always') THEN
    RAISE EXCEPTION 'old circle grant survived resharing';
  END IF;
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  DELETE FROM context.record_members WHERE record_id = doc AND user_id = reader_id;
  INSERT INTO context.record_members(record_id,user_id,role) VALUES (doc,reader_id,'read');
  PERFORM set_config('myctx.user_id',reader_id::text,true);
  SET LOCAL myctx.scopes = 'vault:read';
  IF context.request_secret_key(doc,'pin',NULL)->>'status' IS DISTINCT FROM 'pending' THEN
    RAISE EXCEPTION 'direct re-share revived an old grant';
  END IF;
  RESET ROLE;
  IF (SELECT count(*) FROM mcp.auth_audit_log WHERE user_id = reader_id AND action = 'secret.invalidate') <> 2 THEN
    RAISE EXCEPTION 'access loss was not audited';
  END IF;
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  SET LOCAL myctx.scopes = 'console:full';
  PERFORM pg_temp.field(doc,'pin','rotated');
  PERFORM set_config('myctx.scopes','vault:read',true);
  IF context.request_secret_key(doc,'pin',req)->>'status' <> 'denied' OR
     context.request_secret_key(doc,'pin',NULL)->>'status' <> 'pending' THEN
    RAISE EXCEPTION 'grant survived secret edit';
  END IF;
  -- Nobody can approve a field that does not exist. Adding it lets the agent ask again.
  pending := context.request_secret_key(doc,'later',NULL);
  SET LOCAL myctx.scopes = 'console:full';
  IF context.decide_secret_request((pending->>'review_id')::uuid,'once') THEN RAISE EXCEPTION 'approved a missing field'; END IF;
  PERFORM pg_temp.field(doc,'later','1');
  SET LOCAL myctx.scopes = 'vault:read';
  sibling := context.request_secret_key(doc,'later',NULL);
  IF sibling->>'status' IS DISTINCT FROM 'pending' OR sibling->>'review_id' = pending->>'review_id' THEN
    RAISE EXCEPTION 'the request for a missing field stayed';
  END IF;
  FOR k IN 1..21 LOOP
    answer := context.request_secret_key(doc,'field_'||k,NULL);
    IF answer->>'status' = 'pending' THEN
      PERFORM set_config('myctx.scopes','console:full',true);
      PERFORM context.decide_secret_request((answer->>'review_id')::uuid,'deny');
      PERFORM set_config('myctx.scopes','vault:read',true);
    END IF;
  END LOOP;
  IF answer->>'status' IS DISTINCT FROM 'rate_limited' THEN RAISE EXCEPTION 'no prompt limit'; END IF;
  RESET ROLE;
  IF EXISTS (
    SELECT FROM unnest(ARRAY['request','deny','once','always','read','revoke']) AS e(event)
    WHERE NOT EXISTS (SELECT FROM mcp.auth_audit_log
                      WHERE user_id = owner_id AND action = 'secret.' || e.event)
  ) THEN RAISE EXCEPTION 'missing secret lifecycle event'; END IF;
END $$;
-- The Console names registrations, independently of tokens and decisions.
DO $$
DECLARE
  uid uuid := context.resolve_user_id('approval_reader');
  doc uuid;
  client jsonb := '{"issuer":"https://accounts.example","subject":"reader","client_id":"dyn$one","binding":"first"}';
  review uuid;
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',uid::text,true);
  SET LOCAL myctx.scopes = 'console:full';
  doc := context.add_record('document', 'approval_reader', 'Test names');
  SET LOCAL myctx.scopes = 'vault:read';
  PERFORM set_config('myctx.secret_client',client::text,true);
  PERFORM context.remember_agent_name('pi');
  IF has_table_privilege(current_user,'context.agent_hints','SELECT,INSERT,UPDATE,DELETE') THEN
    RAISE EXCEPTION 'name hints directly accessible';
  END IF;
  PERFORM set_config('myctx.secret_client',(client || '{"binding":"refreshed"}')::text,true);
  review := (context.request_secret_key(doc,'one',NULL)->>'review_id')::uuid;
  IF EXISTS (SELECT FROM context.agents) THEN RAISE EXCEPTION 'MCP could see agent names'; END IF;
  UPDATE context.agents SET custom_name = 'Spoof';
  IF FOUND THEN RAISE EXCEPTION 'MCP renamed an agent'; END IF;
  SET LOCAL myctx.scopes = 'console:full';
  IF EXISTS (SELECT FROM context.record_grants WHERE id = review AND reported_name IS NOT NULL) THEN
    RAISE EXCEPTION 'renewed token falsely attributed an initialization';
  END IF;
  UPDATE context.agents SET custom_name = 'Pi on laptop'
    WHERE default_name = 'Pi' AND agent_id = context.secret_agent_id(uid,client);
  IF NOT FOUND THEN RAISE EXCEPTION 'missing Pi default'; END IF;
  PERFORM context.decide_secret_request(review,'deny');
  SET LOCAL myctx.scopes = 'vault:read';
  PERFORM set_config('myctx.secret_client',(client || '{"client_id":"dyn$two","binding":"second"}')::text,true);
  PERFORM context.request_secret_key(doc,'two',NULL);
  -- A late initialize should improve the generic fallback.
  PERFORM context.remember_agent_name('pi');
  PERFORM context.remember_agent_name('not the first hint');
  PERFORM set_config('myctx.secret_client',(client || '{"binding":"renewed"}')::text,true);
  review := (context.request_secret_key(doc,'three',NULL)->>'review_id')::uuid;
  SET LOCAL myctx.scopes = 'console:full';
  IF NOT EXISTS (SELECT FROM context.agents WHERE default_name = 'Pi 2' AND custom_name IS NULL)
    OR NOT EXISTS (SELECT FROM context.agents WHERE default_name = 'Pi' AND custom_name = 'Pi on laptop')
    OR EXISTS (SELECT FROM context.agents WHERE default_name = 'Pi 3') THEN
    RAISE EXCEPTION 'unstable agent names';
  END IF;
  IF context.forget_agent(context.secret_agent_id(uid,client)) THEN RAISE EXCEPTION 'forgot active agent'; END IF;
  PERFORM context.decide_secret_request(review,'deny');
  IF NOT context.forget_agent(context.secret_agent_id(uid,client)) THEN RAISE EXCEPTION 'forget failed'; END IF;
  IF EXISTS (SELECT FROM context.agents WHERE default_name = 'Pi') THEN RAISE EXCEPTION 'name retained'; END IF;
  RESET ROLE;
  IF EXISTS (SELECT FROM context.agent_hints WHERE user_id = uid AND agent_id = context.secret_agent_id(uid,client)) THEN
    RAISE EXCEPTION 'forgotten name hint retained';
  END IF;
  -- CIMD URL client IDs resolve to their normalized host and still upgrade on initialize.
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',uid::text,true);
  SET LOCAL myctx.scopes = 'vault:read';
  client := '{"issuer":"https://accounts.example","subject":"reader","client_id":"https://client.example.com/oauth/client-metadata.json","binding":"cimd-1"}';
  PERFORM set_config('myctx.secret_client',client::text,true);
  review := (context.request_secret_key(doc,'cimd',NULL)->>'review_id')::uuid;
  SET LOCAL myctx.scopes = 'console:full';
  IF NOT EXISTS (SELECT FROM context.agents
                 WHERE agent_id = context.secret_agent_id(uid,client)
                   AND default_name = 'client.example.com'
                   AND fallback_name) THEN
    RAISE EXCEPTION 'CIMD URL client_id did not resolve to host fallback';
  END IF;
  SET LOCAL myctx.scopes = 'vault:read';
  PERFORM context.remember_agent_name('My CIMD App');
  SET LOCAL myctx.scopes = 'console:full';
  IF NOT EXISTS (SELECT FROM context.agents
                 WHERE agent_id = context.secret_agent_id(uid,client)
                   AND default_name = 'My CIMD App'
                   AND NOT fallback_name) THEN
    RAISE EXCEPTION 'CIMD URL fallback did not upgrade on remember_agent_name';
  END IF;
  PERFORM context.decide_secret_request(review,'deny');
END $$;
ROLLBACK;
