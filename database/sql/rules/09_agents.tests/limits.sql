-- Exercise the agent ceiling through the normal RLS roles. No Console grant
-- can make an inaccessible record visible or turn one field into file access.
BEGIN;
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('limit_owner'), ('limit_other');
INSERT INTO context.embedding_users (user_id, include_files)
SELECT
  id,
  true
FROM context.users
WHERE username IN ('limit_owner', 'limit_other');

DO $$
DECLARE
  uid uuid := context.resolve_user_id('limit_owner');
  other_uid uuid := context.resolve_user_id('limit_other');
  direct uuid;
  shared uuid;
  hidden uuid;
  foreign_doc uuid;
  plain uuid;
  client jsonb := '{"client_id":"app","issuer":"https://example.test","subject":"user"}';
  aid text;
  other text;
  pending jsonb;
  answer jsonb;
  detail text;
  scopes text[] := ARRAY['context:read','context:write','sharing:write','vault:read','vault:write','sources:read'];
BEGIN
  SET LOCAL ROLE myctx_user;
  IF has_function_privilege('vault.log_approved_field(uuid,integer,text,text[])','EXECUTE') THEN
    RAISE EXCEPTION 'Vault role can call the private approval audit writer';
  END IF;
  PERFORM set_config('myctx.scopes','console:full',true);
  PERFORM set_config('myctx.actor','agent-test',true);
  PERFORM set_config('myctx.reason','exercise agent limits',true);
  PERFORM set_config('myctx.user_id',other_uid::text,true);
  INSERT INTO context.documents(space,title) VALUES('limit_other','Other') RETURNING id INTO foreign_doc;
  PERFORM set_config('myctx.user_id',uid::text,true);
  INSERT INTO context.circles(name) VALUES('agent_selected'),('agent_hidden');
  INSERT INTO context.documents(space,title) VALUES('limit_owner','Direct') RETURNING id INTO direct;
  INSERT INTO context.documents(space,title) VALUES('limit_owner','Group note') RETURNING id INTO shared;
  INSERT INTO context.documents(space,title) VALUES('limit_owner','Concealed') RETURNING id INTO hidden;
  INSERT INTO context.document_circles(document_id,circle,access) VALUES
    (shared,'agent_selected','read'),(shared,'agent_hidden','read'),(hidden,'agent_hidden','read');
  INSERT INTO context.document_links(from_id,to_id,relation) VALUES(direct,hidden,'evidence_for');
  INSERT INTO vault.secrets(document_id,data) VALUES(direct,'{"pin":"v1:0000000000000000:123","sibling":"v1:0000000000000000:abc"}'),(hidden,'{"pin":"v1:0000000000000000:456"}'),(shared,'{"pin":"v1:0000000000000000:789"}');
  INSERT INTO vault.files(document_id,filename,mime_type,checksum) VALUES
    (direct,'visible.txt','text/plain',pg_temp.blob('visible')),(hidden,'hidden.txt','text/plain',pg_temp.blob('hidden'));

  -- Every transaction below names its assistant or is the console. Registering needs neither.
  PERFORM set_config('myctx.caller','',true);
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.scopes','context:read',true);
  SELECT id INTO aid FROM context.observe_agent(client,extract(epoch FROM now())::bigint+600);
  SELECT id INTO other FROM context.observe_agent(client || '{"client_id":"other"}',extract(epoch FROM now())::bigint+600);
  PERFORM set_config('myctx.agent_id',aid,true);
  PERFORM context.name_agent('pi');
  IF aid IS NULL OR aid = other THEN RAISE EXCEPTION 'agent identity'; END IF;
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.scopes',array_to_string(scopes,','),true);
  IF vault.set_agent_access(aid,0,true,false,'{}','{}') THEN RAISE EXCEPTION 'agent set own limits'; END IF;
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  IF vault.set_agent_access(aid,0,true,false,ARRAY[foreign_doc],'{}') OR
     NOT vault.set_agent_access(aid,0,true,false,ARRAY[direct],ARRAY['agent_selected']) THEN
    RAISE EXCEPTION 'invalid selection check'; END IF;

  PERFORM set_config('myctx.agent_id',aid,true);
  PERFORM set_config('myctx.scopes',array_to_string(scopes,','),true);
  IF (SELECT count(*) FROM context.documents) <> 2
     OR context.my_document_access(hidden) <> 0 OR context.document_has_secret(hidden)
     OR EXISTS (SELECT FROM context.search('Concealed')) OR EXISTS (SELECT FROM context.document_links)
     OR EXISTS (SELECT FROM context.document_versions WHERE document_id = hidden)
     OR EXISTS (SELECT FROM context.audit_log WHERE document_id = hidden)
     OR EXISTS (SELECT FROM context.my_circles() WHERE circle='agent_hidden')
     OR EXISTS (SELECT FROM context.document_circles WHERE circle='agent_hidden') THEN
     RAISE EXCEPTION 'record or circle outside selection'; END IF;
  -- The batch must match document RLS for direct and circle selections.
  -- A link on a readable document cannot expose an unselected circle.
  IF (SELECT array_agg(id ORDER BY id) FROM context.search_readable_documents() d(id))
     IS DISTINCT FROM (SELECT array_agg(id ORDER BY id) FROM context.documents) THEN
    RAISE EXCEPTION 'keyword search and document visibility disagree';
  END IF;
  IF (SELECT array_agg(id ORDER BY id) FROM context.embedding_search_documents(false) d(id))
     IS DISTINCT FROM (SELECT array_agg(id ORDER BY id) FROM context.documents) THEN
    RAISE EXCEPTION 'agent search and document visibility disagree';
  END IF;
  PERFORM set_config('myctx.embedding_search','{"space":"agent_hidden"}',true);
  IF EXISTS (SELECT FROM context.embedding_search_documents(true)) THEN
    RAISE EXCEPTION 'agent search found an unselected circle link';
  END IF;
  PERFORM set_config('myctx.embedding_search','{"space":"agent_selected"}',true);
  IF (SELECT array_agg(id) FROM context.embedding_search_documents(false) d(id)) IS DISTINCT FROM ARRAY[shared] THEN
    RAISE EXCEPTION 'agent search lost the selected circle';
  END IF;
  PERFORM set_config('myctx.embedding_search','',true);
  IF context.has_scope('sharing:write') OR context.has_scope('sources:read')
    OR context.has_scope('vault:read') OR context.has_scope('vault:write')
    OR EXISTS (SELECT FROM vault.files) OR EXISTS(SELECT FROM context.vault_parent_document_meta(direct,false))
    THEN RAISE EXCEPTION 'agent exceeded scope limit'; END IF;
  UPDATE context.circles SET archived_at=now() WHERE name='agent_selected';
  IF FOUND THEN RAISE EXCEPTION 'limited agent archived a selected circle'; END IF;
  BEGIN
    INSERT INTO context.documents(space,title) VALUES('limit_owner','Unselected');
    RAISE EXCEPTION 'limited agent created record';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  PERFORM set_config('myctx.scopes','context:read',true);
  PERFORM set_config('myctx.secret_client',(client || jsonb_build_object(
     'binding','token','connection_until',extract(epoch FROM now())::bigint+600))::text,true);
  IF EXISTS (SELECT FROM vault.files) OR EXISTS (SELECT FROM vault.secrets)
     OR (SELECT count(*) FROM context.documents) <> 2 OR context.has_scope('vault:read')
     OR vault.request_secret_key(hidden,'pin',NULL)->>'status' <> 'denied' THEN
    RAISE EXCEPTION 'secret request widened access'; END IF;
  PERFORM set_config('myctx.scopes','sources:read',true);
  IF vault.request_secret_key(direct,'pin',NULL)->>'status' <> 'denied' THEN
    RAISE EXCEPTION 'source-only token requested a secret'; END IF;
  PERFORM set_config('myctx.scopes','context:read',true);
  pending := vault.request_secret_key(direct,'pin',NULL);
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  IF pending->>'status' <> 'pending' OR NOT vault.decide_secret_request((pending->>'review_id')::uuid,'always')
     THEN RAISE EXCEPTION 'missing approval'; END IF;
  PERFORM set_config('myctx.agent_id',aid,true);
  PERFORM set_config('myctx.scopes','context:read',true);
  answer := vault.request_secret_key(direct,'pin',(pending->>'request_id')::uuid);
  IF answer IS DISTINCT FROM '{"status":"approved","key":"pin","value":"v1:0000000000000000:123"}'::jsonb
     OR vault.request_secret_key(direct,'sibling',NULL)->>'status' <> 'pending' THEN
    RAISE EXCEPTION 'approval did not release exactly one key'; END IF;

  pending := vault.request_secret_key(shared,'pin',NULL);
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  IF NOT vault.decide_secret_request((pending->>'review_id')::uuid,'always') THEN
    RAISE EXCEPTION 'circle grant'; END IF;
  DELETE FROM context.document_circles WHERE circle='agent_selected' AND document_id=shared;
  IF EXISTS (SELECT FROM vault.secret_approvals WHERE agent_id=aid AND document_id=shared)
    OR NOT EXISTS (SELECT FROM vault.secret_approvals WHERE agent_id=aid AND document_id=direct)
    THEN RAISE EXCEPTION 'lost circle did not retire precisely the affected grant'; END IF;
  IF vault.agent_includes(aid,shared) OR NOT vault.set_agent_access(aid,1,true,true,'{}',ARRAY['agent_selected'])
    THEN RAISE EXCEPTION 'selection ignored circle removal'; END IF;
  IF EXISTS (SELECT FROM vault.secret_approvals WHERE agent_id = aid) OR vault.forget_agent(aid)
    THEN RAISE EXCEPTION 'grants survived exclusion or limits forgotten'; END IF;
  INSERT INTO context.document_circles(document_id,circle,access) VALUES(shared,'agent_selected','read');
  PERFORM set_config('myctx.agent_id',aid,true);
  PERFORM set_config('myctx.scopes',array_to_string(scopes,','),true);
  IF (SELECT count(*) FROM context.documents) <> 1 OR context.my_document_access(shared) < 1
     OR EXISTS(SELECT FROM vault.files) THEN RAISE EXCEPTION 'dynamic circle selection'; END IF;
  IF (SELECT array_agg(id) FROM context.embedding_search_documents(true) d(id)) IS DISTINCT FROM ARRAY[shared]
     OR (SELECT array_agg(id) FROM context.search_readable_documents() d(id)) IS DISTINCT FROM ARRAY[shared] THEN
    RAISE EXCEPTION 'search retained a revoked direct grant';
  END IF;
  -- Files are enabled here, so the vault guard passes and only the sharing scope stops the move.
  BEGIN
    UPDATE context.documents SET space = 'agent_hidden' WHERE id = shared;
  EXCEPTION WHEN insufficient_privilege THEN
    GET STACKED DIAGNOSTICS detail = PG_EXCEPTION_DETAIL;
  END;
  IF detail IS DISTINCT FROM 'sharing_scope_required' THEN
    RAISE EXCEPTION 'limited agent moved a record outside its selection (%)', detail; END IF;
  PERFORM set_config('myctx.agent_id',other,true);
  IF (SELECT count(*) FROM context.documents) <> 3 OR (SELECT count(*) FROM vault.files) <> 2
     THEN RAISE EXCEPTION 'sibling registration restricted'; END IF;

  -- With files disabled the vault guard stops only a record with a secret or file.
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  INSERT INTO context.documents(space,title) VALUES('limit_owner','Plain') RETURNING id INTO plain;
  IF NOT vault.set_agent_access(aid,2,true,false,ARRAY[plain],'{}') THEN
    RAISE EXCEPTION 'plain selection'; END IF;
  PERFORM set_config('myctx.agent_id',aid,true);
  PERFORM set_config('myctx.scopes',array_to_string(scopes,','),true);
  detail := NULL;
  BEGIN
    UPDATE context.documents SET space = 'agent_hidden' WHERE id = plain;
  EXCEPTION WHEN insufficient_privilege THEN
    GET STACKED DIAGNOSTICS detail = PG_EXCEPTION_DETAIL;
  END;
  IF detail IS DISTINCT FROM 'sharing_scope_required' THEN
    RAISE EXCEPTION 'limited agent moved a plain record with files disabled (%)', detail; END IF;

  -- A lost assistant ID must not lift the limits, even though the scopes are valid.
  PERFORM set_config('myctx.agent_id','',true);
  detail := NULL;
  BEGIN
    PERFORM count(*) FROM context.documents;
  EXCEPTION WHEN raise_exception THEN detail := SQLERRM;
  END;
  IF detail IS DISTINCT FROM 'Unidentified caller' THEN
    RAISE EXCEPTION 'a missing assistant ID was accepted (%)', detail; END IF;
  PERFORM set_config('myctx.caller','background',true);
  IF (SELECT count(*) FROM context.documents) <> 4 THEN
    RAISE EXCEPTION 'background work was limited'; END IF;
END;
$$;
ROLLBACK;
