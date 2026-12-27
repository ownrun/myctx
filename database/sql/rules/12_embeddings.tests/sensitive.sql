-- The text of a sensitive record goes only to a model on the same server, and its chunks only to people.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/chunks.sql
INSERT INTO context.users (username) VALUES ('safe_owner');
INSERT INTO context.embedding_users VALUES (context.resolve_user_id('safe_owner'), true);
CREATE FUNCTION pg_temp.models(record uuid) RETURNS text LANGUAGE sql AS $$
  SELECT string_agg(model||' '||page_no,', ' ORDER BY model,page_no) FROM context.record_chunks WHERE record_id=record
$$;
-- Take the job of the record like the worker and answer whether it gets the record.
CREATE FUNCTION pg_temp.taken(record uuid) RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
  ticket uuid := gen_random_uuid();
BEGIN
  RESET ROLE;
  UPDATE context.embedding_work SET lease=ticket,writer=context.resolve_user_id('safe_owner'),ready_at='infinity'
    WHERE record_id=record AND profile='default';
  IF NOT FOUND THEN RAISE EXCEPTION 'nothing is queued'; END IF;
  SET LOCAL ROLE myctx_user;
  IF (context.embedding_work_record(ticket) IS NOT NULL)<>context.lock_embedding_claim(ticket,record,'m1') THEN
    RAISE EXCEPTION 'the checks of the worker disagree';
  END IF;
  RETURN context.embedding_work_record(ticket) IS NOT NULL;
END;
$$;
DO $$
DECLARE
  doc uuid;
  file uuid;
  agent text;
  v real[] := array_fill(0.1::real,ARRAY[1024]);
BEGIN
  -- Without a registry, the worker says whether its model is local. This one is not.
  INSERT INTO context.embedding_queue_state(profile,model,protected,extractors) VALUES ('default','m1',false,ARRAY[1]);
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id',context.resolve_user_id('safe_owner')::text,true);
  PERFORM set_config('myctx.actor','embedding-worker',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  doc := context.add_record('document','safe_owner','Diary','sample');
  PERFORM pg_temp.chunk(doc,6,0,0,'m1',v);
  IF NOT pg_temp.taken(doc) OR pg_temp.models(doc) IS DISTINCT FROM 'm1 0' THEN RAISE EXCEPTION 'an ordinary record is not indexed'; END IF;
  PERFORM pg_temp.sensitive(doc);
  IF pg_temp.models(doc) IS NOT NULL THEN RAISE EXCEPTION 'the vectors of an outside model survived'; END IF;
  IF pg_temp.taken(doc) THEN RAISE EXCEPTION 'an outside model gets a sensitive text'; END IF;
  -- A worker can have read the text just before.
  PERFORM pg_temp.chunk(doc,6,0,0,'m1',v);
  IF pg_temp.models(doc) IS NOT NULL THEN RAISE EXCEPTION 'stored a vector of an outside model'; END IF;
  PERFORM pg_temp.sensitive(doc,false);
  IF NOT pg_temp.taken(doc) THEN RAISE EXCEPTION 'an ordinary record is not indexed again'; END IF;

  -- The same with a local model.
  PERFORM pg_temp.sensitive(doc);
  RESET ROLE;
  UPDATE context.embedding_queue_state SET protected=true;
  SET LOCAL ROLE myctx_user;
  IF NOT pg_temp.taken(doc) THEN RAISE EXCEPTION 'a local model does not get a sensitive text'; END IF;
  PERFORM pg_temp.chunk(doc,6,0,0,'m1',v);
  IF pg_temp.models(doc) IS DISTINCT FROM 'm1 0' THEN RAISE EXCEPTION 'a person cannot search their sensitive record'; END IF;

  -- With a registry, each model counts on its own.
  RESET ROLE;
  INSERT INTO context.embedding_models(name,model,dimensions,trusted_local,state)
    VALUES ('default','m1',1024,true,'active'),('green','m2',1024,false,'indexing');
  SET LOCAL ROLE myctx_user;
  file := context.add_record('file','safe_owner','scan.pdf','sample',p_mime=>'application/pdf',p_checksum=>pg_temp.blob('a'));
  PERFORM pg_temp.page(file,1,'sample');
  PERFORM pg_temp.chunk(file,6,p,0,m,v) FROM generate_series(0,1) p,unnest(ARRAY['m1','m2']) m;
  -- A new name or description leaves the pages, tags leave all, and a new content leaves nothing.
  PERFORM pg_temp.save(file,p_tags=>ARRAY['red']);
  IF pg_temp.models(file) IS DISTINCT FROM 'm1 0, m1 1, m2 0, m2 1' THEN RAISE EXCEPTION 'tags deleted chunks'; END IF;
  PERFORM pg_temp.save(file,p_title=>'letter.pdf');
  IF pg_temp.models(file) IS DISTINCT FROM 'm1 1, m2 1' THEN RAISE EXCEPTION 'a new name left the wrong chunks'; END IF;
  PERFORM pg_temp.chunk(file,6,0,0,m,v) FROM unnest(ARRAY['m1','m2']) m;
  PERFORM pg_temp.save(file,p_body=>'simple');
  IF pg_temp.models(file) IS DISTINCT FROM 'm1 1, m2 1' THEN RAISE EXCEPTION 'a new description left the wrong chunks'; END IF;
  PERFORM pg_temp.sensitive(file);
  IF pg_temp.models(file) IS DISTINCT FROM 'm1 1' THEN RAISE EXCEPTION 'the wrong model kept a sensitive page'; END IF;

  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  SELECT id INTO agent FROM context.observe_agent(
    '{"client_id":"app","issuer":"https://example.test","subject":"user"}',extract(epoch FROM now())::bigint+600);
  PERFORM set_config('myctx.agent_id',agent,true);
  IF EXISTS (SELECT FROM context.record_chunks) THEN RAISE EXCEPTION 'an assistant sees chunks of sensitive records'; END IF;
  PERFORM set_config('myctx.keyword_search','on',true);
  IF EXISTS (SELECT FROM context.record_chunks) THEN RAISE EXCEPTION 'an assistant searches chunks of sensitive records'; END IF;
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.keyword_search','',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  PERFORM pg_temp.replace_file(file,'application/pdf',pg_temp.blob('b'));
  RESET ROLE;
  IF EXISTS (SELECT FROM context.record_chunks WHERE record_id=file) THEN RAISE EXCEPTION 'chunks of the old content are left'; END IF;
END;
$$;
ROLLBACK;
