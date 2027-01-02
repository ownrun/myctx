-- The chunks that a caller sees are those of the texts it can read, whichever form of the policy checks them. Reuse
-- the same statement plan across requests, because account and scope checks must be fresh on every execution.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/chunks.sql
SET LOCAL plan_cache_mode = force_generic_plan;
SET LOCAL track_functions = 'all';
INSERT INTO context.users (username) VALUES ('scope_owner'), ('scope_other');
INSERT INTO context.embedding_users (user_id, include_files)
SELECT
  id,
  true
FROM context.users
WHERE username IN ('scope_owner', 'scope_other');
INSERT INTO context.embedding_models (name, model, dimensions, trusted_local, state)
VALUES ('default', 'compatible/v1/3/test', 3, true, 'active');
CREATE FUNCTION pg_temp.seen() RETURNS text LANGUAGE sql AS $$
  SELECT string_agg(title||' '||n,', ' ORDER BY title) FROM (
    SELECT r.title,count(*) AS n FROM context.record_chunks c JOIN context.records r ON r.id=c.record_id GROUP BY r.title) x
$$;
CREATE FUNCTION pg_temp.filtered(filters jsonb) RETURNS text LANGUAGE sql AS $$
  SELECT set_config('myctx.embedding_search',filters::text,true);
  SELECT pg_temp.seen()
$$;
CREATE FUNCTION pg_temp.calls(f regprocedure) RETURNS bigint LANGUAGE sql AS $$
  SELECT coalesce(pg_stat_get_xact_function_calls(f),0)
$$;
DO $$
DECLARE
  owner_id uuid := context.resolve_user_id('scope_owner');
  other_id uuid := context.resolve_user_id('scope_other');
  doc uuid;
  plain uuid;
  private uuid;
  agent text;
  request record;
  seen text;
  n bigint;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  PERFORM set_config('myctx.scopes','console:full',true);
  INSERT INTO context.circles(name) VALUES ('scope_circle');
  doc := context.add_record('document','scope_owner','Notes','sample',p_tags=>ARRAY['red'],p_prefix=>'trips/2026');
  plain := context.add_record('file','scope_owner','Plain','sample',p_mime=>'text/plain',p_checksum=>pg_temp.blob('a'));
  private := context.add_record('file','scope_owner','Private',p_mime=>'text/plain',p_checksum=>pg_temp.blob('b'),
      p_sensitive=>true, p_sealed=>pg_temp.seal('sample'));
  INSERT INTO context.record_circles(record_id,circle,access) VALUES (plain,'scope_circle','read');
  PERFORM pg_temp.page(plain,p,'sample') FROM generate_series(1,2) p;
  -- This stores nothing for the sensitive file.
  PERFORM pg_temp.chunk(id,6) FROM context.records;
  PERFORM pg_temp.chunk(f,6,p,c) FROM unnest(ARRAY[plain,private]) f,generate_series(1,2) p,generate_series(0,1) c;
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  SELECT id INTO agent FROM context.observe_agent(
    '{"client_id":"app","issuer":"https://example.test","subject":"user"}',extract(epoch FROM now())::bigint+600);

  FOR request IN SELECT * FROM (VALUES
    (owner_id,'console:full',           '',   'Notes 1, Plain 5'),
    (owner_id,'context:read',           '',   'Notes 1'),
    (owner_id,'vault:read',             '',   'Plain 5'),
    (owner_id,'context:read,vault:read',agent,'Notes 1, Plain 5'),
    (owner_id,'context:read',           agent,'Notes 1'),
    (owner_id,'context:read,vault:read','unknown',NULL),
    (other_id,'console:full',           '',   NULL),
    (owner_id,'console:full',           '',   'Notes 1, Plain 5')
  ) AS cases(uid,scopes,agent,expected)
  CROSS JOIN (VALUES (''),('on')) AS modes(mode) LOOP
    PERFORM set_config('myctx.keyword_search',request.mode,true);
    PERFORM set_config('myctx.user_id',request.uid::text,true);
    PERFORM set_config('myctx.agent_id',request.agent,true);
    PERFORM set_config('myctx.scopes',request.scopes,true);
    seen := pg_temp.seen();
    IF seen IS DISTINCT FROM request.expected THEN
      RAISE EXCEPTION 'wrong chunks with % for % in mode "%": % instead of %',
        request.scopes,request.agent,request.mode,seen,request.expected;
    END IF;
  END LOOP;

  -- An assistant that can only find things, and one that is limited to a selection.
  IF NOT context.set_agent_access(agent,0,false,'find','{}','{}') THEN RAISE EXCEPTION 'setup failed'; END IF;
  PERFORM set_config('myctx.agent_id',agent,true);
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  IF pg_temp.seen() IS NOT NULL THEN RAISE EXCEPTION 'chunks escaped the agent limit'; END IF;
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  IF NOT context.set_agent_access(agent,1,true,'read',ARRAY[plain],'{}') THEN RAISE EXCEPTION 'setup failed'; END IF;
  PERFORM set_config('myctx.agent_id',agent,true);
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  IF pg_temp.seen() IS DISTINCT FROM 'Plain 5' THEN RAISE EXCEPTION 'chunks outside the selection'; END IF;
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.scopes','console:full',true);

  -- The filters of a search take records away and never add one.
  SELECT string_agg(f::text,E'\n') INTO seen FROM (VALUES
    ('{}'::jsonb,'Notes 1, Plain 5'),('{"tags":["red"]}','Notes 1'),('{"tags":["absent"]}',NULL),
    ('{"kind":"file"}','Plain 5'),('{"prefix":"Trips/"}','Notes 1'),('{"prefix":"trip"}',NULL),
    ('{"space":"scope_owner","kind":"document"}','Notes 1'),('{"space":"scope_circle"}','Plain 5'),('{"space":"scope_other"}',NULL)
  ) c(f,wanted) WHERE pg_temp.filtered(f) IS DISTINCT FROM wanted;
  IF seen IS NOT NULL THEN RAISE EXCEPTION 'wrong chunks for the filters: %',seen; END IF;
  -- Who sees no circles does not learn which files are in one.
  PERFORM set_config('myctx.scopes','vault:read',true);
  IF pg_temp.filtered('{"space":"scope_circle"}') IS NOT NULL
     OR pg_temp.filtered('{"space":"scope_owner"}') IS DISTINCT FROM 'Plain 5' THEN
    RAISE EXCEPTION 'the filter told that a file is in a circle';
  END IF;
  PERFORM set_config('myctx.scopes','console:full',true);
  PERFORM set_config('myctx.user_id',other_id::text,true);
  IF pg_temp.filtered('{"space":"scope_owner"}') IS NOT NULL THEN RAISE EXCEPTION 'a filter granted access'; END IF;
  PERFORM set_config('myctx.user_id',owner_id::text,true);

  -- A search takes one batch. The worker reads one record without building the set of all.
  n := pg_temp.calls('context.my_records()');
  PERFORM pg_temp.seen();
  IF pg_temp.calls('context.my_records()')-n<>1+1 THEN  -- One for the chunks and one for the titles.
    RAISE EXCEPTION 'a search took % batches',pg_temp.calls('context.my_records()')-n;
  END IF;
  PERFORM set_config('myctx.keyword_search','',true);
  n := pg_temp.calls('context.my_records()');
  IF (SELECT count(*) FROM context.record_chunks WHERE record_id=plain)<>5 OR pg_temp.calls('context.my_records()')<>n THEN
    RAISE EXCEPTION 'reading one record took % batches',pg_temp.calls('context.my_records()')-n;
  END IF;

  -- An archived document is found only on request, an archived file never.
  UPDATE context.records SET archived_at=now() WHERE id IN (doc,private);
  PERFORM pg_temp.chunk(doc,6);
  PERFORM set_config('myctx.keyword_search','on',true);
  IF pg_temp.filtered('{}') IS DISTINCT FROM 'Plain 5' OR pg_temp.filtered('{"archived":"include"}') IS DISTINCT FROM 'Notes 1, Plain 5'
     OR pg_temp.filtered('{"archived":"only"}') IS DISTINCT FROM 'Notes 1' THEN
    RAISE EXCEPTION 'wrong archived chunks';
  END IF;
  RESET ROLE;
  UPDATE context.embedding_users SET include_files=false WHERE user_id=owner_id;
  SET LOCAL ROLE myctx_request;
  IF pg_temp.filtered('{"archived":"include"}') IS DISTINCT FROM 'Notes 1' THEN
    RAISE EXCEPTION 'withdrawn file enrollment retained indexed files';
  END IF;
END;
$$;
ROLLBACK;
