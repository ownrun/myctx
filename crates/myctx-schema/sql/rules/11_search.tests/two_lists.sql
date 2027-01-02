-- An assistant can find a sensitive record, and one it may only find, by title, tags and path. Whether, where and
-- why a record matches must tell nothing about a text that the assistant cannot read.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/search_hits.sql
SELECT context.search_set_languages(ARRAY['english']::regconfig[]);
INSERT INTO context.users (username) VALUES ('list_owner'), ('list_other');
-- All that a search tells, except the time it took.
CREATE FUNCTION pg_temp.answer(q text) RETURNS jsonb LANGUAGE sql AS $$
  SELECT coalesce(jsonb_agg(to_jsonb(s)-'access_us' ORDER BY ordinality),'[]')
  FROM context.search_records(q,p_limit=>100) WITH ORDINALITY s
$$;
DO $$
DECLARE
  owner_id uuid := context.resolve_user_id('list_owner');
  safe uuid;
  scan uuid;
  note uuid;
  agent text;
  before jsonb;
  after jsonb;
  q text;
  queries text[] := ARRAY['bank codes','bank','"bank codes"','bank -missing','bank OR garden','codes garden','family money',
    'zebra','bank zebra','bank -zebra','"bank zebra"','zebra OR garden','bank codes zebra garden','zebrra','bnk'];
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.user_id',owner_id::text,true);
  PERFORM set_config('myctx.scopes','console:full',true);
  safe := context.add_record('document','list_owner','Bank codes',p_tags=>ARRAY['money'],p_sensitive=>true,p_sealed=>pg_temp.seal('plain words'),p_prefix=>'family');
  scan := context.add_record('file','list_owner','Bank letter.pdf','plain words',p_mime=>'application/pdf',
      p_checksum=>pg_temp.blob('scan'));
  PERFORM pg_temp.page(scan,1,'plain words');
  note := context.add_record('document','list_owner','Garden','Notes about the bank and the garden');
  PERFORM context.add_record('document','list_owner','Memo '||n,'ordinary') FROM generate_series(1,10) n;
  PERFORM set_config('myctx.scopes','context:read,vault:read',true);
  SELECT id INTO agent FROM context.observe_agent(
    '{"client_id":"app","issuer":"https://example.test","subject":"user"}',extract(epoch FROM now())::bigint+600);
  PERFORM set_config('myctx.scopes','console:full',true);
  IF NOT context.set_agent_access(agent,0,false,'read','{}','{}') THEN RAISE EXCEPTION 'agent setup failed'; END IF;

  PERFORM set_config('myctx.agent_id',agent,true);
  PERFORM set_config('myctx.scopes','context:read',true);
  -- It can only find files. Words, phrases, exclusions, tags and paths work for records that can only be found.
  SELECT string_agg(c.q,', ') INTO q FROM (VALUES ('bank codes',true),('codes',true),('"bank codes"',true),('money',true),
    ('family',true),('codes -missing',true),('codes -bank',false),('plain',false),('"codes bank"',false),('ordinary',false)) c(q,wanted)
    WHERE wanted IS DISTINCT FROM EXISTS (SELECT FROM pg_temp.hits(c.q) WHERE id=safe);
  IF q IS NOT NULL THEN RAISE EXCEPTION 'wrong matches by title for: %',q; END IF;
  IF EXISTS (SELECT FROM pg_temp.hits('bank') WHERE can_read IS DISTINCT FROM (id=note))
     OR EXISTS (SELECT FROM context.search('bank codes') WHERE id=safe AND snippet IS NOT NULL)
     OR NOT EXISTS (SELECT FROM context.search('garden') WHERE id=note AND snippet LIKE E'%\x02garden\x03%')
     OR EXISTS (SELECT FROM pg_temp.hits('plain')) THEN
    RAISE EXCEPTION 'wrong rights or snippets of the hits';
  END IF;

  -- The same questions, before and after the hidden texts get the word. A person sees the difference, the assistant none.
  SELECT jsonb_object_agg(x,pg_temp.answer(x)) INTO before FROM unnest(queries) x;
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  PERFORM pg_temp.save(safe,p_body=>'zebra bank garden codes '||repeat('zebra ',2000)),
          pg_temp.save(scan,p_body=>'zebra bank garden');
  RESET ROLE;
  UPDATE context.record_pages SET body='zebra bank garden' WHERE record_id=scan;
  UPDATE context.records SET updated_at=now() WHERE space='list_owner';
  SET LOCAL ROLE myctx_request;
  -- PostgreSQL cannot read the text of the sensitive one.
  IF ARRAY(SELECT id FROM pg_temp.hits('zebra') WHERE id IN (safe,scan) AND can_read) IS DISTINCT FROM ARRAY[scan]
     OR NOT EXISTS (SELECT FROM pg_temp.hits('zebra garden') WHERE id=scan AND page=1) THEN
    RAISE EXCEPTION 'a person cannot search their own text';
  END IF;
  PERFORM set_config('myctx.agent_id',agent,true);
  PERFORM set_config('myctx.scopes','context:read',true);
  SELECT jsonb_object_agg(x,pg_temp.answer(x)) INTO after FROM unnest(queries) x;
  SELECT string_agg(x,', ') INTO q FROM unnest(queries) x WHERE before->x IS DISTINCT FROM after->x;
  IF q IS NOT NULL THEN RAISE EXCEPTION 'the answer tells about a hidden text for: %',q; END IF;
  PERFORM set_config('myctx.agent_id','',true);
  PERFORM set_config('myctx.user_id',context.resolve_user_id('list_other')::text,true);
  IF pg_temp.answer('bank')<>'[]' THEN RAISE EXCEPTION 'search crossed account boundary'; END IF;
END;
$$;
RESET ROLE;

-- The list of words for typing errors has no word of a sensitive text, and gets them back.
DO $$
DECLARE
  doc uuid;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.user_id',context.resolve_user_id('list_owner')::text,true);
  PERFORM set_config('myctx.scopes','console:full',true);
  doc := context.add_record('document','list_owner','Shed','The rhododendron needs water');
  PERFORM context.add_record('document','list_owner','Pond','A wheelbarrow');
  IF NOT EXISTS (SELECT FROM pg_temp.hits('rhododendrom') WHERE id=doc) THEN RAISE EXCEPTION 'no typing error found'; END IF;
  PERFORM pg_temp.sensitive(doc);
  RESET ROLE;
  IF EXISTS (SELECT FROM context.search_vocab WHERE word LIKE 'rhodod%') THEN RAISE EXCEPTION 'words of a sensitive record are left'; END IF;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.save(doc,p_body=>'The rhododendron needs much water');
  RESET ROLE;
  IF EXISTS (SELECT FROM context.search_vocab WHERE word LIKE 'rhodod%') THEN RAISE EXCEPTION 'a sensitive text added words'; END IF;
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.sensitive(doc,false);
  IF NOT EXISTS (SELECT FROM pg_temp.hits('rhododendrom') WHERE id=doc) OR NOT EXISTS (SELECT FROM pg_temp.hits('wheelbarow')) THEN
    RAISE EXCEPTION 'an ordinary record is not found with a typing error again';
  END IF;
  IF has_function_privilege('context.rebuild_vocabulary()','EXECUTE') OR has_table_privilege('context.search_vocab','SELECT') THEN
    RAISE EXCEPTION 'the words of all people are open';
  END IF;
END;
$$;
ROLLBACK;
