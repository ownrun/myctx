-- Attachment pages match by words. Quoted phrases match as written.
BEGIN;
\ir helpers/search_targets.sql
SELECT context.search_set_languages('{}');
INSERT INTO context.users(username) VALUES ('words_owner');
CREATE TEMP TABLE expected(q text, wanted boolean);
INSERT INTO expected VALUES
  ('rental agreement',true),('agreement rental',true),('rental agreements',true),
  ('cafe',true),('ZURICH',true),('total amount',true),('DEMO-1042',true),('1042',true),
  ('"rental agreement"',true),('"agreement rental"',false),('"rental agreements"',false),
  ('invoice',true),('due "total amount"',true),('due "amount total"',false),
  ('rental missing',false),('greemen',false),('rental -annual',false),('rental OR missing',false);
DO $$
DECLARE
  uid uuid := context.resolve_user_id('words_owner');
  pdf uuid;
  wrong text;
BEGIN
  PERFORM set_config('myctx.user_id',uid::text,true);
  PERFORM set_config('myctx.actor','embedding-worker',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  SET LOCAL ROLE myctx_vault;
  INSERT INTO context.documents(space,title) VALUES ('words_owner','Holder');
  INSERT INTO vault.files(document_id,filename,mime_type,data)
    SELECT id,'scan.pdf','application/pdf','sample' FROM context.documents WHERE title='Holder' RETURNING id INTO pdf;
  INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
    SELECT id,checksum,1,1,E'Annual rental\nagreement for the Café in Zürich. Total  amount due. Policy DEMO-1042. Invoices'
    FROM vault.files WHERE id=pdf;
  IF EXISTS (SELECT FROM pg_temp.search_targets('invoice',true,1)) THEN
    RAISE EXCEPTION 'page matched a stem without a language';
  END IF;
  RESET ROLE;

  -- Changing languages updates pages without discarding their embeddings.
  INSERT INTO context.target_embeddings
    (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
    SELECT document_id,'sample',id,filename,1,1,0,0,6,array_fill(0.5::real,ARRAY[1024]) FROM vault.files WHERE id=pdf;
  PERFORM context.search_set_languages(ARRAY['english']::regconfig[]);
  IF NOT EXISTS (SELECT FROM context.target_embeddings WHERE file_id=pdf AND page_no=1) THEN
    RAISE EXCEPTION 'a language change discarded page embeddings';
  END IF;
  GRANT SELECT ON pg_temp.expected TO myctx_vault;
  SET LOCAL ROLE myctx_vault;
  SELECT string_agg(q,', ') INTO wrong FROM pg_temp.expected
    WHERE wanted IS DISTINCT FROM EXISTS (SELECT FROM pg_temp.search_targets(q,true,1) WHERE file_id=pdf);
  IF wrong IS NOT NULL THEN RAISE EXCEPTION 'wrong page matches for: %',wrong; END IF;

  -- The excerpt keeps the original spelling and starts near the match,
  -- even after text that grows when its accents are removed. It prefers
  -- the words together over an earlier single word.
  IF context.page_excerpt(repeat('Straße ',500)||'the Café here'||repeat(' tail',300),'cafe') NOT LIKE '%the Café here%'
     OR context.page_excerpt('total '||repeat('filler ',100)||'total amount','total amount') NOT LIKE '%total amount'
     OR context.page_excerpt(repeat('the words before it ',50)||'agreements end','the agreement') NOT LIKE '%agreements end' THEN
    RAISE EXCEPTION 'excerpt missed the match';
  END IF;
  -- A match near the start must not read the rest of a long page.
  -- A match further down is still found. Whole words come first.
  IF context.page_excerpt('repo here '||repeat('filler ',5000)||'repo review','repo review') NOT LIKE 'repo here%'
     OR context.page_excerpt(repeat('filler ',5000)||'repo review','repo review') NOT LIKE '%repo review'
     OR context.page_excerpt('report '||repeat('filler ',100)||'the repo','repo') NOT LIKE '%the repo'
     OR context.page_excerpt(repeat('x',19990)||' the repo goes on','repo') NOT LIKE '%the repo goes on'
     OR context.page_excerpt(NULL,'repo') IS NOT NULL THEN
    RAISE EXCEPTION 'excerpt chose the wrong place in a long page';
  END IF;
  RESET ROLE;

  -- New text makes the old embedding wrong.
  UPDATE vault.file_pages SET body='replacement' WHERE file_id=pdf;
  IF EXISTS (SELECT FROM context.target_embeddings WHERE file_id=pdf AND page_no=1) THEN
    RAISE EXCEPTION 'changed page kept its old embedding';
  END IF;

  -- A page can hold more distinct words than one vector. Keep its start.
  IF NOT context.page_vector('needle '||(SELECT string_agg(md5(n::text),' ') FROM generate_series(1,60000) n))
         @@ context.page_query('needle') THEN
    RAISE EXCEPTION 'oversized page lost its start';
  END IF;
END;
$$;
ROLLBACK;
