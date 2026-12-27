-- Attachment pages match by words. Quoted phrases match as written.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/files.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/search_targets.sql
SELECT context.search_set_languages('{}');
INSERT INTO context.users (username) VALUES ('words_owner');
CREATE TEMP TABLE expected (q text, wanted boolean);
INSERT INTO expected VALUES
  ('rental agreement', true), ('agreement rental', true), ('rental agreements', true),
  ('cafe', true), ('ZURICH', true), ('total amount', true), ('DEMO-1042', true), ('1042', true),
  ('"rental agreement"', true), ('"agreement rental"', false), ('"rental agreements"', false),
  ('invoice', true), ('due "total amount"', true), ('due "amount total"', false),
  ('rental missing', false), ('greemen', false), ('rental -annual', false), ('rental OR missing', false);
DO $$
DECLARE
  uid uuid := context.resolve_user_id('words_owner');
  pdf uuid;
  wrong text;
BEGIN
  PERFORM set_config('myctx.user_id',uid::text,true);
  PERFORM set_config('myctx.actor','embedding-worker',true);
  PERFORM set_config('myctx.scopes','console:full',true);
  SET LOCAL ROLE myctx_user;
  PERFORM context.add_record('document', 'words_owner', 'Holder');
  SELECT pg_temp.file(id, 'scan.pdf', 'application/pdf', pg_temp.blob('sample')) INTO pdf
    FROM context.records WHERE title='Holder';
  INSERT INTO context.record_pages(version_id,checksum,extractor,page_no,body)
    SELECT id,checksum,1,1,E'Annual rental\nagreement for the Café in Zürich. Total  amount due. Policy DEMO-1042. Invoices'
    FROM pg_temp.files WHERE id=pdf;
  IF EXISTS (SELECT FROM pg_temp.search_targets('invoice',true,1)) THEN
    RAISE EXCEPTION 'page matched a stem without a language';
  END IF;
  RESET ROLE;

  -- Changing languages updates pages without discarding their embeddings.
  INSERT INTO context.target_embeddings
    (record_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
    SELECT record_id,'sample',id,filename,1,1,0,0,6,array_fill(0.5::real,ARRAY[1024]) FROM pg_temp.files WHERE id=pdf;
  PERFORM context.search_set_languages(ARRAY['english']::regconfig[]);
  IF NOT EXISTS (SELECT FROM context.target_embeddings WHERE file_id=pdf AND page_no=1) THEN
    RAISE EXCEPTION 'a language change discarded page embeddings';
  END IF;
  GRANT SELECT ON pg_temp.expected TO myctx_user;
  SET LOCAL ROLE myctx_user;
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
  IF context.page_excerpt('report '||repeat('filler ',100)||'the repo','repo') NOT LIKE '%the repo'
     OR context.page_excerpt(NULL,'repo') IS NOT NULL THEN
    RAISE EXCEPTION 'excerpt preferred part of a word';
  END IF;
  RESET ROLE;

  -- Long pages keep the words of each part. The excerpt shows the best
  -- part, wherever it is.
  CREATE TEMP TABLE long_page(n serial, q text, body text, wanted text) ON COMMIT DROP;
  INSERT INTO long_page(q,body,wanted) VALUES
    ('repo review','repo '||repeat('filler ',4000)||'one repo review here '||repeat('filler ',4000),'%one repo review here%'),
    ('repo review','repo '||repeat('filler ',4000)||'review of the repo '||repeat('filler ',4000),'%review of the repo%'),
    ('repo',repeat('report ',4000)||'the repo is here','%the repo is here'),
    ('repo review',repeat('word ',1598)||'the repo review goes on '||repeat('filler ',2000),'%the repo review goes on%'),
    ('repo review',repeat('word ',1638)||'the repo review goes on '||repeat('filler ',2000),'%the repo review goes on%'),
    ('cafe',repeat('Straße ',5000)||'the Café here'||repeat(' tail',3000),'%the Café here%'),
    ('of the',repeat('filler ',4000)||'of the end','%of the end'),
    -- The words together win over a part that has both words apart.
    ('repo review','repo then review '||repeat('filler ',4000)||'one repo review here','%one repo review here'),
    -- No part has both words, so the first one with either is shown.
    ('repo review',repeat('filler ',4000)||'a repo here '||repeat('filler ',4000)||'review','%a repo here%'),
    ('repo review',repeat('filler ',4000)||'report '||repeat('filler ',100)||'a repo here','%a repo here'),
    ('repo',repeat('filler ',30000)||'the repo is here','%the repo is here'),
    -- A match at the start of a part keeps the words before it.
    ('repo review',repeat('word ',1598)||'lead up to the repo '||repeat('filler ',100)||'review '||repeat('filler ',2000),'%lead up to the repo%');
  INSERT INTO context.record_pages(version_id,checksum,extractor,page_no,body)
    SELECT f.id,f.checksum,1,10+l.n,l.body FROM pg_temp.files f CROSS JOIN long_page l WHERE f.id=pdf;
  SELECT string_agg(l.n||': '||context.page_excerpt(p.body,l.q,p.sections),E'\n') INTO wrong
    FROM context.record_pages p JOIN long_page l ON p.page_no=10+l.n
    WHERE p.version_id=pdf AND context.page_excerpt(p.body,l.q,p.sections) NOT LIKE l.wanted;
  IF wrong IS NOT NULL THEN RAISE EXCEPTION 'long page excerpts missed: %',wrong; END IF;

  -- Only the chosen part is read. A match planted elsewhere stays unseen.
  IF (SELECT context.page_excerpt('repo review '||substr(body,13),'repo review',sections)
      FROM context.record_pages WHERE version_id=pdf AND page_no=11) NOT LIKE '%one repo review here%' THEN
    RAISE EXCEPTION 'excerpt read more than the matching part';
  END IF;
  -- Short pages need no parts. New languages reach the parts too.
  IF EXISTS (SELECT FROM context.record_pages WHERE (length(body)>8200)<>(sections IS NOT NULL)) THEN
    RAISE EXCEPTION 'wrong pages have sections';
  END IF;
  PERFORM context.search_set_languages('{}');
  IF EXISTS (SELECT FROM context.record_pages WHERE sections[1]<>context.page_vector(left(body,8200))) THEN
    RAISE EXCEPTION 'a language change left old sections';
  END IF;
  PERFORM context.search_set_languages(ARRAY['english']::regconfig[]);

  -- New text replaces the parts.
  UPDATE context.record_pages SET body=repeat('filler ',4000)||'fresh words' WHERE version_id=pdf AND page_no=11;
  IF (SELECT context.page_excerpt(body,'fresh words',sections) FROM context.record_pages
      WHERE version_id=pdf AND page_no=11) NOT LIKE '%fresh words' THEN
    RAISE EXCEPTION 'changed page kept its old sections';
  END IF;

  -- New text makes the old embedding wrong.
  UPDATE context.record_pages SET body='replacement' WHERE version_id=pdf;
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
