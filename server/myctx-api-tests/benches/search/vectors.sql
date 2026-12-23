-- The query points along the first axis. Give each document a distinct
-- cosine score. Later chunks fall below the relevance cutoff.
CREATE OR REPLACE FUNCTION pg_temp.embedding(n integer,k integer) RETURNS real[]
LANGUAGE sql IMMUTABLE AS $$
    SELECT ARRAY[CASE WHEN k=0 THEN 1 ELSE -1 END,0.2+n/4096.0]::real[]
           || array_fill(0::real,ARRAY[766])
$$;

INSERT INTO context.document_embeddings(document_id,model,chunk_no,start_char,end_char,embedding)
SELECT lpad(to_hex(n),32,'0')::uuid,current_setting('bench.model'),k,k,k+1,
       pg_temp.embedding(n,k)
FROM generate_series(current_setting('bench.first')::int,current_setting('bench.last')::int) n
CROSS JOIN generate_series(0,n%4) k;

INSERT INTO context.target_embeddings
    (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
SELECT lpad(to_hex(n),32,'0')::uuid,current_setting('bench.model'),md5('file'||n)::uuid,'notes.pdf',
       1,current_setting('bench.extractor')::int,k,k,k+1,
       pg_temp.embedding(n,k)
FROM generate_series(current_setting('bench.first')::int,current_setting('bench.last')::int) n
CROSS JOIN generate_series(0,n%2) k;

ANALYZE context.document_embeddings,context.target_embeddings;
