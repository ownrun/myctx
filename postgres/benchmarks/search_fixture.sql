-- Extend the previous size rather than reloading it. The same document and
-- file IDs give both revisions the same tie breaks. Keep keyword matches
-- sparse so losing the semantic branch changes the result count.
INSERT INTO context.documents(id,space,title,body)
SELECT lpad(to_hex(n),32,'0')::uuid,context.acting_user(),'Project '||n,
       CASE WHEN n<=64 AND n%4=0 THEN 'repo review ' ELSE '' END || repeat('engineering notes ',16)
FROM generate_series(current_setting('bench.first')::int,current_setting('bench.last')::int) n;

INSERT INTO vault.files(id,document_id,filename,mime_type,data)
SELECT md5('file'||n)::uuid,lpad(to_hex(n),32,'0')::uuid,'notes.pdf','application/pdf','abcdefgh'
FROM generate_series(current_setting('bench.first')::int,current_setting('bench.last')::int) n;

RESET ROLE;
-- As in semantic_ranking.sql, only one chunk per source matches.
CREATE OR REPLACE FUNCTION pg_temp.embedding(sign integer) RETURNS real[]
LANGUAGE sql IMMUTABLE AS $$
    SELECT ARRAY(SELECT sign*sin(i) FROM generate_series(1,768) i)::real[]
$$;
INSERT INTO context.document_embeddings(document_id,model,chunk_no,start_char,end_char,embedding)
SELECT lpad(to_hex(n),32,'0')::uuid,current_setting('bench.model'),k,k,k+1,
       CASE WHEN k=0 THEN pg_temp.embedding(1) ELSE pg_temp.embedding(-1) END
FROM generate_series(current_setting('bench.first')::int,current_setting('bench.last')::int) n
CROSS JOIN generate_series(0,3) k;

INSERT INTO context.target_embeddings
    (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
SELECT lpad(to_hex(n),32,'0')::uuid,current_setting('bench.model'),md5('file'||n)::uuid,'notes.pdf',
       1,current_setting('bench.extractor')::int,k,k,k+1,
       CASE WHEN k=1 THEN pg_temp.embedding(1) ELSE pg_temp.embedding(-1) END
FROM generate_series(current_setting('bench.first')::int,current_setting('bench.last')::int) n
CROSS JOIN generate_series(0,1) k;

SELECT gin_clean_pending_list('context.idx_documents_search_tsv');
ANALYZE context.documents,context.document_members,context.title_terms,
    context.document_embeddings,context.target_embeddings,vault.files;
