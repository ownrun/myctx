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
SELECT gin_clean_pending_list('context.idx_documents_search_tsv');
ANALYZE context.documents,context.document_members,context.title_terms,vault.files;
