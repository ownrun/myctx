-- One set of fictional documents of any size. Skew comes from n, so a larger
-- library adds more of the same. Documents up to 400 hold the fixed targets.
CREATE TEMP TABLE docs ON COMMIT DROP AS
SELECT n,lpad(to_hex(n),32,'0')::uuid AS id,n%3=0 AS theirs,n%4=1 AS circle,n%8 IN (1,3) AS direct,
       CASE n%8 WHEN 1 THEN 'repo changes for review' WHEN 2 THEN 'repo changes'
                WHEN 4 THEN 'review notes' ELSE 'meeting notes' END AS terms,
       CASE WHEN n%40=7 THEN 30 WHEN n%10=3 THEN 8 WHEN n%4=2 THEN 3 ELSE 1 END AS chunks,
       CASE WHEN n%3=0 THEN 0 WHEN n%200=1 THEN 280 WHEN n%50=1 THEN 56
            WHEN n%10=1 THEN 10 WHEN n%4=1 THEN 1 ELSE 0 END AS files
FROM generate_series(1,current_setting('bench.docs')::int) n;
GRANT SELECT ON docs TO myctx_user;

INSERT INTO vault.blobs(sha256,size_bytes,data) VALUES (encode(sha256('sample'),'hex'),6,'sample');
SET LOCAL ROLE myctx_user;
INSERT INTO context.circles(name,auto_co_own) VALUES ('expedition',false);
INSERT INTO context.circle_members(circle,user_id,role)
VALUES ('expedition',current_setting('bench.reader')::uuid,'read');
INSERT INTO context.documents(id,space,title,body,tags)
SELECT id,CASE WHEN circle THEN 'expedition' ELSE context.acting_user() END,'Field journal '||n,
       terms||' '||repeat('project notes on the next survey. ',chunks*42-20),ARRAY['survey','group'||n%9]
FROM docs WHERE NOT theirs;
INSERT INTO context.document_members(document_id,user_id,role)
SELECT id,current_setting('bench.reader')::uuid,'read' FROM docs WHERE direct AND NOT theirs;
INSERT INTO vault.files(id,document_id,filename,mime_type,checksum)
SELECT md5(n||':'||j)::uuid,id,'survey-'||n||'-'||j||'.pdf','application/pdf',encode(sha256('sample'),'hex')
FROM docs CROSS JOIN LATERAL generate_series(1,files) j;
SELECT set_config('myctx.user_id',current_setting('bench.other'),true);
INSERT INTO context.documents(id,space,title,body)
SELECT id,context.acting_user(),'Archive journal '||n,terms||' '||repeat('project notes. ',chunks*90-40)
FROM docs WHERE theirs;
RESET ROLE;

-- Three files of each file-heavy document have extracted text.
CREATE TEMP TABLE pages ON COMMIT DROP AS
SELECT d.n,d.id,f.id AS file_id,f.filename,f.checksum,j,
       CASE WHEN j>1 THEN 10 WHEN files=280 THEN 375 ELSE 35 END AS chunks
FROM docs d CROSS JOIN generate_series(1,3) j JOIN vault.files f ON f.id=md5(n||':'||j)::uuid
WHERE files>=56;
INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
SELECT file_id,checksum,current_setting('bench.extractor')::int,1,
       CASE WHEN n<=400 THEN 'Expedition log. ' ELSE '' END
       ||repeat('Field notes for the winter survey. ',chunks*41)
       ||CASE WHEN n=1 AND j=1 THEN 'moonquartz' ELSE '' END
FROM pages;

-- Unit vectors. Most queries point along the first axis. The second axis
-- matches hundreds of passages of document 1 alone.
CREATE FUNCTION pg_temp.embedding(x numeric,y numeric DEFAULT 0) RETURNS real[] LANGUAGE sql IMMUTABLE AS $$
    SELECT ARRAY[x,y,sqrt(1-x*x-y*y)]::real[]||array_fill(0::real,ARRAY[1021])
$$;
-- The best scores belong to someone else's documents.
INSERT INTO context.document_embeddings(document_id,model,chunk_no,start_char,end_char,embedding)
SELECT id,current_setting('bench.model'),k,k*1440,k*1440+800,
       pg_temp.embedding(CASE WHEN k>0 THEN -0.1 WHEN theirs THEN 0.99
                              WHEN n<=60 THEN 0.94-n*0.005 WHEN n%17=0 THEN 0.51 ELSE 0.49 END)
FROM docs CROSS JOIN LATERAL generate_series(0,chunks-1) k;
INSERT INTO context.target_embeddings
    (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
SELECT document_id,current_setting('bench.model'),id,filename,0,0,0,0,length(filename),pg_temp.embedding(0.05)
FROM vault.files
UNION ALL
SELECT id,current_setting('bench.model'),file_id,filename,1,current_setting('bench.extractor')::int,
       k,k*1440,k*1440+800,
       pg_temp.embedding(CASE WHEN k=0 THEN 0.61 ELSE 0.1 END,CASE WHEN n=1 THEN 0.74 ELSE 0 END)
FROM pages CROSS JOIN LATERAL generate_series(0,chunks-1) k;
INSERT INTO context.embedding_circles(circle,include_files) VALUES ('expedition',true);

-- One document in five has a secret and one in ten a protected file. No agent may match its text.
INSERT INTO vault.secrets(document_id,data)
SELECT id,jsonb_build_object(CASE WHEN n%2=0 THEN 'door_code' ELSE 'pin' END,'v1:0123456789abcdef:c2FtcGxl')
FROM docs WHERE NOT theirs AND n%5=0;
INSERT INTO vault.files(id,document_id,filename,mime_type,checksum,is_secret)
SELECT md5('safe'||n)::uuid,id,'safe-'||n||'.txt','text/plain',encode(sha256('sample'),'hex'),true FROM docs WHERE NOT theirs AND n%10=2;
INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
SELECT f.id,f.checksum,current_setting('bench.extractor')::int,1,'Boarding pass. '||repeat('Travel notes. ',100)
FROM docs d JOIN vault.files f ON f.id=md5('safe'||n)::uuid;
