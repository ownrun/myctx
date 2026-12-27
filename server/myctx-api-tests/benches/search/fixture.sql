-- One set of fictional documents and files of any size. Skew comes from n, so a larger
-- library adds more of the same. Documents up to 400 hold the fixed targets.
CREATE TEMP TABLE docs ON COMMIT DROP AS
SELECT n,null::uuid AS id,n%3=0 AS theirs,n%4=1 AS circle,n%8 IN (1,3) AS direct,
       CASE n%8 WHEN 1 THEN 'repo changes for review' WHEN 2 THEN 'repo changes'
                WHEN 4 THEN 'review notes' ELSE 'meeting notes' END AS terms,
       CASE WHEN n%40=7 THEN 30 WHEN n%10=3 THEN 8 WHEN n%4=2 THEN 3 ELSE 1 END AS chunks,
       CASE WHEN n%3=0 THEN 0 WHEN n%200=1 THEN 280 WHEN n%50=1 THEN 56
            WHEN n%10=1 THEN 10 WHEN n%4=1 THEN 1 ELSE 0 END AS files
FROM generate_series(1,current_setting('bench.docs')::int) n;
GRANT SELECT,UPDATE ON docs TO myctx_user;

INSERT INTO context.blobs(sha256,size_bytes,data) VALUES (encode(sha256('sample'),'hex'),6,'sample');
SET LOCAL ROLE myctx_user;
INSERT INTO context.circles(name,auto_co_own) VALUES ('expedition',false);
INSERT INTO context.circle_members(circle,user_id,role)
VALUES ('expedition',current_setting('bench.reader')::uuid,'read');
UPDATE docs SET id=context.add_record('document',CASE WHEN circle THEN 'expedition' ELSE context.acting_user() END,
       'Field journal '||n,terms||' '||repeat('project notes on the next survey. ',chunks*42-20),
       ARRAY['survey','group'||n%9])
WHERE NOT theirs;
SELECT count(context.add_record('file',CASE WHEN circle THEN 'expedition' ELSE context.acting_user() END,
       'survey-'||n||'-'||j||'.pdf',p_mime=>'application/pdf',p_checksum=>encode(sha256('sample'),'hex'),
       p_version=>md5(n||':'||j)::uuid,p_attach_to=>id))
FROM docs CROSS JOIN LATERAL generate_series(1,files) j;
INSERT INTO context.record_members(record_id,user_id,role)
SELECT r,current_setting('bench.reader')::uuid,'read'
FROM docs CROSS JOIN LATERAL (
    SELECT id UNION ALL SELECT to_id FROM context.record_links WHERE from_id=id AND relation='attachment') x(r)
WHERE direct AND NOT theirs;

-- One document in five has a sensitive document next to it, and one a sensitive file. Nobody opens their texts here.
SELECT count(context.add_record('document',context.acting_user(),'Door '||n,p_sensitive=>true,
       p_sealed=>'\x02'||decode(repeat('00',48),'hex')))
FROM docs WHERE NOT theirs AND n%5=0;
SELECT count(context.add_record('file',context.acting_user(),'safe-'||n||'.txt',p_sensitive=>true,
       p_sealed=>'\x02'||decode(repeat('00',48),'hex'),p_mime=>'text/plain',
       p_checksum=>encode(sha256('sample'),'hex'),p_version=>md5('safe'||n)::uuid))
FROM docs WHERE NOT theirs AND n%5=2;
SELECT set_config('myctx.user_id',current_setting('bench.other'),true);
UPDATE docs SET id=context.add_record('document',context.acting_user(),'Archive journal '||n,
       terms||' '||repeat('project notes. ',chunks*90-40))
WHERE theirs;
RESET ROLE;

-- Three files of each file-heavy document have extracted text.
CREATE TEMP TABLE pages ON COMMIT DROP AS
SELECT d.n,f.id AS version_id,f.record_id,j,
       CASE WHEN j>1 THEN 10 WHEN files=280 THEN 375 ELSE 35 END AS chunks
FROM docs d CROSS JOIN generate_series(1,3) j JOIN context.record_versions f ON f.id=md5(n||':'||j)::uuid
WHERE files>=56;
INSERT INTO context.record_pages(version_id,record_id,extractor,page_no,body)
SELECT version_id,record_id,current_setting('bench.extractor')::int,1,
       CASE WHEN n<=400 THEN 'Expedition log. ' ELSE '' END
       ||repeat('Field notes for the winter survey. ',chunks*41)
       ||CASE WHEN n=1 AND j=1 THEN 'moonquartz' ELSE '' END
FROM pages
UNION ALL
SELECT f.id,f.record_id,current_setting('bench.extractor')::int,1,'Boarding pass. '||repeat('Travel notes. ',100)
FROM docs d JOIN context.record_versions f ON f.id=md5('safe'||n)::uuid;

-- Unit vectors. Most queries point along the first axis. The second axis
-- matches hundreds of passages of the files of document 1 alone.
CREATE FUNCTION pg_temp.embedding(x numeric,y numeric DEFAULT 0) RETURNS real[] LANGUAGE sql IMMUTABLE AS $$
    SELECT ARRAY[x,y,sqrt(1-x*x-y*y)]::real[]||array_fill(0::real,ARRAY[1021])
$$;
-- The best scores belong to someone else's documents.
INSERT INTO context.record_chunks
    (version_id,record_id,model,extractor,page_no,chunk_no,start_char,end_char,embedding)
SELECT v.id,v.record_id,current_setting('bench.model'),0,0,k,k*1440,k*1440+800,
       pg_temp.embedding(CASE WHEN k>0 THEN -0.1 WHEN theirs THEN 0.99
                              WHEN n<=60 THEN 0.94-n*0.005 WHEN n%17=0 THEN 0.51 ELSE 0.49 END)
FROM docs JOIN context.record_versions v ON v.record_id=docs.id CROSS JOIN LATERAL generate_series(0,chunks-1) k
UNION ALL
SELECT id,record_id,current_setting('bench.model'),0,0,0,0,0,pg_temp.embedding(0.05)
FROM context.record_versions WHERE kind='file'
UNION ALL
SELECT version_id,record_id,current_setting('bench.model'),current_setting('bench.extractor')::int,1,
       k,k*1440,k*1440+800,
       pg_temp.embedding(CASE WHEN k=0 THEN 0.61 ELSE 0.1 END,CASE WHEN n=1 THEN 0.74 ELSE 0 END)
FROM pages CROSS JOIN LATERAL generate_series(0,chunks-1) k;
INSERT INTO context.embedding_circles(circle,include_files) VALUES ('expedition',true);
