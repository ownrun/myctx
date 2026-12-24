-- Unit vectors. The normal query points along axis one. A separate query
-- on axis two matches hundreds of passages of just one parent.
CREATE OR REPLACE FUNCTION pg_temp.embedding(score real,clustered boolean DEFAULT false)
RETURNS real[] LANGUAGE sql STABLE AS $$
    SELECT ARRAY[score,y,sqrt(1-score*score-y*y)::real]
           || array_fill(0::real,ARRAY[current_setting('bench.width')::int-3])
    FROM (SELECT CASE WHEN clustered THEN 0.74 ELSE 0 END::real AS y) q
$$;

-- The highest scores belong to another owner. Additional blocks add hits
-- above the cutoff but below the first block's top 40, preserving page mix.
INSERT INTO context.document_embeddings(document_id,model,chunk_no,start_char,end_char,embedding)
SELECT id,current_setting('bench.model'),k,k*1440,least(k*1440+1600,chars),
       pg_temp.embedding((CASE WHEN k>0 THEN -0.1 WHEN other_owner THEN 0.99
            WHEN n<=40 THEN 0.94-slot*0.005 WHEN slot<=40 THEN 0.73-slot*0.005
            WHEN slot%17=0 THEN 0.501
            ELSE 0.499 END)::real)
FROM batch CROSS JOIN LATERAL generate_series(0,chunks-1) k WHERE NOT archived;

INSERT INTO context.target_embeddings
    (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
SELECT b.id,current_setting('bench.model'),f.id,f.filename,0,0,0,0,length(f.filename),
       pg_temp.embedding(CASE WHEN b.slot>32 OR j>1 THEN 0.05
                              WHEN b.n<=32 THEN 0.85 ELSE 0.70 END::real)
FROM batch b CROSS JOIN LATERAL generate_series(1,b.files) j
JOIN vault.files f ON f.id=md5(b.n||':'||j)::uuid;

INSERT INTO context.target_embeddings
    (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
SELECT id,current_setting('bench.model'),file_id,filename,1,current_setting('bench.extractor')::int,
       k,k*1440,least(k*1440+1600,(chunks-1)*1440+800),
       pg_temp.embedding(CASE WHEN k=0 OR deep_hit THEN 0.61 ELSE 0.1 END::real,deep_hit)
FROM pages CROSS JOIN LATERAL generate_series(0,chunks-1) k;
