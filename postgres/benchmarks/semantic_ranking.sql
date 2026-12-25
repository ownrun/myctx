-- Run from the repository root as postgres on an empty disposable migrated
-- database with native pgvector. Use the same fixture on each revision.
-- psql -X -f postgres/benchmarks/semantic_ranking.sql
-- To isolate a query change, supply the other revision's SQL with
-- -v rank_sql="$(git show REV:server/myctx-store/src/embeddings/rank.sql)".
\set ON_ERROR_STOP on
\if :{?rank_sql}
\else
\set rank_sql `cat server/myctx-store/src/embeddings/rank.sql`
\endif
BEGIN;
SET LOCAL myctx.caller = 'background';
SELECT format('GRANT TEMPORARY ON DATABASE %I TO myctx_user, myctx_vault', current_database()) \gexec
SET LOCAL jit=off;
SET LOCAL work_mem='4MB';
SET LOCAL plan_cache_mode=force_generic_plan;
INSERT INTO context.users(username) VALUES ('rank_bench') RETURNING id AS owner \gset
INSERT INTO context.embedding_users(user_id,include_files) VALUES (:'owner',true);
SET LOCAL myctx.user_id=:'owner';
SET LOCAL ROLE myctx_vault;
SET LOCAL myctx.scopes='console:full';
PREPARE bench_rank(real[],text,integer,integer,integer) AS :rank_sql;

-- Keep document text out of line, with eight body vectors per document and
-- sixteen passage vectors per attachment. Only one of each source's vectors
-- matches. The other vectors point in the opposite direction.
INSERT INTO context.documents(space,title,body)
SELECT 'rank_bench','Project '||n,
       (SELECT string_agg(left(md5(k::text),14),' ') FROM generate_series(1,450) k)
FROM generate_series(1,4096) n;
INSERT INTO vault.files(document_id,filename,mime_type,data)
SELECT id,'review.txt','text/plain','abcdefgh' FROM context.documents ORDER BY id LIMIT 2048;
RESET ROLE;
CREATE FUNCTION pg_temp.query_vector(sign integer) RETURNS real[] LANGUAGE sql IMMUTABLE AS $$
    SELECT ARRAY(SELECT sign*sin(i) FROM generate_series(1,768) i)::real[]
$$;
INSERT INTO context.document_embeddings(document_id,model,chunk_no,start_char,end_char,embedding)
SELECT id,'compatible/v1/768/fixture',n,n,n+1,
       CASE WHEN n=0 THEN pg_temp.query_vector(1) ELSE pg_temp.query_vector(-1) END
FROM context.documents CROSS JOIN generate_series(0,7) n;
INSERT INTO context.target_embeddings
    (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
SELECT document_id,'compatible/v1/768/fixture',id,filename,1,1,n,n,n+1,
       CASE WHEN n=15 THEN pg_temp.query_vector(1) ELSE pg_temp.query_vector(-1) END
FROM vault.files CROSS JOIN generate_series(0,15) n;
ANALYZE context.documents,context.document_members,context.document_embeddings,
    context.target_embeddings,vault.files;

SET LOCAL ROLE myctx_vault;
SET LOCAL myctx.scopes='context:read,vault:read';
-- Match the batch parent policy selected by embeddings/scope.sql.
SET LOCAL myctx.keyword_search='on';
SET LOCAL myctx.embedding_search='{"model":"compatible/v1/768/fixture","tags":[],"extractors":[0,1,2],"protected":true,"archived":false}';
CREATE TEMP TABLE samples(ms double precision, temp_blocks bigint);
DO $$
DECLARE
    plan jsonb;
BEGIN
    FOR i IN 0..6 LOOP
        EXECUTE 'EXPLAIN (ANALYZE, TIMING OFF, BUFFERS, FORMAT JSON)
                 EXECUTE bench_rank(pg_temp.query_vector(1),''compatible/v1/768/fixture'',100,1,2)'
            INTO plan;
        IF (plan->0->'Plan'->>'Actual Rows')::numeric IS DISTINCT FROM 100 THEN
            RAISE EXCEPTION 'Expected a full page of semantic results';
        END IF;
        IF i>0 THEN
            INSERT INTO samples VALUES ((plan->0->>'Execution Time')::double precision,
                (plan->0->'Plan'->>'Temp Written Blocks')::numeric);
        END IF;
    END LOOP;
END;
$$;
SELECT round(percentile_cont(0.5) WITHIN GROUP (ORDER BY ms)::numeric,2) AS median_ms,
       max(temp_blocks) AS max_temp_blocks_written FROM samples;
DEALLOCATE bench_rank;
ROLLBACK;
