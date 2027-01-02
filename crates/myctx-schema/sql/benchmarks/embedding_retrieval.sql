-- Run as postgres on an empty migrated scratch DB with native pgvector.
-- Synthetic cosine distances measure retrieval fidelity, not relevance.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL myctx.caller = 'background';
SELECT format('GRANT TEMPORARY ON DATABASE %I TO myctx_request', current_database()) \gexec
SET LOCAL jit=off;
SET LOCAL max_parallel_maintenance_workers=0;
SET LOCAL maintenance_work_mem='192MB';
INSERT INTO context.users(username) VALUES ('retrieval_owner');
SELECT set_config('myctx.user_id',context.resolve_user_id('retrieval_owner')::text,true);
SET LOCAL ROLE myctx_request;
SET LOCAL myctx.scopes='console:full';
SELECT count(context.add_record('document','retrieval_owner','Note '||n,'abcdefgh')) FROM generate_series(1,2048) n;
SET LOCAL myctx.scopes='context:read';
SELECT id AS agent FROM context.observe_agent(
  '{"client_id":"bench","issuer":"https://example.test","subject":"user"}',
  extract(epoch FROM now())::bigint+600) \gset
SET LOCAL myctx.scopes='console:full';
SELECT context.set_agent_access(:'agent',0,true,'read',
    ARRAY(SELECT id FROM context.records ORDER BY title LIMIT 24),'{}');
RESET ROLE;
INSERT INTO context.embedding_users(user_id,include_files)
  VALUES (context.resolve_user_id('retrieval_owner'),false);
SELECT setseed(0.314);
INSERT INTO context.record_chunks(version_id,record_id,model,extractor,page_no,chunk_no,start_char,end_char,embedding)
SELECT version_id,record_id,'compatible/v1/1024/benchmark',0,0,n,n,n+1,
       ARRAY(SELECT (random()+k*0)::real FROM generate_series(1,1024))
FROM (SELECT id AS version_id,record_id,n,row_number() OVER (ORDER BY title,n) k
      FROM context.record_versions CROSS JOIN generate_series(0,7) n) inputs;
CREATE TEMP TABLE queries AS SELECT q,
   ARRAY(SELECT (random()+q*0)::real FROM generate_series(1,1024))::vector(1024) v
   FROM generate_series(1,8) q;
GRANT SELECT ON queries TO myctx_request;
\timing on
CREATE INDEX retrieval_hnsw ON context.record_chunks
    USING hnsw ((embedding::vector(1024)) vector_cosine_ops)
    WHERE model='compatible/v1/1024/benchmark';
\timing off
SELECT pg_size_pretty(pg_relation_size('context.retrieval_hnsw')) AS index_size;
ANALYZE context.records;
ANALYZE context.record_chunks;
ANALYZE queries;
SET LOCAL ROLE myctx_request;
SET LOCAL myctx.scopes='context:read';
SET LOCAL myctx.keyword_search='on';
SET LOCAL myctx.embedding_search='{"tags":[],"archived":"exclude"}';
SET LOCAL hnsw.ef_search=100;
CREATE TEMP VIEW exhaustive AS
SELECT q.q,r.* FROM queries q CROSS JOIN LATERAL (
    SELECT record_id,min(embedding <=> q.v) distance
    FROM context.record_chunks WHERE model='compatible/v1/1024/benchmark'
    GROUP BY record_id HAVING min(embedding <=> q.v)<=0.5
    ORDER BY distance,record_id LIMIT 10
) r;
CREATE TEMP VIEW indexed AS
SELECT q.q,r.* FROM queries q CROSS JOIN LATERAL (
    SELECT record_id,min(distance) distance FROM (
        SELECT record_id,embedding::vector(1024) <=> q.v distance
        FROM context.record_chunks WHERE model='compatible/v1/1024/benchmark'
        ORDER BY embedding::vector(1024) <=> q.v LIMIT 100
    ) hits WHERE distance<=0.5
    GROUP BY record_id ORDER BY min(distance),record_id LIMIT 10
) r;
CREATE TEMP TABLE expected AS SELECT * FROM exhaustive WITH NO DATA;
CREATE TEMP TABLE actual AS SELECT * FROM indexed WITH NO DATA;
CREATE TEMP VIEW fidelity AS
SELECT (SELECT count(*) FROM expected) AS exact_hits,count(*) AS returned,
       count(e.record_id) AS matched,
       round(count(e.record_id)::numeric/(SELECT count(*) FROM expected),3) AS recall,
       count(*) FILTER (WHERE a.record_id NOT IN (SELECT id FROM context.records)) AS unauthorized
FROM actual a LEFT JOIN expected e USING (q,record_id);
SELECT count(*) AS visible_records FROM context.records;
TRUNCATE expected,actual;
SET LOCAL hnsw.iterative_scan=off;
EXPLAIN (COSTS OFF) SELECT * FROM indexed;
\timing on
INSERT INTO expected SELECT * FROM exhaustive;
INSERT INTO actual SELECT * FROM indexed;
\timing off
TABLE fidelity;
TRUNCATE actual;
SET LOCAL hnsw.iterative_scan=strict_order;
\timing on
INSERT INTO actual SELECT * FROM indexed;
\timing off
TABLE fidelity;
SELECT set_config('myctx.agent_id',:'agent',true);
SELECT count(*) AS visible_records FROM context.records;
TRUNCATE expected,actual;
SET LOCAL hnsw.iterative_scan=off;
EXPLAIN (COSTS OFF) SELECT * FROM indexed;
\timing on
INSERT INTO expected SELECT * FROM exhaustive;
INSERT INTO actual SELECT * FROM indexed;
\timing off
TABLE fidelity;
TRUNCATE actual;
SET LOCAL hnsw.iterative_scan=strict_order;
\timing on
INSERT INTO actual SELECT * FROM indexed;
\timing off
TABLE fidelity;
ROLLBACK;
