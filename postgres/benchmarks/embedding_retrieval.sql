-- Run as postgres on an empty migrated scratch DB with native pgvector.
-- Synthetic cosine distances measure retrieval fidelity, not relevance.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL myctx.caller = 'background';
SELECT format('GRANT TEMPORARY ON DATABASE %I TO myctx_user, myctx_vault', current_database()) \gexec
SET LOCAL jit=off;
SET LOCAL max_parallel_maintenance_workers=0;
SET LOCAL maintenance_work_mem='192MB';
INSERT INTO context.users(username) VALUES ('retrieval_owner');
SELECT set_config('myctx.user_id',context.resolve_user_id('retrieval_owner')::text,true);
SET LOCAL ROLE myctx_vault;
SET LOCAL myctx.scopes='console:full';
INSERT INTO context.documents(space,title,body)
SELECT 'retrieval_owner','Note '||n,'abcdefgh' FROM generate_series(1,2048) n;
SET LOCAL myctx.scopes='context:read';
SELECT id AS agent FROM context.observe_agent(
  '{"client_id":"bench","issuer":"https://example.test","subject":"user"}',
  extract(epoch FROM now())::bigint+600) \gset
SET LOCAL myctx.scopes='console:full';
SELECT vault.set_agent_access(:'agent',0,true,false,
    ARRAY(SELECT id FROM context.documents ORDER BY title LIMIT 24),'{}');
RESET ROLE;
INSERT INTO context.embedding_users(user_id,include_files)
  VALUES (context.resolve_user_id('retrieval_owner'),false);
SELECT setseed(0.314);
INSERT INTO context.document_embeddings(document_id,model,chunk_no,start_char,end_char,embedding)
SELECT id,'compatible/v1/1024/benchmark',n,n,n+1,
       ARRAY(SELECT (random()+k*0)::real FROM generate_series(1,1024))
FROM (SELECT id,n,row_number() OVER (ORDER BY title,n) k
      FROM context.documents CROSS JOIN generate_series(0,7) n) inputs;
CREATE TEMP TABLE queries AS SELECT q,
   ARRAY(SELECT (random()+q*0)::real FROM generate_series(1,1024))::vector(1024) v
   FROM generate_series(1,8) q;
GRANT SELECT ON queries TO myctx_user;
\timing on
CREATE INDEX retrieval_hnsw ON context.document_embeddings
    USING hnsw ((embedding::vector(1024)) vector_cosine_ops)
    WHERE model='compatible/v1/1024/benchmark';
\timing off
SELECT pg_size_pretty(pg_relation_size('context.retrieval_hnsw')) AS index_size;
ANALYZE context.documents;
ANALYZE context.document_embeddings;
ANALYZE queries;
SET LOCAL ROLE myctx_user;
SET LOCAL myctx.scopes='context:read';
SET LOCAL myctx.embedding_search='{"model":"compatible/v1/1024/benchmark","tags":[],"archived":false}';
SET LOCAL hnsw.ef_search=100;
CREATE TEMP VIEW exhaustive AS
SELECT q.q,r.* FROM queries q CROSS JOIN LATERAL (
    SELECT document_id,min(embedding <=> q.v) distance
    FROM context.document_embeddings WHERE model='compatible/v1/1024/benchmark'
    GROUP BY document_id HAVING min(embedding <=> q.v)<=0.5
    ORDER BY distance,document_id LIMIT 10
) r;
CREATE TEMP VIEW indexed AS
SELECT q.q,r.* FROM queries q CROSS JOIN LATERAL (
    SELECT document_id,min(distance) distance FROM (
        SELECT document_id,embedding::vector(1024) <=> q.v distance
        FROM context.document_embeddings WHERE model='compatible/v1/1024/benchmark'
        ORDER BY embedding::vector(1024) <=> q.v LIMIT 100
    ) hits WHERE distance<=0.5
    GROUP BY document_id ORDER BY min(distance),document_id LIMIT 10
) r;
CREATE TEMP TABLE expected AS SELECT * FROM exhaustive WITH NO DATA;
CREATE TEMP TABLE actual AS SELECT * FROM indexed WITH NO DATA;
CREATE TEMP VIEW fidelity AS
SELECT (SELECT count(*) FROM expected) AS exact_hits,count(*) AS returned,
       count(e.document_id) AS matched,
       round(count(e.document_id)::numeric/(SELECT count(*) FROM expected),3) AS recall,
       count(*) FILTER (WHERE a.document_id NOT IN (SELECT id FROM context.documents)) AS unauthorized
FROM actual a LEFT JOIN expected e USING (q,document_id);
SELECT count(*) AS visible_documents FROM context.documents;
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
SELECT count(*) AS visible_documents FROM context.documents;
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
