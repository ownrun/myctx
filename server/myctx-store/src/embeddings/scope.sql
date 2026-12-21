-- Resolve the active profile during readiness. Ranking reuses the pinned
-- identity, even when another profile becomes active during inference.
WITH selected AS (
    SELECT name,coalesce(model,$1::text) AS model,coalesce(trusted_local,$7::boolean) AS trusted_local
    FROM context.active_embedding_model() WHERE $8::boolean
    UNION ALL
    SELECT '',$1,$7 WHERE NOT $8
)
SELECT name,model,trusted_local,
       'context.embedding_search_documents(boolean)'::regprocedure,
       -- Enable set-based parent RLS only in this search transaction.
       set_config('myctx.keyword_search','on',true) IS NOT NULL AND
       set_config('myctx.embedding_search',jsonb_build_object(
         'model',model,'space',$2::text,'tags',coalesce($3::text[],'{}'),
         'extractors',ARRAY[0,$4::integer,$5::integer],
         'archived',$6::boolean,'protected',trusted_local AND $9::boolean
       )::text,true) IS NOT NULL
FROM selected WHERE model IS NOT NULL
