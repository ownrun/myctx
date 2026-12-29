-- Resolve the active profile during readiness. Ranking reuses the pinned
-- identity, even when another profile becomes active during inference.
WITH selected AS (
    SELECT name,coalesce(model,$1::text) AS model,coalesce(trusted_local,$2::boolean) AS trusted_local
    FROM context.active_embedding_model() WHERE $3::boolean
    UNION ALL
    SELECT '',$1,$2 WHERE NOT $3
)
SELECT name,model,trusted_local,
       -- Check the access for all records at once, only in this search transaction.
       set_config('myctx.keyword_search','on',true) IS NOT NULL AND
       set_config('myctx.embedding_search',jsonb_build_object(
         'space',$4::text,'prefix',$5::text,'kind',$6::text,'tags',coalesce($7::text[],'{}'),
         'archived',$8::boolean
       )::text,true) IS NOT NULL
FROM selected WHERE model IS NOT NULL
