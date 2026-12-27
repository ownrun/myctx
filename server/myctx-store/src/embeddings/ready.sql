-- The policy of the chunks applies the request filters and the live grants.
SELECT to_regtype('public.vector') IS NOT NULL
  AND nullif(current_setting('myctx.embedding_search',true),'') IS NOT NULL
  AND EXISTS (SELECT FROM context.record_chunks WHERE model=$1 AND extractor IN (0,$2,$3))
