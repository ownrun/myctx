-- Both embedding policies apply the request filters and live grants.
SELECT to_regtype('public.vector') IS NOT NULL
  AND nullif(current_setting('myctx.embedding_search',true),'') IS NOT NULL
  AND (EXISTS (SELECT FROM context.document_embeddings WHERE model=$1)
    OR EXISTS (SELECT FROM context.target_embeddings WHERE model=$1 AND extractor IN (0,$2,$3)))
