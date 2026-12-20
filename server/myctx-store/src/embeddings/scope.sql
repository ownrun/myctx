-- Set filters independently for readiness and ranking. The regprocedure
-- check fails closed on servers without the scoped visibility migration.
SELECT 'context.embedding_search_documents(boolean)'::regprocedure,
       set_config('myctx.embedding_search',jsonb_build_object(
         'model',$1::text,'space',$2::text,'tags',coalesce($3::text[],'{}'),
         'extractors',ARRAY[0,$4::integer,$5::integer],
         'archived',$6::boolean,'protected',$7::boolean
       )::text,true) IS NOT NULL
