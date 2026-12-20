-- A deployment without pgvector already has the original array columns.
DO $$
DECLARE
  rel regclass;
BEGIN
  FOREACH rel IN ARRAY ARRAY['context.document_embeddings'::regclass,'context.target_embeddings'::regclass] LOOP
    IF EXISTS (SELECT FROM pg_attribute WHERE attrelid=rel AND attname='embedding'
               AND atttypid=to_regtype('public.vector') AND NOT attisdropped) THEN
      EXECUTE format($ddl$
        ALTER TABLE %s
          DROP CONSTRAINT document_embeddings_embedding_check,
          ALTER COLUMN embedding TYPE real[] USING embedding::real[],
          ADD CONSTRAINT document_embeddings_embedding_check CHECK (
            array_ndims(embedding)=1 AND array_lower(embedding,1)=1
            AND cardinality(embedding) BETWEEN 2 AND 4096
            AND CASE WHEN model LIKE 'compatible/v1/%%'
                THEN split_part(model,'/',3)=cardinality(embedding)::text
                ELSE cardinality(embedding)=1024 END
            AND array_position(embedding,NULL::real) IS NULL
            AND '-Infinity'::real < ALL(embedding) AND 'Infinity'::real > ALL(embedding)
            AND 0::real <> ANY(embedding)
          )
      $ddl$,rel);
    END IF;
  END LOOP;
END;
$$;
DROP FUNCTION context.enable_native_embeddings();
