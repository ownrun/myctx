-- pgvector is optional and can be installed after the initial migration.
-- Only the database owner runs this, including on subsequent migrate calls.
CREATE FUNCTION context.enable_native_embeddings() RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  rel regclass;
BEGIN
  IF NOT EXISTS (SELECT FROM pg_extension WHERE extname='vector' AND extnamespace='public'::regnamespace) THEN
    RETURN;
  END IF;
  FOREACH rel IN ARRAY ARRAY['context.document_embeddings'::regclass,'context.target_embeddings'::regclass] LOOP
    IF EXISTS (SELECT FROM pg_attribute WHERE attrelid=rel AND attname='embedding'
               AND atttypid='real[]'::regtype AND NOT attisdropped) THEN
      -- The native type enforces finite, non-null coordinates. Keep the
      -- model-specific dimension and nonzero checks for both tables.
      EXECUTE format($ddl$
        ALTER TABLE %s
          DROP CONSTRAINT document_embeddings_embedding_check,
          ALTER COLUMN embedding TYPE public.vector USING embedding::public.vector,
          ADD CONSTRAINT document_embeddings_embedding_check CHECK (
            public.vector_dims(embedding) BETWEEN 2 AND 4096
            AND CASE WHEN starts_with(model,'compatible/v1/')
                THEN split_part(model,'/',3)=public.vector_dims(embedding)::text
                ELSE public.vector_dims(embedding)=1024 END
            AND 0::real <> ANY(embedding::real[])
          )
      $ddl$,rel);
    END IF;
  END LOOP;
END;
$$;
REVOKE ALL ON FUNCTION context.enable_native_embeddings() FROM PUBLIC;
SELECT context.enable_native_embeddings();
