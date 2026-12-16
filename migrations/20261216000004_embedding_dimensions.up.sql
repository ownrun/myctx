-- Compatible endpoints use a dimension-specific model key. Existing models
-- retain the original width restriction.
ALTER TABLE context.item_embeddings
  DROP CONSTRAINT item_embeddings_embedding_check,
  ADD CONSTRAINT item_embeddings_embedding_check CHECK (
    array_ndims(embedding) = 1 AND array_lower(embedding, 1) = 1
    AND cardinality(embedding) BETWEEN 2 AND 4096
    AND (CASE WHEN model LIKE 'compatible/v1/%'
              THEN split_part(model, '/', 3) = cardinality(embedding)::text
              ELSE cardinality(embedding) = 1024 END)
    AND array_position(embedding, NULL) IS NULL
    AND '-Infinity'::real < ALL(embedding) AND 'Infinity'::real > ALL(embedding)
    AND 0::real <> ANY(embedding)
  );
