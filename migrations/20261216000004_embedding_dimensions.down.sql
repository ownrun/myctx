-- The restored constraint is validated atomically and refuses incompatible
-- rows. Remove any incompatible cached vectors before downgrading.
ALTER TABLE context.item_embeddings
  DROP CONSTRAINT item_embeddings_embedding_check,
  ADD CONSTRAINT item_embeddings_embedding_check CHECK (
    array_ndims(embedding) = 1 AND array_lower(embedding, 1) = 1
    AND cardinality(embedding) = 1024 AND array_position(embedding, NULL) IS NULL
    AND '-Infinity'::real < ALL(embedding) AND 'Infinity'::real > ALL(embedding)
    AND 0::real <> ANY(embedding)
  );
