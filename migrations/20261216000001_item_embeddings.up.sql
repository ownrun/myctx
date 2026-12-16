-- Store just the derived vector and its zero-based character range in body.
-- Keep the extension optional: only semantic queries cast real[] to public.vector.
CREATE TABLE context.item_embeddings (
  item_id UUID NOT NULL REFERENCES context.items(id) ON DELETE CASCADE,
  model TEXT NOT NULL CHECK (length(model) BETWEEN 1 AND 128),
  chunk_no INTEGER NOT NULL CHECK (chunk_no >= 0),
  start_char INTEGER NOT NULL CHECK (start_char >= 0),
  end_char INTEGER NOT NULL CHECK (end_char >= start_char),
  embedding REAL[] NOT NULL CHECK (
    array_ndims(embedding) = 1 AND array_lower(embedding, 1) = 1
    AND cardinality(embedding) = 1024 AND array_position(embedding, NULL) IS NULL
    AND '-Infinity'::real < ALL(embedding) AND 'Infinity'::real > ALL(embedding)
    AND 0::real <> ANY(embedding)
  ),
  PRIMARY KEY (item_id, model, chunk_no)
);
REVOKE ALL ON context.item_embeddings FROM PUBLIC;
ALTER TABLE context.item_embeddings ENABLE ROW LEVEL SECURITY;

-- Only the personal space owner can read or index vectors. The items subquery
-- also enforces the caller's live item visibility, including scope and ACL.
CREATE POLICY embeddings_read ON context.item_embeddings FOR SELECT USING (
  context.has_scope('context:read') AND EXISTS (
    SELECT 1 FROM context.items i WHERE i.id = item_id
    AND i.space = context.acting_user() AND i.archived_at IS NULL
    AND NOT ('no-embed' = ANY(i.tags))
  )
);
CREATE POLICY embeddings_insert ON context.item_embeddings FOR INSERT WITH CHECK (
  context.has_scope('context:write') AND EXISTS (
    SELECT 1 FROM context.items i WHERE i.id = item_id
    AND i.space = context.acting_user() AND i.archived_at IS NULL
    AND context.my_item_access(i.id) >= 2 AND NOT ('no-embed' = ANY(i.tags))
    AND end_char <= length(i.body)
  )
);
DO $$
BEGIN
  IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'lifecontext_user') THEN
    GRANT SELECT, INSERT ON context.item_embeddings TO lifecontext_user;
  END IF;
END $$;

-- Invalidate in the editing transaction, including edits by a shared writer.
CREATE FUNCTION context.clear_item_embeddings() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context, pg_temp AS $$
BEGIN
  DELETE FROM context.item_embeddings WHERE item_id = OLD.id;
  RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION context.clear_item_embeddings() FROM PUBLIC;
CREATE TRIGGER clear_item_embeddings AFTER UPDATE ON context.items
FOR EACH ROW WHEN (
  OLD.title IS DISTINCT FROM NEW.title OR OLD.body IS DISTINCT FROM NEW.body
  OR OLD.space IS DISTINCT FROM NEW.space OR OLD.archived_at IS DISTINCT FROM NEW.archived_at
  OR ('no-embed' = ANY(OLD.tags)) IS DISTINCT FROM ('no-embed' = ANY(NEW.tags))
) EXECUTE FUNCTION context.clear_item_embeddings();
