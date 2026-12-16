-- The items subquery enforces live item ACLs for active and archived rows.
-- A direct grant on another person's item never exposes their personal cache.
-- Circle writers can populate a shared cache, readers can only search it.
ALTER POLICY embeddings_read ON context.item_embeddings USING (
  context.has_scope('context:read') AND EXISTS (
    SELECT 1 FROM context.items i WHERE i.id = item_id
    AND (i.space = context.acting_user() OR context.my_circle_access(i.space) >= 1)
    AND NOT ('no-embed' = ANY(i.tags))
  )
);
ALTER POLICY embeddings_insert ON context.item_embeddings WITH CHECK (
  context.has_scope('context:write') AND EXISTS (
    SELECT 1 FROM context.items i WHERE i.id = item_id
    AND (i.space = context.acting_user() OR context.my_circle_access(i.space) >= 2)
    AND context.my_item_access(i.id) >= 2 AND NOT ('no-embed' = ANY(i.tags))
    AND end_char <= length(i.body)
  )
);
