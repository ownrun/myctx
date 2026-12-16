-- Offline owner only. Empty enrollment is intentional, including on upgrades.
CREATE TABLE context.embedding_users (
  user_id UUID PRIMARY KEY REFERENCES context.users(id) ON DELETE CASCADE
);
CREATE TABLE context.embedding_circles (
  circle TEXT PRIMARY KEY REFERENCES context.circles(name) ON DELETE CASCADE
);
REVOKE ALL ON context.embedding_users, context.embedding_circles FROM PUBLIC;
ALTER TABLE context.embedding_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE context.embedding_circles ENABLE ROW LEVEL SECURITY;

-- Return the caller's authorized space access. Item RLS still applies independently.
CREATE FUNCTION context.embedding_access(p_space TEXT) RETURNS SMALLINT
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context, pg_temp AS $$
  SELECT CASE
    WHEN NOT EXISTS (SELECT FROM context.embedding_users
                     WHERE user_id = context._acting_enabled_user_id()) THEN 0::smallint
    WHEN p_space = context.acting_user() THEN 3::smallint
    WHEN EXISTS (SELECT FROM context.embedding_circles WHERE circle = p_space)
      THEN context.my_circle_access(p_space)
    ELSE 0::smallint
  END;
$$;
REVOKE ALL ON FUNCTION context.embedding_access(TEXT) FROM PUBLIC;
DO $$
BEGIN
  IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'lifecontext_user') THEN
    GRANT EXECUTE ON FUNCTION context.embedding_access(TEXT) TO lifecontext_user;
  END IF;
END $$;

ALTER POLICY embeddings_read ON context.item_embeddings USING (
  context.has_scope('context:read') AND EXISTS (
    SELECT 1 FROM context.items i WHERE i.id = item_id
    AND context.embedding_access(i.space) >= 1 AND NOT ('no-embed' = ANY(i.tags))
  )
);
ALTER POLICY embeddings_insert ON context.item_embeddings WITH CHECK (
  context.has_scope('context:write') AND EXISTS (
    SELECT 1 FROM context.items i WHERE i.id = item_id
    AND context.embedding_access(i.space) >= 2 AND context.my_item_access(i.id) >= 2
    AND NOT ('no-embed' = ANY(i.tags)) AND end_char <= length(i.body)
  )
);
