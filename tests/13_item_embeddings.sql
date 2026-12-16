-- The normal schema and all lifecycle tests must work without pgvector.
BEGIN;
INSERT INTO context.users(username, display_name, enabled)
VALUES ('embed_alice', 'Alice', true), ('embed_bob', 'Bob', true);
DO $$
DECLARE
  alice UUID := context.resolve_user_id('embed_alice');
  bob UUID := context.resolve_user_id('embed_bob');
  article UUID;
  v REAL[] := array_fill(0.1::real, ARRAY[1024]);
BEGIN
  PERFORM set_config('lifecontext.user_id', alice::text, true);
  PERFORM set_config('lifecontext.scopes', 'context:read,context:write', true);
  SET LOCAL ROLE lifecontext_user;
  INSERT INTO context.items(space,title,body) VALUES ('embed_alice','Example','abcdef')
    RETURNING id INTO article;
  INSERT INTO context.item_embeddings VALUES (article,'m1',0,0,4,v), (article,'m1',1,3,6,v),
    (article,'m2',0,0,6,v);
  IF (SELECT count(*) FROM context.item_embeddings WHERE item_id=article) <> 3 THEN
    RAISE EXCEPTION 'Unexpected key collision across models or passages';
  END IF;
  BEGIN
    INSERT INTO context.item_embeddings VALUES (article,'m2',1,0,2,ARRAY[1.0]::real[]);
    RAISE EXCEPTION 'Accepted an invalid dimension';
  EXCEPTION WHEN check_violation THEN NULL; END;
  PERFORM set_config('lifecontext.scopes', 'context:read', true);
  BEGIN
    INSERT INTO context.item_embeddings VALUES (article,'m3',0,0,6,v);
    RAISE EXCEPTION 'Read-only scope could write an embedding';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  PERFORM set_config('lifecontext.scopes', 'context:read,context:write', true);
  PERFORM set_config('lifecontext.user_id', bob::text, true);
  IF EXISTS (SELECT FROM context.item_embeddings WHERE item_id=article) THEN
    RAISE EXCEPTION 'Unrelated user could see another personal index';
  END IF;
  BEGIN
    INSERT INTO context.item_embeddings VALUES (article,'m3',0,0,6,v);
    RAISE EXCEPTION 'Unrelated user could inject a vector';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  PERFORM set_config('lifecontext.user_id', alice::text, true);
  UPDATE context.items SET search_aliases=ARRAY['example'] WHERE id=article;
  IF (SELECT count(*) FROM context.item_embeddings WHERE item_id=article) <> 3 THEN
    RAISE EXCEPTION 'An alias refresh should not invalidate title/body embeddings';
  END IF;
  UPDATE context.items SET title='Revised' WHERE id=article;
  IF EXISTS (SELECT FROM context.item_embeddings WHERE item_id=article) THEN
    RAISE EXCEPTION 'Stale chunks survived a title edit';
  END IF;
  INSERT INTO context.item_embeddings VALUES (article,'m1',0,0,6,v);
  UPDATE context.items SET tags=ARRAY['no-embed'] WHERE id=article;
  BEGIN
    INSERT INTO context.item_embeddings VALUES (article,'m2',0,0,6,v);
    RAISE EXCEPTION 'Opt-out tag did not prevent indexing';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  RESET ROLE;
  IF EXISTS (SELECT FROM context.item_embeddings WHERE item_id=article) THEN
    RAISE EXCEPTION 'Opt-out left cached vectors';
  END IF;
END $$;
ROLLBACK;
