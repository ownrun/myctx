CREATE OR REPLACE FUNCTION context.visible_embedding_targets()
RETURNS TABLE(doc uuid, attachment uuid, name text, passage boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH docs AS MATERIALIZED (
    SELECT i.id,i.space FROM context.documents i
    WHERE (SELECT context.has_scope('context:read')) AND i.archived_at IS NULL
      AND NOT ('no-embed'=ANY(i.tags))
  ), spaces AS MATERIALIZED (
    SELECT DISTINCT space FROM docs
  ), enrolled AS MATERIALIZED (
    SELECT space FROM spaces WHERE context.file_embedding_access(space)>=1
  ), sources AS MATERIALIZED (
    SELECT e.document_id,e.file_id,e.label,e.page_no>0 AS passage,min(e.page_no) AS page
    FROM context.target_embeddings e JOIN docs d ON d.id=e.document_id JOIN enrolled USING (space)
    GROUP BY e.document_id,e.file_id,e.label,e.page_no>0
  )
  SELECT s.document_id,s.file_id,s.label,s.passage FROM sources s
  WHERE context.search_target_kind(s.document_id,s.file_id,s.label,s.page) IS NOT NULL
$$;

ALTER POLICY target_read ON context.target_embeddings USING (
  (SELECT context.has_scope('context:read')) AND document_id IN (
    SELECT i.id FROM context.documents i WHERE i.archived_at IS NULL
  )
);

ALTER POLICY embeddings_read ON context.document_embeddings USING (
  (SELECT context.has_scope('context:read')) AND EXISTS (
    SELECT FROM context.documents i WHERE i.id=document_id
      AND context.embedding_access(i.space)>=1 AND NOT ('no-embed'=ANY(i.tags))
  )
);

DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_search_scope() RENAME TO grant_static_roles;
DROP FUNCTION context.embedding_search_documents(boolean);
