ALTER POLICY target_read ON context.target_embeddings USING (
  (SELECT context.has_scope('context:read')) AND EXISTS (
    SELECT FROM context.documents i WHERE i.id=document_id AND i.archived_at IS NULL
      AND context.embedding_access(i.space)>=1 AND NOT ('no-embed'=ANY(i.tags))
  ) AND context.search_target_kind(document_id,file_id,label,page_no) IS NOT NULL
);
ALTER POLICY file_enrollment ON context.target_embeddings USING (
  EXISTS (SELECT FROM context.documents i WHERE i.id=document_id AND context.file_embedding_access(i.space)>=1)
);
DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_embedding_visibility() RENAME TO grant_static_roles;
DROP FUNCTION context.visible_embedding_targets();
