-- Scope, account status and schema privileges are constant for a statement.
-- Scalar subqueries let PostgreSQL evaluate them as initplans. Keep document,
-- attachment and approval checks correlated with each row.
ALTER POLICY rls_items_scope_select ON context.items USING ((SELECT context.has_scope('context:read')));
ALTER POLICY rls_vault_files_scope_select ON vault.files USING ((SELECT context.has_scope('vault:read')));
ALTER POLICY rls_vault_files_select ON vault.files USING (
  (SELECT context.my_is_enabled() AND has_schema_privilege(current_user,'vault','USAGE'))
  AND context.my_item_access(item_id)>=1);
ALTER POLICY secret_files_select ON vault.files USING (NOT is_secret OR (SELECT context.has_scope('console:full')));
ALTER POLICY embeddings_read ON context.item_embeddings USING (
  (SELECT context.has_scope('context:read')) AND EXISTS (
    SELECT 1 FROM context.items i WHERE i.id=item_id
      AND context.embedding_access(i.space)>=1 AND NOT ('no-embed'=ANY(i.tags))
  )
);
ALTER POLICY target_read ON context.target_embeddings USING (
  (SELECT context.has_scope('context:read')) AND EXISTS (
    SELECT FROM context.items i WHERE i.id=item_id AND i.archived_at IS NULL
      AND context.embedding_access(i.space)>=1 AND NOT ('no-embed'=ANY(i.tags))
  ) AND context.search_target_kind(item_id,file_id,label,page_no) IS NOT NULL
);
