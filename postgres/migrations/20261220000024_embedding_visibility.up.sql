-- Check enrollment per space and access per source, once per statement.
-- Read only the source keys as owner to avoid recursing into the policy.
-- This function is also callable directly, so enforce enrollment, opt-out
-- and the complete document, agent and source checks here. Page zero is
-- a name. Approval to search a name never implies approval for its text.
CREATE FUNCTION context.visible_embedding_targets()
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
REVOKE ALL ON FUNCTION context.visible_embedding_targets() FROM PUBLIC;

-- Keep the parent document's RLS in force as the caller. Use a non-null
-- key for field names since SQL IN never matches NULL against NULL.
ALTER POLICY target_read ON context.target_embeddings USING (
  (SELECT context.has_scope('context:read')) AND document_id IN (
    SELECT i.id FROM context.documents i WHERE i.archived_at IS NULL
  )
);
ALTER POLICY file_enrollment ON context.target_embeddings USING (
  (document_id,coalesce(file_id::text,''),label,page_no>0) IN (
    SELECT doc,coalesce(attachment::text,''),name,passage FROM context.visible_embedding_targets()
  )
);

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_embedding_visibility;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context.grant_roles_before_embedding_visibility();
  IF to_regrole('myctx_user') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION context.visible_embedding_targets() TO myctx_user;
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
