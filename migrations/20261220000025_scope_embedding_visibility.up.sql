-- The read threshold of _document_access_for_user, evaluated as sets.
-- Direct and live circle grants are additive. A selected agent can only
-- narrow their union. Search settings are untrusted filters, never grants.
CREATE FUNCTION context.embedding_search_documents(files boolean)
RETURNS SETOF uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH request AS MATERIALIZED (
    SELECT context._acting_enabled_user_id() AS uid,
           nullif(current_setting('myctx.agent_id',true),'') AS aid,
           nullif(current_setting('myctx.embedding_search',true),'')::jsonb AS opts
    WHERE context.has_scope('context:read')
  ), caller AS MATERIALIZED (
    SELECT r.uid,r.aid,coalesce(g.selected_only,false) AS limited,
           r.opts->>'space' AS space,
           ARRAY(SELECT jsonb_array_elements_text(r.opts->'tags')) AS tags,
           NOT files AND coalesce((r.opts->>'archived')::boolean,false) AS archived
    FROM request r LEFT JOIN vault.agents g ON g.user_id=r.uid AND g.agent_id=r.aid
    WHERE r.uid IS NOT NULL AND (r.aid IS NULL OR g.agent_id IS NOT NULL)
  ), grants AS (
    SELECT m.document_id FROM caller u JOIN context.document_members m ON m.user_id=u.uid
    WHERE context.role_rank(m.role)>=1
    UNION
    SELECT l.document_id FROM caller u JOIN context.circle_members m ON m.user_id=u.uid
    JOIN context.circles c ON c.name=m.circle AND c.archived_at IS NULL
    JOIN context.document_circles l ON l.circle=c.name
    WHERE context.role_rank(m.role)>=1 AND context.role_rank(l.access)>=1
  ), selected AS (
    SELECT a.document_id FROM caller u JOIN vault.agent_documents a ON a.user_id=u.uid AND a.agent_id=u.aid
    UNION ALL
    SELECT l.document_id FROM caller u JOIN vault.agent_circles a ON a.user_id=u.uid AND a.agent_id=u.aid
    JOIN context.circles c ON c.name=a.circle AND c.archived_at IS NULL
    JOIN context.document_circles l ON l.circle=c.name
  ), docs AS MATERIALIZED (
    SELECT d.id,d.space FROM context.documents d JOIN grants p ON p.document_id=d.id CROSS JOIN caller u
    WHERE (NOT u.limited OR d.id IN (SELECT document_id FROM selected))
      AND (u.archived OR d.archived_at IS NULL) AND NOT ('no-embed'=ANY(d.tags))
      AND d.tags @> u.tags
      AND (u.space IS NULL OR d.space=u.space OR d.id IN (
        SELECT l.document_id FROM context.document_circles l JOIN caller x ON l.circle=x.space
        WHERE NOT x.limited OR EXISTS (
          SELECT FROM vault.agent_circles a WHERE a.user_id=x.uid AND a.agent_id=x.aid AND a.circle=l.circle
        )
      ))
  ), spaces AS MATERIALIZED (
    SELECT DISTINCT space FROM docs
  ), enrolled AS MATERIALIZED (
    SELECT space FROM spaces WHERE CASE WHEN files THEN context.file_embedding_access(space)
                                       ELSE context.embedding_access(space) END >= 1
  )
  SELECT d.id FROM docs d JOIN enrolled USING (space)
$$;
REVOKE ALL ON FUNCTION context.embedding_search_documents(boolean) FROM PUBLIC;

-- Resolve the same sources as search_target_kind in a batch. A protected
-- name is not permission to score text. An approval must match this file,
-- document, enabled user and registered agent.
CREATE OR REPLACE FUNCTION context.visible_embedding_targets()
RETURNS TABLE(doc uuid, attachment uuid, name text, passage boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH request AS MATERIALIZED (
    SELECT nullif(current_setting('myctx.embedding_search',true),'')::jsonb AS opts,
           context.has_scope('vault:read') AS can_read, context.has_scope('console:full') AS console
  ), sources AS MATERIALIZED (
    SELECT DISTINCT e.document_id,e.file_id,e.label,e.page_no>0 AS passage
    FROM context.target_embeddings e JOIN context.embedding_search_documents(true) d(id) ON d.id=e.document_id
    CROSS JOIN request r
    WHERE (r.opts IS NULL OR (e.model=r.opts->>'model' AND (r.opts->'extractors') @> to_jsonb(e.extractor)))
  ), approved AS (
    SELECT a.document_id,a.file_id FROM vault.secret_approvals a JOIN vault.agents g USING (user_id,agent_id)
    WHERE a.user_id=(SELECT context._acting_enabled_user_id())
      AND a.agent_id=nullif(current_setting('myctx.agent_id',true),'')
      AND a.decision='always' AND g.client_id<>'external-as'
  )
  SELECT s.document_id,s.file_id,s.label,s.passage
  FROM sources s JOIN vault.files f ON f.id=s.file_id AND f.document_id=s.document_id AND f.filename=s.label
  CROSS JOIN request r
  WHERE f.archived_at IS NULL AND (
    (NOT f.is_secret AND r.can_read) OR
    (f.is_secret AND coalesce((r.opts->>'protected')::boolean,true) AND
      (NOT s.passage OR r.console OR (s.document_id,s.file_id) IN (SELECT document_id,file_id FROM approved)))
  )
  UNION ALL
  SELECT s.document_id,s.file_id,s.label,s.passage
  FROM sources s JOIN vault.secrets v ON v.document_id=s.document_id CROSS JOIN request r
  WHERE s.file_id IS NULL AND NOT s.passage AND v.data ? s.label AND coalesce((r.opts->>'protected')::boolean,true)
$$;

-- file_enrollment remains restrictive and checks both the parent grant
-- and the live source key above. Its INSERT checks remain unchanged.
ALTER POLICY target_read ON context.target_embeddings USING ((SELECT context.has_scope('context:read')));
ALTER POLICY embeddings_read ON context.document_embeddings USING (
  (SELECT context.has_scope('context:read')) AND
  CASE WHEN (SELECT nullif(current_setting('myctx.embedding_search',true),'')) IS NOT NULL THEN
    document_id IN (SELECT context.embedding_search_documents(false))
  ELSE EXISTS (
    SELECT FROM context.documents i WHERE i.id=document_id
      AND context.embedding_access(i.space)>=1 AND NOT ('no-embed'=ANY(i.tags))
  ) END
);

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_search_scope;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context.grant_roles_before_search_scope();
  IF to_regrole('myctx_user') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION context.embedding_search_documents(boolean) TO myctx_user;
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
