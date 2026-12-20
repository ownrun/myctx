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

DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_embedding_queue() RENAME TO grant_static_roles;
DROP TRIGGER queue_new_document ON context.documents;
DROP TRIGGER queue_changed_document ON context.documents;
DROP TRIGGER queue_file ON vault.files;
DROP TRIGGER queue_page ON vault.file_pages;
DROP TRIGGER queue_new_keys ON vault.secrets;
DROP TRIGGER queue_changed_keys ON vault.secrets;
DROP TRIGGER queue_document_writer ON context.document_members;
DROP TRIGGER queue_document_circle ON context.document_circles;
DROP TRIGGER queue_model ON context.embedding_models;
DROP TRIGGER queue_retirement ON context.embedding_models;
DROP TRIGGER queue_user_enrollment ON context.embedding_users;
DROP TRIGGER queue_circle_enrollment ON context.embedding_circles;
DROP TRIGGER queue_circle_writer ON context.circle_members;
DROP TRIGGER queue_enable_user ON context.users;
DROP TRIGGER queue_restore_circle ON context.circles;
DROP FUNCTION context.queue_embedding(),context.reset_embedding_queue(),
    context.embedding_work_document(uuid),mcp.claim_embedding_work(text,text,boolean,boolean,integer[]),
    mcp.finish_embedding_work(uuid,integer);
DROP TABLE context.embedding_work,context.embedding_queue_state;
