DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_keyword_window() RENAME TO grant_static_roles;
DROP FUNCTION context.keyword_evidence(uuid,jsonb,text,integer),
    context.keyword_window(text,text,text[],boolean,integer,integer,boolean,boolean,text,text,boolean,integer,boolean,text),
    context._keyword_targets(text,boolean,integer,uuid[],boolean);

CREATE OR REPLACE FUNCTION context.search_protected_targets(needle text, literal text, ver integer, docs uuid[])
RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH visible AS MATERIALIZED (
    SELECT i.id FROM context.documents i WHERE i.archived_at IS NULL
      AND (docs IS NULL OR i.id=ANY(docs))
      AND i.id IN (SELECT context.search_readable_documents())
  ), protected AS MATERIALIZED (
    SELECT f.document_id,f.id,f.filename,n.filename AS normalized,f.checksum,
      context.search_target_kind(f.document_id,f.id,f.filename,1)='secret_file' AS can_search
    FROM vault.files f JOIN vault.file_terms n ON n.file_id=f.id JOIN visible d ON d.id=f.document_id
    WHERE f.is_secret AND f.archived_at IS NULL
  )
  SELECT d.id,'secret_field'::text,NULL::uuid,k,NULL::integer,NULL::text
  FROM visible d JOIN vault.secrets s ON s.document_id=d.id
  CROSS JOIN LATERAL jsonb_object_keys(s.data) AS k
  WHERE strpos(context.search_norm(k),needle)>0
  UNION ALL
  SELECT f.document_id,'secret_file',f.id,f.filename,hit.page,NULL::text
  FROM protected f LEFT JOIN LATERAL (
    SELECT CASE WHEN p.extractor=ver THEN p.page_no END AS page, true AS found
    FROM vault.file_pages p WHERE f.can_search AND p.file_id=f.id AND p.checksum=f.checksum
      AND p.extractor IN (ver,2) AND strpos(lower(p.body),literal)>0
    ORDER BY p.extractor,p.page_no LIMIT 1
  ) hit ON true
  WHERE hit.found OR strpos(f.normalized,needle)>0
$$;

DROP FUNCTION context._protected_in_scope(text,text,integer,uuid[]);

-- Share the live read threshold of _document_access_for_user between
-- keyword and embedding search. Never accept a caller-supplied grant list.
-- Enrollment, archive state and query filters are separate from this ACL.
CREATE OR REPLACE FUNCTION context.search_readable_documents()
RETURNS SETOF uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH request AS MATERIALIZED (
    SELECT context._acting_enabled_user_id() AS uid,
           nullif(current_setting('myctx.agent_id',true),'') AS aid
    WHERE context.has_scope('context:read')
  ), caller AS MATERIALIZED (
    SELECT r.uid,r.aid,coalesce(g.selected_only,false) AS limited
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
  )
  SELECT p.document_id FROM grants p CROSS JOIN caller u
  WHERE NOT u.limited OR p.document_id IN (SELECT document_id FROM selected)
$$;
DROP FUNCTION context._search_access();
