-- Share the live read threshold of _document_access_for_user between
-- keyword and embedding search. Never accept a caller-supplied grant list.
-- Enrollment, archive state and query filters are separate from this ACL.
CREATE FUNCTION context.search_readable_documents()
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
REVOKE ALL ON FUNCTION context.search_readable_documents() FROM PUBLIC;

CREATE OR REPLACE FUNCTION context.embedding_search_documents(files boolean)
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
  ), docs AS MATERIALIZED (
    SELECT d.id,d.space FROM context.documents d CROSS JOIN caller u
    WHERE d.id IN (SELECT context.search_readable_documents())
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

-- The transaction flag only chooses between equivalent RLS plans. Keep
-- point lookups indexed and preserve vault-only access to parent metadata.
-- The restrictive scope, protection and history policies still apply.
ALTER POLICY rls_documents_select ON context.documents USING (
  CASE WHEN (SELECT current_setting('myctx.keyword_search',true)='on') THEN
    id IN (SELECT context.search_readable_documents())
  ELSE context.my_document_access(id)>=1 END
  OR (NOT acl_ready AND created_by=context.acting_user())
);
ALTER POLICY rls_vault_files_select ON vault.files USING (
  (SELECT context.my_is_enabled() AND has_schema_privilege(current_user,'vault','USAGE'))
  AND CASE WHEN (SELECT current_setting('myctx.keyword_search',true)='on' AND context.has_scope('context:read')) THEN
    document_id IN (SELECT context.search_readable_documents())
  ELSE context.my_document_access(document_id)>=1 END
);
-- active_files is a security-invoker view. Check the current checksum,
-- live file and unarchived parent as sets under the caller's RLS.
ALTER POLICY file_pages_read ON vault.file_pages USING (
  CASE WHEN (SELECT current_setting('myctx.keyword_search',true)='on' AND context.has_scope('context:read')) THEN
    (file_id,checksum) IN (
      SELECT f.id,f.checksum FROM vault.active_files f
      JOIN context.documents d ON d.id=f.document_id WHERE d.archived_at IS NULL
    )
  ELSE EXISTS (
    SELECT FROM vault.active_files f
    CROSS JOIN LATERAL context.vault_parent_document_meta(f.document_id,false) m
    WHERE f.id=file_pages.file_id AND f.checksum=file_pages.checksum AND m.archived_at IS NULL
  ) END
);

CREATE OR REPLACE FUNCTION context.search_protected_targets(needle text, literal text, ver integer, docs uuid[])
RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH visible AS MATERIALIZED (
    SELECT i.id FROM context.documents i WHERE i.archived_at IS NULL
      AND (docs IS NULL OR i.id=ANY(docs))
      AND i.id IN (SELECT context.search_readable_documents())
  ), protected AS MATERIALIZED (
    SELECT f.document_id,f.id,f.filename,f.checksum,
      context.search_target_kind(f.document_id,f.id,f.filename,1)='secret_file' AS can_search
    FROM vault.files f JOIN visible d ON d.id=f.document_id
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
  WHERE hit.found OR strpos(context.search_norm(f.filename),needle)>0
$$;

CREATE OR REPLACE FUNCTION context.search_targets(q text, include_secrets boolean, extractor_version integer, docs uuid[])
RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  literal text := lower(btrim(q));
  needle text := context.search_norm(q);
BEGIN
  IF needle IS NULL OR needle='' OR cardinality(docs)=0 OR NOT context.has_scope('context:read') THEN RETURN; END IF;
  IF literal ~ '^"[^"]+"$' THEN
    literal := btrim(literal,'"');
  ELSIF literal ~ '(^|[[:space:]])(-[^[:space:]]|or([[:space:]]|$))' THEN RETURN;
  END IF;
  IF include_secrets THEN
    RETURN QUERY SELECT * FROM context.search_protected_targets(needle,literal,extractor_version,docs);
  END IF;
  IF has_schema_privilege(current_user,'vault','USAGE') AND context.has_scope('vault:read') THEN
    RETURN QUERY
    WITH files AS MATERIALIZED (
      SELECT f.id,f.document_id,f.filename,f.description,f.checksum
      FROM vault.files f JOIN context.documents i ON i.id=f.document_id
      WHERE (docs IS NULL OR f.document_id=ANY(docs)) AND i.archived_at IS NULL
        AND f.archived_at IS NULL AND NOT f.is_secret
    ), page_matches AS (
      -- Keep the first matching page per current file, preferring physical
      -- pages to imported OCR. Only the winning page needs an excerpt.
      SELECT DISTINCT ON (p.file_id,p.checksum) p.file_id,p.checksum,
        CASE WHEN p.extractor=extractor_version THEN p.page_no END AS page,
        substr(p.body,greatest(1,strpos(lower(p.body),literal)-60),200) AS excerpt
      FROM files f JOIN vault.file_pages p ON p.file_id=f.id AND p.checksum=f.checksum
      WHERE p.extractor IN (extractor_version,2) AND strpos(lower(p.body),literal)>0
      ORDER BY p.file_id,p.checksum,p.extractor,p.page_no
    )
    SELECT f.document_id,'file'::text,f.id,f.filename,hit.page,hit.excerpt
    FROM files f LEFT JOIN page_matches hit ON hit.file_id=f.id AND hit.checksum=f.checksum
    WHERE strpos(context.search_norm(f.filename),needle)>0
       OR strpos(context.search_norm(f.description),needle)>0 OR hit.excerpt IS NOT NULL;
  END IF;
END;
$$;
ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_keyword_search;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context.grant_roles_before_keyword_search();
  IF to_regrole('myctx_user') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION context.search_readable_documents() TO myctx_user;
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
