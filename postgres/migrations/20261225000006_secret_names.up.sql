-- A field also matches when its document's title supplies some of the words.
CREATE OR REPLACE FUNCTION context._protected_in_scope(needle text, query tsquery, ver integer, docs uuid[])
 RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
  WITH visible AS MATERIALIZED (
    SELECT i.id,i.title FROM context.documents i WHERE i.archived_at IS NULL
      AND i.id IN (SELECT unnest(docs))
  ), protected AS MATERIALIZED (
    SELECT f.document_id,f.id,f.filename,n.filename AS normalized,f.checksum,
      context.search_target_kind(f.document_id,f.id,f.filename,1)='secret_file' AS can_search
    FROM vault.files f JOIN vault.file_terms n ON n.file_id=f.id JOIN visible d ON d.id=f.document_id
    WHERE f.is_secret AND f.archived_at IS NULL
  ), fields AS MATERIALIZED (
    SELECT d.id,d.title,k AS name FROM visible d JOIN vault.secrets s ON s.document_id=d.id
    CROSS JOIN LATERAL jsonb_object_keys(s.data) AS k
  ), names AS MATERIALIZED (
    -- Many documents share a name. Split each one into words once.
    SELECT name,strpos(context.search_norm(name),needle)>0 AS literal,context.page_vector(name) AS terms
    FROM (SELECT DISTINCT name FROM fields) n
  ), configs AS (
    SELECT 'simple'::regconfig AS cfg UNION SELECT unnest(languages) FROM context.search_settings
  ), asked AS MATERIALIZED (
    -- The name must supply a word that no language ignores.
    SELECT array_agg(l.lexeme) AS words FROM unnest(string_to_array(needle,' ')) w CROSS JOIN configs
    CROSS JOIN LATERAL unnest(to_tsvector(cfg,w)) l
    WHERE NOT EXISTS (SELECT FROM configs c WHERE to_tsvector(c.cfg,w)=''::tsvector)
  )
  SELECT f.id,'secret_field'::text,NULL::uuid,f.name,NULL::integer,NULL::text
  FROM fields f JOIN names n USING (name)
  WHERE n.literal OR (tsvector_to_array(n.terms) && (SELECT words FROM asked)
    -- Without the title's word positions a quoted phrase cannot run from it into the name.
    AND (strip(context.page_vector(f.title))||n.terms) @@ query)
  UNION ALL
  SELECT f.document_id,'secret_file',f.id,f.filename,hit.page,NULL::text
  FROM protected f LEFT JOIN LATERAL (
    SELECT CASE WHEN p.extractor=ver THEN p.page_no END AS page, true AS found
    FROM vault.file_pages p WHERE f.can_search AND p.file_id=f.id AND p.checksum=f.checksum
      AND p.extractor IN (ver,2) AND p.terms @@ query
    ORDER BY p.extractor,p.page_no LIMIT 1
  ) hit ON true
  WHERE hit.found OR strpos(f.normalized,needle)>0
$function$;

CREATE FUNCTION context.secret_field_names(doc uuid) RETURNS text[]
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
  SELECT coalesce(array_agg(k ORDER BY k),'{}')
  FROM vault.secrets s JOIN context.documents i ON i.id=s.document_id
  CROSS JOIN LATERAL jsonb_object_keys(s.data) AS k
  WHERE i.id=doc AND i.archived_at IS NULL
    AND context.has_scope('context:read') AND context.my_is_enabled()
    AND context._document_access_for_user(doc,context.acting_user_id()) >= 1
$$;

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_secret_names;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
  PERFORM context.grant_roles_before_secret_names();
  IF to_regrole('myctx_user') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION context.secret_field_names(uuid) TO myctx_user;
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles(), context.secret_field_names(uuid) FROM PUBLIC;
SELECT context.grant_static_roles();
