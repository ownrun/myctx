DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_secret_names() RENAME TO grant_static_roles;
DROP FUNCTION context.secret_field_names(uuid);

CREATE OR REPLACE FUNCTION context._protected_in_scope(needle text, query tsquery, ver integer, docs uuid[])
 RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
  WITH visible AS MATERIALIZED (
    SELECT i.id FROM context.documents i WHERE i.archived_at IS NULL
      AND i.id IN (SELECT unnest(docs))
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
      AND p.extractor IN (ver,2) AND p.terms @@ query
    ORDER BY p.extractor,p.page_no LIMIT 1
  ) hit ON true
  WHERE hit.found OR strpos(f.normalized,needle)>0
$function$;

CREATE OR REPLACE FUNCTION context.search_set_languages(p_languages regconfig[])
 RETURNS bigint
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'context', 'pg_temp'
AS $function$
DECLARE
  v_documents BIGINT;
BEGIN
  IF p_languages IS NULL
     OR cardinality(p_languages) > 8
     OR EXISTS (SELECT 1 FROM unnest(p_languages) AS c WHERE c IS NULL OR c::OID = 'simple'::REGCONFIG::OID)
     OR cardinality(p_languages) <> (SELECT count(DISTINCT c::OID) FROM unnest(p_languages) AS c) THEN
    RAISE EXCEPTION 'search languages must be at most 8 distinct text search configurations other than simple'
      USING ERRCODE = '22023';
  END IF;

  UPDATE context.search_settings SET languages = p_languages;

  -- Rewrites search_tsv only: trg_documents_before_write sees no meaningful change (version,
  -- updated_at and the audit log stay untouched) and trg_documents_search_vocab_update refills the
  -- vocabulary.
  TRUNCATE context.search_vocab;
  UPDATE context.documents SET search_tsv = context.search_vector(title, tags || search_aliases, body);
  GET DIAGNOSTICS v_documents = ROW_COUNT;
  UPDATE vault.file_pages SET terms = context.page_vector(body);
  RETURN v_documents;
END;
$function$;

CREATE OR REPLACE FUNCTION context.update_title_terms() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    INSERT INTO context.title_terms(document_id,normalized)
    VALUES (NEW.id,context.search_norm(NEW.title))
    ON CONFLICT (document_id) DO UPDATE SET normalized=excluded.normalized;
    RETURN NULL;
END;
$$;

DROP TRIGGER update_field_terms ON vault.secrets;
DROP FUNCTION vault.update_field_terms();
DROP TABLE vault.field_terms;
ALTER TABLE context.title_terms DROP COLUMN terms;
