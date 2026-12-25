-- A field also matches when its document's title supplies some of the words.
-- Prepare both when they are saved, so a search splits only its own query.

-- A title ends with a blank that no query contains. When a name is appended, a
-- quoted phrase must then be whole in either of them and cannot run across.
ALTER TABLE context.title_terms ADD COLUMN terms tsvector NOT NULL DEFAULT '';
CREATE OR REPLACE FUNCTION context.update_title_terms() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    INSERT INTO context.title_terms(document_id,normalized,terms)
    VALUES (NEW.id,context.search_norm(NEW.title),context.page_vector(NEW.title)||$t$' ':1$t$)
    ON CONFLICT (document_id) DO UPDATE SET normalized=excluded.normalized,terms=excluded.terms;
    RETURN NULL;
END;
$$;

-- Only search reads this table, as its owner. No policy lets anyone else in.
-- Names can be too long for an index entry, so only the document is indexed.
CREATE TABLE vault.field_terms (
    document_id uuid NOT NULL,
    name text NOT NULL,
    normalized text NOT NULL,
    terms tsvector NOT NULL
);
ALTER TABLE vault.field_terms ENABLE ROW LEVEL SECURITY;

CREATE FUNCTION vault.update_field_terms() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    DELETE FROM vault.field_terms WHERE document_id=NEW.document_id AND NOT (NEW.data ? name);
    INSERT INTO vault.field_terms(document_id,name,normalized,terms)
        SELECT NEW.document_id,k,context.search_norm(k),context.page_vector(k)
        FROM jsonb_object_keys(NEW.data) k
        WHERE NOT EXISTS (SELECT FROM vault.field_terms WHERE document_id=NEW.document_id AND name=k);
    RETURN NULL;
END;
$$;
CREATE TRIGGER update_field_terms AFTER INSERT OR UPDATE OF data ON vault.secrets
    FOR EACH ROW EXECUTE FUNCTION vault.update_field_terms();

UPDATE context.title_terms t SET terms=context.page_vector(d.title)||$t$' ':1$t$
    FROM context.documents d WHERE d.id=t.document_id;
INSERT INTO vault.field_terms(document_id,name,normalized,terms)
    SELECT document_id,k,context.search_norm(k),context.page_vector(k)
    FROM vault.secrets CROSS JOIN LATERAL jsonb_object_keys(data) k;
-- After the bulk insert, so that it does not queue a check for every row.
ALTER TABLE vault.field_terms ADD FOREIGN KEY (document_id) REFERENCES vault.secrets(document_id) ON DELETE CASCADE;
CREATE INDEX field_terms_document ON vault.field_terms(document_id);

CREATE OR REPLACE FUNCTION context.search_set_languages(p_languages regconfig[])
 RETURNS bigint
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'context', 'pg_temp'
AS $function$
DECLARE
  v_documents BIGINT;
  v_start TIMESTAMPTZ := clock_timestamp();
  v_limit INTERVAL := current_setting('lock_timeout');
BEGIN
  IF p_languages IS NULL
     OR cardinality(p_languages) > 8
     OR EXISTS (SELECT 1 FROM unnest(p_languages) AS c WHERE c IS NULL OR c::OID = 'simple'::REGCONFIG::OID)
     OR cardinality(p_languages) <> (SELECT count(DISTINCT c::OID) FROM unnest(p_languages) AS c) THEN
    RAISE EXCEPTION 'search languages must be at most 8 distinct text search configurations other than simple'
      USING ERRCODE = '22023';
  END IF;

  -- A save that is in progress would keep the words of the old languages. EXCLUSIVE also waits
  -- for one that has only locked its row. Saves take these locks in any order, so never wait for
  -- one while holding another: let go of all and try again. Changed pages also enter the queue.
  LOOP
    BEGIN
      LOCK TABLE context.documents IN EXCLUSIVE MODE;
      LOCK TABLE vault.file_pages, vault.secrets, context.embedding_work IN EXCLUSIVE MODE NOWAIT;
      EXIT;
    EXCEPTION WHEN lock_not_available THEN
      IF v_limit > '0' AND clock_timestamp() >= v_start + v_limit THEN RAISE; END IF;
    END;
    PERFORM pg_sleep(0.05);
  END LOOP;
  UPDATE context.search_settings SET languages = p_languages;

  -- Rewrites search_tsv only: trg_documents_before_write sees no meaningful change (version,
  -- updated_at and the audit log stay untouched) and trg_documents_search_vocab_update refills the
  -- vocabulary.
  TRUNCATE context.search_vocab;
  UPDATE context.documents SET search_tsv = context.search_vector(title, tags || search_aliases, body);
  GET DIAGNOSTICS v_documents = ROW_COUNT;
  UPDATE vault.file_pages SET terms = context.page_vector(body);
  UPDATE vault.field_terms SET terms = context.page_vector(name);
  UPDATE context.title_terms t SET terms = context.page_vector(d.title) || $t$' ':1$t$
    FROM context.documents d WHERE d.id = t.document_id;
  RETURN v_documents;
END;
$function$;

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
  ), configs AS (
    SELECT 'simple'::regconfig AS cfg UNION SELECT unnest(languages) FROM context.search_settings
  ), asked AS MATERIALIZED (
    -- The name must supply a word that no language ignores.
    SELECT string_agg(DISTINCT quote_literal(l.lexeme),' | ')::tsquery AS any_word
    FROM unnest(string_to_array(needle,' ')) w CROSS JOIN configs
    CROSS JOIN LATERAL unnest(to_tsvector(cfg,w)) l
    WHERE NOT EXISTS (SELECT FROM configs c WHERE to_tsvector(c.cfg,w)=''::tsvector)
  )
  SELECT d.id,'secret_field'::text,NULL::uuid,n.name,NULL::integer,NULL::text
  FROM visible d JOIN vault.field_terms n ON n.document_id=d.id
  JOIN context.title_terms t ON t.document_id=d.id
  WHERE strpos(n.normalized,needle)>0
     OR (n.terms @@ (SELECT any_word FROM asked) AND (t.terms||n.terms) @@ query)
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
REVOKE ALL ON FUNCTION context.grant_static_roles(), context.secret_field_names(uuid),
  vault.update_field_terms() FROM PUBLIC;
SELECT context.grant_static_roles();
