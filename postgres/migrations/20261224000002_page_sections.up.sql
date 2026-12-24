-- A text file is stored as one page and can be very long. Keep the words of
-- each part, so an excerpt reads only the part that matches best. They live
-- on the page, so they share its policies and purge. Matching is unchanged.
ALTER TABLE vault.file_pages ADD COLUMN sections tsvector[];

-- Sections start every 8,000 characters and overlap by 200, so words on a
-- border stay together in one of them. page_excerpt relies on both numbers.
CREATE FUNCTION vault.set_page_sections() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    NEW.sections := CASE WHEN length(NEW.body)>8200 THEN ARRAY(
        SELECT context.page_vector(substr(NEW.body,n*8000+1,8200))
        FROM generate_series(0,(length(NEW.body)-201)/8000) n ORDER BY n) END;
    RETURN NEW;
END;
$$;
-- A language change rewrites terms, and the sections hold the same stems.
CREATE TRIGGER set_page_sections BEFORE INSERT OR UPDATE OF body,terms ON vault.file_pages
    FOR EACH ROW EXECUTE FUNCTION vault.set_page_sections();
UPDATE vault.file_pages SET terms=terms WHERE length(body)>8200;

-- Show the words together, else a whole word, else the start of a word.
-- Skip words that any language ignores.
CREATE FUNCTION context.page_excerpt(body text,q text,sections tsvector[]) RETURNS text
LANGUAGE plpgsql STABLE SET search_path=pg_catalog,pg_temp SET client_min_messages=warning AS $$
DECLARE
    norm text := context.search_norm(q);
    cfgs regconfig[] := ARRAY['simple'::regconfig] || (SELECT languages FROM context.search_settings);
    words text[] := ARRAY(
        SELECT DISTINCT l.lexeme
        FROM unnest(string_to_array(norm,' ')) w CROSS JOIN unnest(cfgs) cfg
        CROSS JOIN LATERAL unnest(to_tsvector(cfg,w)) l
        WHERE NOT EXISTS (SELECT FROM unnest(cfgs) c WHERE to_tsvector(c,w)=''::tsvector));
    pattern text := nullif(array_to_string(words,'|'),'');
    together tsquery := phraseto_tsquery('simple',norm);
    every tsquery := context.page_query(q);
    part text := body;
    best integer;
    flat text;
    pos integer;
    hit integer;
BEGIN
    IF sections IS NOT NULL THEN
        -- Choose first. Cutting inside this query would read every section.
        SELECT s.n INTO best FROM unnest(sections) WITH ORDINALITY s(terms,n)
        ORDER BY s.terms @@ together DESC,s.terms @@ every DESC,
            tsvector_to_array(s.terms) && words DESC,s.n LIMIT 1;
        part := substr(body,greatest(1,(best-1)*8000-59),8460);
    END IF;
    flat := lower(public.unaccent(part));
    hit := coalesce(
        nullif(regexp_instr(flat,'\m'||replace(norm,' ','[^[:alnum:]]+')||'\M'),0),
        nullif(regexp_instr(flat,'\m('||pattern||')\M'),0),
        regexp_instr(flat,'\m('||pattern||')'),0);
    -- Removing accents can lengthen text, such as one letter becoming two.
    -- Step back by the difference to find the same place in the original.
    pos := least(hit,length(part));
    IF length(flat)<>length(part) THEN
        FOR i IN 1..3 LOOP
            pos := greatest(0,pos-length(public.unaccent(left(part,pos)))+hit);
        END LOOP;
    END IF;
    RETURN btrim(regexp_replace(substr(part,greatest(1,pos-60),200),'\s+',' ','g'));
END;
$$;
-- Servers from before this migration keep calling the old form.
CREATE OR REPLACE FUNCTION context.page_excerpt(body text,q text) RETURNS text
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT context.page_excerpt(body,q,NULL)
$$;
REVOKE ALL ON FUNCTION context.page_excerpt(text,text,tsvector[]),vault.set_page_sections() FROM PUBLIC;

CREATE OR REPLACE FUNCTION context.keyword_evidence(doc uuid, hints jsonb, q text, ver integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE STRICT
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
DECLARE
    query tsquery;
    needle text := nullif(context.search_norm(q),'');
    matches jsonb;
BEGIN
    IF NOT (hints @> '[{"kind":"file"}]') THEN RETURN hints; END IF;
    IF NOT (has_schema_privilege(current_user,'vault','USAGE') AND
        context.has_scope('vault:read') AND context.has_scope('context:read')) THEN RETURN NULL; END IF;
    query := context.page_query(q);
    -- Resolve JSON casts before the RLS barriers so the file and page
    -- primary keys can be probed with typed parameters.
    WITH refs AS MATERIALIZED (
        SELECT hint,n,(hint->>'file_id')::uuid AS fid,
               (hint->>'extractor')::integer AS ext,(hint->>'page')::integer AS pg
        FROM jsonb_array_elements(hints) WITH ORDINALITY AS h(hint,n)
    )
    SELECT jsonb_agg(CASE WHEN hint->>'kind'<>'file' THEN hint ELSE
        jsonb_strip_nulls(jsonb_build_object('kind','file','file_id',f.id,'filename',f.filename,
           'page',CASE WHEN p.extractor=ver THEN p.page_no END,
           'excerpt',context.page_excerpt(p.body,q,p.sections)))
        END ORDER BY n) INTO matches
    FROM refs
    LEFT JOIN LATERAL (
        -- Probe by unique file ID first. Putting document_id in this
        -- subquery can repeat the parent's file scan for every hint.
        SELECT id,document_id,filename,description,checksum FROM vault.files
        WHERE hint->>'kind'='file' AND id=refs.fid
          AND archived_at IS NULL AND NOT is_secret LIMIT 1
    ) f ON f.document_id=doc
    LEFT JOIN LATERAL (
        SELECT extractor,page_no,body,sections FROM vault.file_pages
        WHERE file_id=f.id AND checksum=f.checksum AND extractor=refs.ext
          AND page_no=refs.pg AND terms @@ query LIMIT 1
    ) p ON true
    -- A page can change without a new file checksum, and a rename or
    -- description edit need not change the parent version. Recheck the
    -- current metadata only when there is no live passage to show.
    WHERE hint->>'kind'<>'file' OR (f.id IS NOT NULL AND (
        p.page_no IS NOT NULL OR strpos(context.search_norm(f.filename),needle)>0
        OR strpos(context.search_norm(f.description),needle)>0
    ));
    RETURN matches;
END;
$function$;

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_page_sections;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM context.grant_roles_before_page_sections();
    IF to_regrole('myctx_vault') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION context.page_excerpt(text,text,tsvector[]) TO myctx_vault;
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
