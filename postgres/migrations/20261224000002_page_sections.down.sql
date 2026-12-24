DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_page_sections() RENAME TO grant_static_roles;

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
           'excerpt',context.page_excerpt(p.body,q)))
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
        SELECT extractor,page_no,body FROM vault.file_pages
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

CREATE OR REPLACE FUNCTION context.page_excerpt(body text,q text) RETURNS text
LANGUAGE plpgsql STABLE SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    norm text := context.search_norm(q);
    flat text := lower(public.unaccent(body));
    cfgs regconfig[] := ARRAY['simple'::regconfig] || (SELECT languages FROM context.search_settings);
    words text;
    pos integer;
    hit integer := regexp_instr(flat,'\m'||replace(norm,' ','[^[:alnum:]]+')||'\M');
BEGIN
    IF hit=0 THEN
        SELECT string_agg(DISTINCT l.lexeme,'|') INTO words
        FROM unnest(string_to_array(norm,' ')) w CROSS JOIN unnest(cfgs) cfg
        CROSS JOIN LATERAL unnest(to_tsvector(cfg,w)) l
        WHERE NOT EXISTS (SELECT FROM unnest(cfgs) c WHERE to_tsvector(c,w)=''::tsvector);
        hit := coalesce(regexp_instr(flat,'\m('||words||')'),0);
    END IF;
    -- Removing accents can lengthen text, such as one letter becoming two.
    -- Step back by the difference to find the same place in the original.
    pos := least(hit,length(body));
    IF length(flat)<>length(body) THEN
        FOR i IN 1..3 LOOP
            pos := greatest(0,pos-length(public.unaccent(left(body,pos)))+hit);
        END LOOP;
    END IF;
    RETURN btrim(regexp_replace(substr(body,greatest(1,pos-60),200),'\s+',' ','g'));
END;
$$;

DROP FUNCTION context.page_excerpt(text,text,tsvector[]);
DROP TRIGGER set_page_sections ON vault.file_pages;
DROP FUNCTION vault.set_page_sections();
ALTER TABLE vault.file_pages DROP COLUMN sections;
