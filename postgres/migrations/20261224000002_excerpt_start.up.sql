-- Look for the excerpt near the start of a page before reading all of it.
-- A text file is one page and can be very long.
CREATE OR REPLACE FUNCTION context.page_excerpt(body text,q text) RETURNS text
LANGUAGE plpgsql STABLE SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    norm text := context.search_norm(q);
    cfgs regconfig[] := ARRAY['simple'::regconfig] || (SELECT languages FROM context.search_settings);
    words text;
    part text;
    flat text;
    pos integer;
    hit integer := 0;
BEGIN
    SELECT string_agg(DISTINCT l.lexeme,'|') INTO words
    FROM unnest(string_to_array(norm,' ')) w CROSS JOIN unnest(cfgs) cfg
    CROSS JOIN LATERAL unnest(to_tsvector(cfg,w)) l
    WHERE NOT EXISTS (SELECT FROM unnest(cfgs) c WHERE to_tsvector(c,w)=''::tsvector);
    FOREACH part IN ARRAY ARRAY[left(body,20000),NULL] LOOP
        part := coalesce(part,body);
        flat := lower(public.unaccent(part));
        -- Prefer the words together, then a whole word, then its beginning.
        hit := coalesce(
            nullif(regexp_instr(flat,'\m'||replace(norm,' ','[^[:alnum:]]+')||'\M'),0),
            nullif(regexp_instr(flat,'\m('||words||')\M'),0),
            regexp_instr(flat,'\m('||words||')'),0);
        EXIT WHEN hit>0;
    END LOOP;
    -- Removing accents can lengthen text, such as one letter becoming two.
    -- Step back by the difference to find the same place in the original.
    pos := least(hit,length(part));
    IF length(flat)<>length(part) THEN
        FOR i IN 1..3 LOOP
            pos := greatest(0,pos-length(public.unaccent(left(part,pos)))+hit);
        END LOOP;
    END IF;
    RETURN btrim(regexp_replace(substr(body,greatest(1,pos-60),200),'\s+',' ','g'));
END;
$$;
