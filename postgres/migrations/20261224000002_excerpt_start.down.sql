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
