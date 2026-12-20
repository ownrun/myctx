-- Only the final page needs this map. The parent key is the lookup index.
-- Word sets disclose document content and follow the live parent read policy.
CREATE TABLE context.preview_passages (
    document_id uuid PRIMARY KEY REFERENCES context.documents(id) ON DELETE CASCADE,
    languages regconfig[] NOT NULL,
    starts integer[] NOT NULL,
    words tsvector[] NOT NULL,
    CHECK (cardinality(starts) = cardinality(words) + 1)
);
ALTER TABLE context.preview_passages ENABLE ROW LEVEL SECURITY;
ALTER TABLE context.preview_passages FORCE ROW LEVEL SECURITY;
CREATE POLICY maintain_passages ON context.preview_passages TO CURRENT_USER USING (true);
CREATE POLICY read_passages ON context.preview_passages FOR SELECT USING (
    EXISTS (SELECT FROM context.documents d WHERE d.id = document_id)
);

-- Use the raw text and configurations consumed by search_headline. Positions
-- in the normalized, concatenated document vector are not character offsets.
-- starts includes an exclusive end sentinel. A NULL map means use the
-- original headline path, including for long tokens without a safe break.
CREATE FUNCTION context.make_preview_passages(doc uuid, body text, configs regconfig[])
RETURNS context.preview_passages LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    src text := left(body, 25000);
    n integer := length(src);
    pos integer := 1;
    boundary integer;
    block_text text;
    cfg regconfig;
    lexemes tsvector;
    result context.preview_passages;
BEGIN
    -- Literal headline delimiters make the success check ambiguous.
    -- A whitespace break could also split markup inside a tag.
    IF n <= 6400 OR strpos(src, '**') > 0 OR strpos(src, '<') > 0 THEN RETURN NULL; END IF;
    -- Custom parsers and dictionaries can recognize a multiword synonym
    -- across a boundary. Only use built-in configurations and dictionaries.
    IF EXISTS (
        SELECT FROM pg_ts_config c
        JOIN pg_ts_config_map cm ON cm.mapcfg = c.oid
        JOIN pg_ts_dict d ON d.oid = cm.mapdict
        WHERE c.oid = ANY ((configs || ARRAY['simple'::regconfig])::oid[])
          AND (c.cfgnamespace <> 'pg_catalog'::regnamespace
               OR d.dictnamespace <> 'pg_catalog'::regnamespace)
    ) THEN RETURN NULL; END IF;
    result.document_id := doc;
    result.languages := configs;
    result.starts := ARRAY[1];
    WHILE pos <= n LOOP
        IF n - pos < 1800 THEN
            boundary := n + 1;
        ELSE
            -- Bound the regex input too. A start position alone still makes
            -- the regex engine process the entire prefix for every block.
            boundary := regexp_instr(substr(src, pos + 1599, 201), '[[:space:]]');
            IF boundary = 0 THEN RETURN NULL; END IF;
            boundary := pos + 1599 + boundary;
        END IF;
        block_text := substr(src, pos, boundary - pos);
        lexemes := to_tsvector('simple', block_text);
        -- Only interior blocks can pad a window away from the document
        -- edge. Require at least MaxWords tokens there, even on sparse text.
        IF pos > 1 AND boundary <= n AND
           (SELECT coalesce(sum(cardinality(positions)), 0) FROM unnest(lexemes)) < 22
        THEN RETURN NULL; END IF;
        lexemes := strip(lexemes);
        FOREACH cfg IN ARRAY configs LOOP
            lexemes := lexemes || strip(to_tsvector(cfg, block_text));
        END LOOP;
        result.words := array_append(result.words, lexemes);
        result.starts := array_append(result.starts, boundary);
        pos := boundary;
    END LOOP;
    RETURN result;
END;
$$;

-- Body changes and the explicit SET search_tsv in search_set_languages
-- maintain the same derived data. PostgreSQL UPDATE OF ignores assignments
-- made by the before-write trigger for title, alias and tag edits.
CREATE FUNCTION context.refresh_preview_passages() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    m context.preview_passages;
BEGIN
    m := context.make_preview_passages(NEW.id, NEW.body,
        (SELECT languages FROM context.search_settings));
    IF m.document_id IS NOT NULL THEN
        INSERT INTO context.preview_passages VALUES (m.*)
        ON CONFLICT (document_id) DO UPDATE SET
            languages = excluded.languages, starts = excluded.starts, words = excluded.words;
    ELSIF TG_OP = 'UPDATE' THEN
        DELETE FROM context.preview_passages WHERE document_id = NEW.id;
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER index_preview_passages AFTER INSERT OR UPDATE OF search_tsv
ON context.documents FOR EACH ROW WHEN (octet_length(NEW.body) > 6400)
EXECUTE FUNCTION context.refresh_preview_passages();
CREATE TRIGGER update_preview_passages AFTER UPDATE OF body ON context.documents
FOR EACH ROW WHEN (greatest(octet_length(OLD.body), octet_length(NEW.body)) > 6400
    AND left(OLD.body, 25000) IS DISTINCT FROM left(NEW.body, 25000))
EXECUTE FUNCTION context.refresh_preview_passages();

INSERT INTO context.preview_passages
SELECT m.* FROM context.documents d
CROSS JOIN LATERAL context.make_preview_passages(
    d.id, d.body, (SELECT languages FROM context.search_settings)) m
WHERE octet_length(d.body) > 6400 AND m.document_id IS NOT NULL;

-- search_candidates supplies a disjunction of all expanded positive lexemes.
-- Include every matching block, plus a whole block on either side for context.
-- Wide spans, missing maps and configuration changes use the original input.
CREATE FUNCTION context.preview_window(body text, terms tsquery, configs regconfig[],
                                       m context.preview_passages)
RETURNS text LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    lo integer;
    hi integer;
BEGIN
    IF m.document_id IS NULL OR m.languages IS DISTINCT FROM configs THEN RETURN NULL; END IF;
    FOR i IN 1..cardinality(m.words) LOOP
        IF m.words[i] @@ terms THEN
            lo := coalesce(lo, i);
            hi := i;
            IF hi > lo + 1 THEN RETURN NULL; END IF;
        END IF;
    END LOOP;
    -- An empty string distinguishes a proven miss from an unusable map.
    IF lo IS NULL THEN RETURN ''; END IF;
    lo := m.starts[greatest(1, lo - 1)];
    hi := m.starts[least(cardinality(m.starts), hi + 2)];
    IF hi - lo >= m.starts[cardinality(m.starts)] - 1 THEN RETURN NULL; END IF;
    RETURN substr(body, lo, hi - lo);
END;
$$;

CREATE FUNCTION context.document_headline(body text, terms tsquery, configs regconfig[],
                                          m context.preview_passages)
RETURNS text LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    fragment text;
BEGIN
    fragment := context.preview_window(body, terms, configs, m);
    IF fragment = '' THEN
        RETURN regexp_replace(left(body, 240), '\s+', ' ', 'g');
    END IF;
    IF fragment IS NOT NULL THEN
        fragment := context.search_headline(fragment, terms, configs);
        IF strpos(fragment, '**') > 0 THEN RETURN fragment; END IF;
    END IF;
    RETURN context.search_headline(body, terms, configs);
END;
$$;

CREATE OR REPLACE FUNCTION context.search(p_query text DEFAULT NULL::text, p_space text DEFAULT NULL::text, p_tags text[] DEFAULT NULL::text[], p_include_archived boolean DEFAULT false, p_limit integer DEFAULT 10)
 RETURNS TABLE(id uuid, space text, title text, snippet text, tags text[], external_key text, starts_on timestamp with time zone, ends_on timestamp with time zone, version integer, updated_at timestamp with time zone, updated_by text, score double precision, match_type text)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT i.id, i.space, i.title,
         CASE WHEN c.terms IS NULL THEN left(regexp_replace(i.body, '\s+', ' ', 'g'), 240)
              ELSE context.document_headline(i.body, c.terms, (SELECT languages FROM context.search_settings), b.passages)
         END, i.tags, i.external_key, i.starts_on, i.ends_on, i.version, i.updated_at,
         i.updated_by, c.score, c.match_type
  FROM context.search_candidates(p_query,p_space,p_tags,p_include_archived,p_limit) WITH ORDINALITY c
  JOIN context.documents i ON i.id=c.id
  LEFT JOIN LATERAL (
      SELECT m AS passages FROM context.preview_passages m
      WHERE m.document_id=i.id AND c.terms IS NOT NULL LIMIT 1
  ) b ON true
  ORDER BY c.ordinality
$$;

REVOKE ALL ON FUNCTION context.make_preview_passages(uuid,text,regconfig[]),
    context.refresh_preview_passages(),
    context.preview_window(text,tsquery,regconfig[],context.preview_passages),
    context.document_headline(text,tsquery,regconfig[],context.preview_passages) FROM PUBLIC;

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_preview_passages;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM context.grant_roles_before_preview_passages();
    IF to_regrole('myctx_user') IS NOT NULL THEN
        GRANT SELECT ON context.preview_passages TO myctx_user;
        GRANT EXECUTE ON FUNCTION
            context.preview_window(text,tsquery,regconfig[],context.preview_passages),
            context.document_headline(text,tsquery,regconfig[],context.preview_passages) TO myctx_user;
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
