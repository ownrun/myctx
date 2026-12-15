-- RFC 0009: search ranking rework using built-in full-text search, pg_trgm and unaccent only.
--
--   1. context.search_settings: the deployment's search languages, each a PostgreSQL text search
--      configuration (parser + dictionaries: stop words, stemmer, synonyms). No language is named
--      in this migration; the initial value is the database's default_text_search_config.
--   2. context.search_norm / context.search_vector: one text normalisation shared by the index
--      trigger and the query path (case, accents, URLs / emails / identifiers split into words),
--      then one vector per configured language next to the unstemmed 'simple' one.
--   3. context.search_vocab + context.my_search_expansions: typo and prefix expansion of query
--      words. The vocabulary is global, so app roles get no grant on it; the SECURITY DEFINER
--      helper returns only words that occur in an item the caller can read.
--   4. context.search: same signature, filters, browse mode and output columns; ranking is one
--      per-word scorer (rarity x ts_rank x share of the query matched) over rows that passed
--      row-level security once.
--
-- context.items.search_text and idx_items_search_trgm are no longer read by context.search but
-- stay maintained so that the down migration only has to restore functions and search_tsv.

-- ============================================================================
-- 1. Search languages (deployment-wide setting)
-- ============================================================================

CREATE TABLE context.search_settings (
  singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
  languages REGCONFIG[] NOT NULL DEFAULT '{}'
);

COMMENT ON TABLE context.search_settings IS
  'One row. languages lists the text search configurations applied on top of the unstemmed simple one. Change it only through context.search_set_languages, which recomputes the index.';

REVOKE ALL ON TABLE context.search_settings FROM PUBLIC;

-- Not sensitive: readable by any role that is granted SELECT. No write policy, so only the owner
-- (through context.search_set_languages) can change it.
ALTER TABLE context.search_settings ENABLE ROW LEVEL SECURITY;
CREATE POLICY rls_search_settings_select ON context.search_settings FOR SELECT USING (TRUE);

-- Start from what this database was initialised with (derived from its locale by initdb).
INSERT INTO context.search_settings (languages)
SELECT CASE
  WHEN c.cfgname IS NULL OR c.cfgname = 'simple' THEN '{}'::REGCONFIG[]
  ELSE ARRAY[c.oid::REGCONFIG]
END
FROM (SELECT pg_catalog.get_current_ts_config()::OID AS oid) d
LEFT JOIN pg_catalog.pg_ts_config c ON c.oid = d.oid;

-- ============================================================================
-- 2. Normalisation helpers
-- ============================================================================

CREATE FUNCTION context.search_norm(p_text TEXT)
RETURNS TEXT
LANGUAGE sql STABLE PARALLEL SAFE
SET search_path = pg_catalog, public, pg_temp AS $$
  SELECT btrim(regexp_replace(lower(public.unaccent(COALESCE(p_text, ''))), '[^[:alnum:]]+', ' ', 'g'));
$$;

COMMENT ON FUNCTION context.search_norm(TEXT) IS
  'Search text normalisation shared by context.search_vector and context.search. Changing it requires recomputing context.items.search_tsv.';

CREATE FUNCTION context.search_vector(p_title TEXT, p_tags TEXT[], p_body TEXT)
RETURNS TSVECTOR
LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, context, pg_temp AS $$
DECLARE
  v_title TEXT := context.search_norm(p_title);
  v_body  TEXT := context.search_norm(left(p_body, 250000));
  v_cfg   REGCONFIG;
  v_tsv   TSVECTOR;
BEGIN
  v_tsv := setweight(to_tsvector('simple', v_title), 'A')
        || setweight(to_tsvector('simple', context.search_norm(array_to_string(p_tags, ' '))), 'B')
        || setweight(to_tsvector('simple', v_body), 'C');
  FOREACH v_cfg IN ARRAY (SELECT s.languages FROM context.search_settings s) LOOP
    v_tsv := v_tsv
          || setweight(to_tsvector(v_cfg, v_title), 'A')
          || setweight(to_tsvector(v_cfg, v_body), 'C');
  END LOOP;
  RETURN v_tsv;
END;
$$;

REVOKE ALL ON FUNCTION context.search_norm(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION context.search_vector(TEXT, TEXT[], TEXT) FROM PUBLIC;

-- ============================================================================
-- 3. Vocabulary for typo and prefix expansion
-- ============================================================================

CREATE TABLE context.search_vocab (
  word TEXT NOT NULL
);

COMMENT ON TABLE context.search_vocab IS
  'Every search lexeme of every item. Global across users: read only through context.my_search_expansions. Insert-only; a stale word matches no visible item and is ignored.';

-- Deliberately not unique: a unique index would make concurrent writers of the same new word wait
-- on each other (lock timeouts, and deadlocks in multi-item transactions). A rare duplicate row
-- from two concurrent first inserts is harmless; readers group by word.
CREATE INDEX idx_search_vocab_word ON context.search_vocab (word);
CREATE INDEX idx_search_vocab_trgm ON context.search_vocab USING GIN (word public.gin_trgm_ops);

-- No policies on purpose: even a mistaken table grant exposes nothing to non-owner roles.
ALTER TABLE context.search_vocab ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE context.search_vocab FROM PUBLIC;

-- SECURITY DEFINER functions list pg_temp last: temporary relations and types are otherwise
-- searched first, and a caller-made temp type would run the caller's code as the owner.
CREATE FUNCTION context.trg_items_search_vocab()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context, pg_temp AS $$
BEGIN
  INSERT INTO context.search_vocab (word)
  SELECT l.lexeme
  FROM unnest(NEW.search_tsv) AS l
  WHERE length(l.lexeme) BETWEEN 3 AND 40
    -- search_tsv can be written directly by an UPDATE that leaves title, tags and body alone;
    -- only plain words may reach the helper's tsquery casts.
    AND l.lexeme ~ '^[[:alnum:]]+$'
    AND NOT EXISTS (SELECT 1 FROM context.search_vocab v WHERE v.word = l.lexeme);
  RETURN NULL;
END;
$$;

REVOKE ALL ON FUNCTION context.trg_items_search_vocab() FROM PUBLIC;

CREATE TRIGGER trg_items_search_vocab_insert
  AFTER INSERT ON context.items
  FOR EACH ROW EXECUTE FUNCTION context.trg_items_search_vocab();

CREATE TRIGGER trg_items_search_vocab_update
  AFTER UPDATE ON context.items
  FOR EACH ROW WHEN (NEW.search_tsv IS DISTINCT FROM OLD.search_tsv)
  EXECUTE FUNCTION context.trg_items_search_vocab();

-- Caller-scoped: every returned word occurs in at least one item the acting user can read, and
-- the cut is taken after that check, so words of unreadable items never change a result.
-- The check mirrors the select policies on context.items: the context:read scope
-- (rls_items_scope_select) and context.my_item_access() (rls_items_select without its pre-ACL
-- created_by branch), so the helper can only be stricter than the policies.
CREATE FUNCTION context.my_search_expansions(p_word TEXT)
RETURNS TABLE (word TEXT, weight REAL)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, context, pg_temp
SET pg_trgm.similarity_threshold = 0.4 AS $$
DECLARE
  v_word  TEXT := left(COALESCE(p_word, ''), 40);
  v_forms TEXT;
BEGIN
  IF v_word !~ '^[[:alnum:]]{3,}$' OR NOT context.has_scope('context:read') THEN
    RETURN;
  END IF;

  -- The word as written plus its stem in every configured language.
  SELECT string_agg(DISTINCT '''' || f.lex || '''', ' | ') INTO v_forms
  FROM (
    SELECT v_word AS lex
    UNION ALL
    SELECT l.lexeme
    FROM context.search_settings s
    CROSS JOIN LATERAL unnest(s.languages) AS c(cfg)
    CROSS JOIN LATERAL unnest(to_tsvector(c.cfg, v_word)) AS l
  ) f
  WHERE f.lex ~ '^[[:alnum:]]+$';

  -- A word some readable item contains is not a typo: no expansion.
  IF EXISTS (
    SELECT 1
    FROM context.items i
    WHERE i.search_tsv @@ v_forms::pg_catalog.tsquery
      AND context.my_item_access(i.id) >= 1
  ) THEN
    RETURN;
  END IF;

  RETURN QUERY
  WITH cand AS (
    SELECT v.word AS cw, max(public.similarity(v.word, v_word))::REAL AS wt
    FROM context.search_vocab v
    WHERE v.word OPERATOR(public.%) v_word
    GROUP BY v.word
  )
  SELECT c.cw, c.wt
  FROM cand c
  WHERE EXISTS (
    SELECT 1
    FROM context.items i
    WHERE i.search_tsv @@ ('''' || c.cw || '''')::pg_catalog.tsquery
      AND context.my_item_access(i.id) >= 1
  )
  ORDER BY c.wt DESC, c.cw
  LIMIT 8;
END;
$$;

REVOKE ALL ON FUNCTION context.my_search_expansions(TEXT) FROM PUBLIC;

-- ============================================================================
-- 4. Unified search
-- ============================================================================

CREATE OR REPLACE FUNCTION context.search(
  p_query            TEXT DEFAULT NULL,
  p_space            TEXT DEFAULT NULL,
  p_tags             TEXT[] DEFAULT NULL,
  p_include_archived BOOLEAN DEFAULT FALSE,
  p_limit            INTEGER DEFAULT 10
)
RETURNS TABLE (
  id           UUID,
  space        TEXT,
  title        TEXT,
  snippet      TEXT,
  tags         TEXT[],
  external_key TEXT,
  starts_on    TIMESTAMPTZ,
  ends_on      TIMESTAMPTZ,
  version      INTEGER,
  updated_at   TIMESTAMPTZ,
  updated_by   TEXT,
  score        DOUBLE PRECISION,
  match_type   TEXT
)
LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = context, public, pg_catalog AS $$
DECLARE
  v_query TEXT := NULLIF(btrim(COALESCE(p_query, '')), '');
  v_space TEXT := NULLIF(lower(btrim(COALESCE(p_space, ''))), '');
  v_tags  TEXT[];
  v_limit INTEGER := GREATEST(1, LEAST(COALESCE(p_limit, 10), 100));
  -- The unstemmed configuration first, then the deployment's languages.
  v_cfgs  REGCONFIG[] := ARRAY['simple'::REGCONFIG] || (SELECT s.languages FROM context.search_settings s);
  v_cfg   REGCONFIG;
  v_rest  TEXT;
  v_norm  TEXT;
  v_term  TEXT;
  v_part  TSQUERY;
  v_req   TSQUERY;  -- every "quoted phrase" must match
  v_neg   TSQUERY;  -- any -excluded term removes the item
  r       RECORD;
BEGIN
  IF p_tags IS NOT NULL AND cardinality(p_tags) > 0 THEN
    v_tags := NULLIF(ARRAY(SELECT DISTINCT lower(btrim(t)) FROM unnest(p_tags) AS t WHERE btrim(t) <> ''), '{}'::TEXT[]);
  END IF;

  IF v_query IS NULL THEN
    RETURN QUERY
    SELECT
      i.id, i.space, i.title, left(regexp_replace(i.body, '\s+', ' ', 'g'), 240),
      i.tags, i.external_key, i.starts_on, i.ends_on, i.version, i.updated_at, i.updated_by,
      1.0::DOUBLE PRECISION, 'filter'::TEXT
    FROM context.items i
    WHERE (p_include_archived OR i.archived_at IS NULL)
      AND (v_space IS NULL OR i.space = v_space OR EXISTS (
            SELECT 1 FROM context.item_circles ic WHERE ic.item_id = i.id AND ic.circle = v_space
          ))
      AND (v_tags  IS NULL OR i.tags @> v_tags)
    ORDER BY i.updated_at DESC
    LIMIT v_limit;
    RETURN;
  END IF;

  v_query := left(v_query, 2000);

  -- -word and -"a phrase" exclude; a dash inside a word (EB-1A) or on its own does not.
  FOR r IN
    SELECT COALESCE(m[1], m[2]) AS term
    FROM regexp_matches(v_query, '(?:^|\s)-(?:"([^"]*)"|([^\s"]+))', 'g') AS m
  LOOP
    v_term := context.search_norm(r.term);
    CONTINUE WHEN v_term = '';
    FOREACH v_cfg IN ARRAY v_cfgs LOOP
      v_part := phraseto_tsquery(v_cfg, v_term);
      IF numnode(v_part) > 0 THEN
        v_neg := CASE WHEN v_neg IS NULL THEN v_part ELSE v_neg || v_part END;
      END IF;
    END LOOP;
  END LOOP;
  v_rest := regexp_replace(v_query, '(?:^|\s)-(?:"[^"]*"|[^\s"]+)', ' ', 'g');

  FOR r IN
    SELECT m[1] AS term FROM regexp_matches(v_rest, '"([^"]+)"', 'g') AS m
  LOOP
    v_term := context.search_norm(r.term);
    CONTINUE WHEN v_term = '';
    v_part := NULL;
    FOREACH v_cfg IN ARRAY v_cfgs LOOP
      IF numnode(phraseto_tsquery(v_cfg, v_term)) > 0 THEN
        v_part := CASE WHEN v_part IS NULL THEN phraseto_tsquery(v_cfg, v_term)
                       ELSE v_part || phraseto_tsquery(v_cfg, v_term) END;
      END IF;
    END LOOP;
    IF v_part IS NOT NULL THEN
      v_req := CASE WHEN v_req IS NULL THEN v_part ELSE v_req && v_part END;
    END IF;
  END LOOP;

  -- Words outside quotes are matched any-of, which also covers OR between them.
  v_norm := context.search_norm(v_rest);
  IF v_norm = '' THEN
    RETURN;
  END IF;

  RETURN QUERY
  WITH u0 AS (
    SELECT t.w, min(t.ord) AS ord
    FROM regexp_split_to_table(v_norm, ' ') WITH ORDINALITY AS t(w, ord)
    WHERE t.w <> '' AND length(t.w) <= 40
    GROUP BY t.w
  ),
  u1 AS (
    -- A word is a stop word when a configured language discards it.
    SELECT u0.w, u0.ord,
           EXISTS (SELECT 1 FROM unnest(v_cfgs) AS c(cfg) WHERE to_tsvector(c.cfg, u0.w) = ''::TSVECTOR) AS stop
    FROM u0
  ),
  u AS MATERIALIZED (
    -- Stop words go, unless the query has nothing else.
    SELECT u1.w, u1.ord
    FROM u1
    WHERE NOT u1.stop OR NOT EXISTS (SELECT 1 FROM u1 x WHERE NOT x.stop)
    ORDER BY u1.ord
    LIMIT 24
  ),
  terms AS MATERIALIZED (
    SELECT x.ord, x.lex, max(x.wt) AS wt, bool_or(x.direct) AS direct
    FROM (
      -- The word as written and its stem in every configured language.
      SELECT u.ord, u.w AS lex, 1.0::REAL AS wt, TRUE AS direct FROM u
      UNION ALL
      SELECT u.ord, s.lexeme, 1.0::REAL, TRUE
      FROM u
      CROSS JOIN LATERAL unnest(v_cfgs) AS c(cfg)
      CROSS JOIN LATERAL unnest(to_tsvector(c.cfg, u.w)) AS s
      UNION ALL
      SELECT u.ord, e.word, e.weight, FALSE
      FROM u CROSS JOIN LATERAL context.my_search_expansions(u.w) AS e
    ) x
    WHERE x.lex ~ '^[[:alnum:]]+$'
    GROUP BY x.ord, x.lex
  ),
  tq AS MATERIALIZED (
    SELECT t.ord, ('''' || t.lex || '''')::TSQUERY AS tsq, t.wt, t.direct FROM terms t
  ),
  hq AS MATERIALIZED (
    SELECT
      (SELECT string_agg(DISTINCT '''' || t.lex || '''', ' | ')::TSQUERY FROM terms t) AS any_q,
      (SELECT string_agg('(' || o.q || ')', ' & ')::TSQUERY
       FROM (SELECT string_agg('''' || t.lex || '''', ' | ') AS q
             FROM terms t WHERE t.direct GROUP BY t.ord) o) AS all_q,
      (SELECT count(*) FROM u) AS n_words
  ),
  -- Row-level security is evaluated once per row here; the scoring below reads only this CTE.
  vis AS MATERIALIZED (
    SELECT i.id, i.updated_at,
           CASE WHEN i.search_tsv @@ hq.any_q THEN i.search_tsv END AS tsv
    FROM context.items i
    CROSS JOIN hq
    WHERE (p_include_archived OR i.archived_at IS NULL)
      AND (v_space IS NULL OR i.space = v_space OR EXISTS (
            SELECT 1 FROM context.item_circles ic WHERE ic.item_id = i.id AND ic.circle = v_space
          ))
      AND (v_tags IS NULL OR i.tags @> v_tags)
      AND (v_req IS NULL OR i.search_tsv @@ v_req)
      AND (v_neg IS NULL OR NOT (i.search_tsv @@ v_neg))
  ),
  m AS (
    SELECT tq.ord, v.id, max(tq.wt * ts_rank(v.tsv, tq.tsq, 1)) AS s, bool_or(tq.direct) AS direct
    FROM vis v
    JOIN tq ON v.tsv @@ tq.tsq
    GROUP BY tq.ord, v.id
  ),
  w AS (
    -- Rarity of each query word among the rows the caller can see.
    SELECT m.ord,
           ln(1 + ((SELECT count(*) FROM vis) - count(*) + 0.5) / (count(*) + 0.5)) AS idf
    FROM m
    GROUP BY m.ord
  ),
  scored AS (
    -- Sum of rarity x rank, times the share of the query's rarity mass the item matches.
    SELECT m.id,
           (sum(w.idf * m.s) * sum(w.idf) / (SELECT sum(w2.idf) FROM w w2))::DOUBLE PRECISION AS sc,
           count(*) FILTER (WHERE m.direct) AS n_direct,
           count(*) AS n_any
    FROM m
    JOIN w ON w.ord = m.ord
    GROUP BY m.id
  ),
  top_hits AS (
    SELECT s.id, s.sc, s.n_direct, s.n_any
    FROM scored s
    JOIN vis v ON v.id = s.id
    ORDER BY s.sc DESC, v.updated_at DESC, s.id
    LIMIT v_limit
  )
  SELECT
    i.id, i.space, i.title,
    left(regexp_replace(
      CASE WHEN i.body = '' THEN '' ELSE COALESCE(h.snip, left(i.body, 240)) END,
      '\s+', ' ', 'g'
    ), 260),
    i.tags, i.external_key, i.starts_on, i.ends_on, i.version, i.updated_at, i.updated_by,
    t.sc,
    CASE
      WHEN t.n_direct = hq.n_words AND ts_filter(i.search_tsv, '{a,b}') @@ hq.all_q THEN 'title+fts'
      WHEN t.n_direct = hq.n_words THEN 'fts'
      WHEN t.n_any > t.n_direct THEN 'fuzzy'
      ELSE 'partial'
    END
  FROM top_hits t
  JOIN context.items i ON i.id = t.id
  CROSS JOIN hq
  LEFT JOIN LATERAL (
    -- First configured language (then the unstemmed one) whose analysis of the body highlights a term.
    SELECT x.snip
    FROM unnest(v_cfgs[2:] || v_cfgs[1:1]) WITH ORDINALITY AS c(cfg, ord)
    CROSS JOIN LATERAL (
      SELECT ts_headline(c.cfg, left(i.body, 25000), hq.any_q,
                         'MaxFragments=2, MaxWords=22, MinWords=8, StartSel=**, StopSel=**, FragmentDelimiter= ... ') AS snip
    ) x
    WHERE position('**' IN x.snip) > 0
    ORDER BY c.ord
    LIMIT 1
  ) h ON TRUE
  ORDER BY t.sc DESC, i.updated_at DESC, i.id;
END;
$$;

-- ============================================================================
-- 5. Changing the languages (owner only: no grant to app roles)
-- ============================================================================

CREATE FUNCTION context.search_set_languages(p_languages REGCONFIG[])
RETURNS BIGINT
LANGUAGE plpgsql
SET search_path = pg_catalog, context, pg_temp AS $$
DECLARE
  v_items BIGINT;
BEGIN
  IF p_languages IS NULL
     OR cardinality(p_languages) > 8
     OR EXISTS (SELECT 1 FROM unnest(p_languages) AS c WHERE c IS NULL OR c::OID = 'simple'::REGCONFIG::OID)
     OR cardinality(p_languages) <> (SELECT count(DISTINCT c::OID) FROM unnest(p_languages) AS c) THEN
    RAISE EXCEPTION 'search languages must be at most 8 distinct text search configurations other than simple'
      USING ERRCODE = '22023';
  END IF;

  UPDATE context.search_settings SET languages = p_languages;

  -- Rewrites search_tsv only: trg_items_before_write sees no meaningful change (version,
  -- updated_at and the audit log stay untouched) and trg_items_search_vocab_update refills the
  -- vocabulary.
  TRUNCATE context.search_vocab;
  UPDATE context.items SET search_tsv = context.search_vector(title, tags, body);
  GET DIAGNOSTICS v_items = ROW_COUNT;
  RETURN v_items;
END;
$$;

REVOKE ALL ON FUNCTION context.search_set_languages(REGCONFIG[]) FROM PUBLIC;

-- ============================================================================
-- 6. Index trigger: build search_tsv through context.search_vector
-- ============================================================================

CREATE OR REPLACE FUNCTION context.trg_items_before_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, context, public AS $$
DECLARE
  v_internal CONSTANT TEXT[] := ARRAY['search_tsv', 'search_text', 'updated_at', 'updated_by', 'created_at', 'created_by', 'version', 'acl_ready'];
  v_user_id            UUID := context.acting_user_id();
  v_actor              TEXT := context.acting_user();
  v_pg_role            TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_searchable_changed BOOLEAN;
  v_meaningful_changed BOOLEAN;
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: lifecontext.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  NEW.space        := lower(btrim(NEW.space));
  NEW.title        := btrim(NEW.title);
  NEW.body         := COALESCE(NEW.body, '');
  NEW.external_key := NULLIF(btrim(COALESCE(NEW.external_key, '')), '');
  NEW.tags         := COALESCE(ARRAY(
    SELECT DISTINCT lower(btrim(t)) FROM unnest(COALESCE(NEW.tags, '{}'::TEXT[])) AS t
    WHERE btrim(t) <> '' ORDER BY 1
  ), '{}'::TEXT[]);

  IF TG_OP = 'INSERT' THEN
    NEW.version    := 1;
    NEW.created_by := v_actor;
    NEW.updated_by := v_actor;
    NEW.created_at := now();
    NEW.updated_at := now();
    NEW.acl_ready  := FALSE;
    v_searchable_changed := TRUE;
  ELSE
    NEW.id         := OLD.id;
    NEW.created_by := OLD.created_by;
    NEW.created_at := OLD.created_at;
    IF pg_trigger_depth() = 1 THEN
      NEW.acl_ready := OLD.acl_ready;
    END IF;

    -- Direct user updates (pg_trigger_depth() = 1) require document owner for space or archive transitions
    IF pg_trigger_depth() = 1 AND v_pg_role NOT IN ('postgres', 'context') THEN
      IF NEW.space IS DISTINCT FROM OLD.space AND context.my_item_access(OLD.id) < 3 THEN
        RAISE EXCEPTION 'Only a document owner can change item space'
          USING ERRCODE = '42501', DETAIL = 'owner_access_required';
      END IF;
      IF NEW.archived_at IS DISTINCT FROM OLD.archived_at AND context.my_item_access(OLD.id) < 3 THEN
        RAISE EXCEPTION 'Only a document owner can archive or restore an item'
          USING ERRCODE = '42501', DETAIL = 'owner_access_required';
      END IF;
    END IF;

    v_searchable_changed :=
         NEW.title IS DISTINCT FROM OLD.title
      OR NEW.body  IS DISTINCT FROM OLD.body
      OR NEW.tags  IS DISTINCT FROM OLD.tags;

    v_meaningful_changed := (to_jsonb(NEW) - v_internal) IS DISTINCT FROM (to_jsonb(OLD) - v_internal);

    IF v_meaningful_changed THEN
      NEW.version    := OLD.version + 1;
      NEW.updated_by := v_actor;
      NEW.updated_at := now();
    ELSE
      NEW.version    := OLD.version;
      NEW.updated_by := OLD.updated_by;
      NEW.updated_at := OLD.updated_at;
    END IF;
  END IF;

  IF v_searchable_changed THEN
    NEW.search_tsv := context.search_vector(NEW.title, NEW.tags, NEW.body);
    NEW.search_text := left(
      public.unaccent(concat_ws(' ', NEW.title, array_to_string(NEW.tags, ' '), NEW.body)),
      4000
    );
  END IF;

  RETURN NEW;
END;
$$;

-- ============================================================================
-- 7. Static role grants for the new objects
-- ============================================================================

CREATE OR REPLACE FUNCTION context.grant_static_roles()
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context, vault, mcp, ingest AS $$
BEGIN
  -- 1. Runtime proxy role: lifecontext_mcp (ZERO USAGE on context and vault!)
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_mcp') THEN
    REVOKE ALL ON SCHEMA context, vault FROM lifecontext_mcp;
    REVOKE ALL ON FUNCTION context.assert_upload_publishable(UUID, TEXT) FROM lifecontext_mcp;

    GRANT USAGE ON SCHEMA mcp, ingest TO lifecontext_mcp;

    REVOKE ALL ON TABLE mcp.users_ro, mcp.user_identities, mcp.user_invites FROM lifecontext_mcp;
    GRANT SELECT ON mcp.users_ro, mcp.user_identities, mcp.user_invites TO lifecontext_mcp;

    REVOKE ALL ON TABLE
      mcp.web_sessions,
      mcp.auth_transactions,
      mcp.logout_token_jtis,
      mcp.blob_uploads,
      mcp.blob_upload_parts
    FROM lifecontext_mcp;
    GRANT SELECT, INSERT, UPDATE, DELETE ON
      mcp.web_sessions,
      mcp.auth_transactions,
      mcp.logout_token_jtis,
      mcp.blob_uploads,
      mcp.blob_upload_parts
    TO lifecontext_mcp;

    REVOKE ALL ON TABLE mcp.auth_audit_log FROM lifecontext_mcp;
    GRANT SELECT, INSERT ON mcp.auth_audit_log TO lifecontext_mcp;
    GRANT USAGE, SELECT ON SEQUENCE mcp.auth_audit_log_id_seq TO lifecontext_mcp;

    GRANT SELECT, INSERT, UPDATE, DELETE ON ingest.sources, ingest.imap_cursors TO lifecontext_mcp;

    REVOKE ALL ON TABLE ingest.audit_log FROM lifecontext_mcp;
    GRANT SELECT, INSERT ON ingest.audit_log TO lifecontext_mcp;

    REVOKE ALL ON TABLE ingest.email_triage FROM lifecontext_mcp;
    GRANT SELECT, INSERT, DELETE ON ingest.email_triage TO lifecontext_mcp;

    GRANT EXECUTE ON FUNCTION
      mcp.touch_identity_login(TEXT, TEXT),
      mcp.advance_identity_tokens_valid_after(TEXT, TEXT),
      mcp.redeem_invite(BYTEA, TEXT, TEXT, TEXT, BOOLEAN),
      mcp.provision_oidc_user(TEXT, TEXT, TEXT, TEXT, TEXT, BOOLEAN, TEXT[]),
      mcp.link_oidc_identity(UUID, TEXT, TEXT, TEXT, BOOLEAN),
      mcp.unlink_oidc_identity(UUID, TEXT, TEXT),
      mcp.check_file_published(UUID, TEXT)
    TO lifecontext_mcp;
  END IF;

  -- 2. Base user capability role: lifecontext_user (ZERO USAGE on vault, mcp, ingest; ZERO grants on context.users)
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_user') THEN
    REVOKE ALL ON SCHEMA vault, mcp, ingest FROM lifecontext_user;
    REVOKE ALL ON TABLE context.users FROM lifecontext_user;
    REVOKE ALL ON TABLE mcp.blob_uploads, mcp.blob_upload_parts FROM lifecontext_user;
    REVOKE ALL ON FUNCTION mcp.check_file_published(UUID, TEXT) FROM lifecontext_user;
    REVOKE ALL ON FUNCTION context.vault_parent_item_meta(UUID, BOOLEAN) FROM lifecontext_user;

    GRANT USAGE ON SCHEMA context TO lifecontext_user;

    REVOKE ALL ON TABLE context.items, context.circles, context.audit_log, context.user_directory FROM lifecontext_user;
    GRANT SELECT, INSERT, UPDATE ON context.items, context.circles TO lifecontext_user;
    GRANT SELECT, INSERT, UPDATE, DELETE ON
      context.circle_members,
      context.item_members,
      context.item_circles,
      context.item_links
    TO lifecontext_user;
    GRANT SELECT ON
      context.audit_log,
      context.active_items,
      context.catalog,
      context.expiring_soon,
      context.recent_changes,
      context.item_versions,
      context.user_directory,
      context.search_settings
    TO lifecontext_user;

    GRANT EXECUTE ON FUNCTION
      context.acting_user_id(),
      context.acting_user(),
      context.acting_role(),
      context.acting_scopes(),
      context.has_scope(TEXT),
      context.my_is_enabled(),
      context.user_exists(TEXT),
      context.resolve_user_id(TEXT),
      context.item_has_secret(UUID),
      context.revoke_my_sessions(),
      context.whoami(),
      context.my_circles(),
      context.search(TEXT, TEXT, TEXT[], BOOLEAN, INTEGER),
      context.search_norm(TEXT),
      context.search_vector(TEXT, TEXT[], TEXT),
      context.my_search_expansions(TEXT),
      context.role_rank(TEXT),
      context.my_circle_access(TEXT),
      context.my_circle_access_any(TEXT),
      context.my_circle_role(TEXT),
      context.my_circle_member_exists(TEXT),
      context.my_item_access(UUID),
      context.my_item_access_name(UUID),
      context.my_item_from_version(UUID),
      context.my_secret_from_version(UUID),
      context.my_item_added_at(UUID),
      context.item_current_space(UUID),
      context.assert_upload_publishable(UUID, TEXT)
    TO lifecontext_user;
  END IF;

  -- 3. Vault capability role: lifecontext_vault (inherits lifecontext_user + vault.* + vault_parent_item_meta)
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_vault') THEN
    REVOKE ALL ON SCHEMA mcp, ingest FROM lifecontext_vault;
    REVOKE ALL ON TABLE context.users FROM lifecontext_vault;
    REVOKE ALL ON TABLE mcp.blob_uploads, mcp.blob_upload_parts FROM lifecontext_vault;
    REVOKE ALL ON FUNCTION mcp.check_file_published(UUID, TEXT) FROM lifecontext_vault;

    GRANT USAGE ON SCHEMA vault TO lifecontext_vault;

    REVOKE ALL ON TABLE vault.secrets, vault.files, vault.secret_versions FROM lifecontext_vault;
    GRANT SELECT, INSERT, UPDATE ON vault.secrets, vault.files TO lifecontext_vault;
    GRANT SELECT ON vault.active_files, vault.secret_versions TO lifecontext_vault;
    GRANT EXECUTE ON FUNCTION
      vault.log_secret_read(UUID, INTEGER, TEXT, TEXT[]),
      context.vault_parent_item_meta(UUID, BOOLEAN),
      context.assert_upload_publishable(UUID, TEXT)
    TO lifecontext_vault;
  END IF;
END;
$$;

REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;

-- Re-apply static role grants when static roles already exist.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_mcp')
     AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_user')
     AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_vault') THEN
    PERFORM context.grant_static_roles();
  END IF;
END $$;

-- ============================================================================
-- 8. Backfill
-- ============================================================================

-- Recompute search_tsv for the seeded languages and fill the vocabulary.
SELECT context.search_set_languages((SELECT s.languages FROM context.search_settings s));

-- The expansion helper probes the vocabulary by trigram; give the planner statistics now.
ANALYZE context.search_vocab;
