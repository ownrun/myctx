-- Revert RFC 0009 search ranking rework: restore the previous context.search,
-- trg_items_before_write and context.grant_static_roles (verbatim, including the text search
-- configurations they name), drop the language setting, the vocabulary and the normalisation
-- helpers, and recompute search_tsv in the previous format.

DROP TRIGGER IF EXISTS trg_items_search_vocab_insert ON context.items;
DROP TRIGGER IF EXISTS trg_items_search_vocab_update ON context.items;
DROP FUNCTION IF EXISTS context.trg_items_search_vocab();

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
  v_query      TEXT := NULLIF(btrim(COALESCE(p_query, '')), '');
  v_norm       TEXT;
  v_like       TEXT;
  v_space      TEXT := NULLIF(lower(btrim(COALESCE(p_space, ''))), '');
  v_tags       TEXT[];
  v_limit      INTEGER := GREATEST(1, LEAST(COALESCE(p_limit, 10), 100));
  v_pool       INTEGER := GREATEST(v_limit * 5, 50);
  v_tsq_en     TSQUERY;
  v_tsq_ru     TSQUERY;
  v_tsq_simple TSQUERY;
  v_tsq_or_en  TSQUERY;
  v_tsq_or_ru  TSQUERY;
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

  v_norm       := public.unaccent(v_query);
  v_like       := '%' || replace(replace(replace(v_norm, '\', '\\'), '%', '\%'), '_', '\_') || '%';
  v_tsq_en     := websearch_to_tsquery('english', v_norm);
  v_tsq_ru     := websearch_to_tsquery('russian', v_norm);
  v_tsq_simple := websearch_to_tsquery('simple',  v_norm);
  v_tsq_or_en  := CASE WHEN numnode(plainto_tsquery('english', v_norm)) > 0
                       THEN replace(plainto_tsquery('english', v_norm)::TEXT, ' & ', ' | ')::TSQUERY END;
  v_tsq_or_ru  := CASE WHEN numnode(plainto_tsquery('russian', v_norm)) > 0
                       THEN replace(plainto_tsquery('russian', v_norm)::TEXT, ' & ', ' | ')::TSQUERY END;

  RETURN QUERY
  WITH fts_exact AS (
    SELECT b.id, row_number() OVER (ORDER BY b.rk_score DESC, b.updated_at DESC) AS rk
    FROM (
      SELECT i.id, i.updated_at, GREATEST(
        CASE WHEN numnode(v_tsq_en)     > 0 AND i.search_tsv @@ v_tsq_en     THEN ts_rank_cd(i.search_tsv, v_tsq_en,     1 | 32) ELSE 0 END,
        CASE WHEN numnode(v_tsq_ru)     > 0 AND i.search_tsv @@ v_tsq_ru     THEN ts_rank_cd(i.search_tsv, v_tsq_ru,     1 | 32) ELSE 0 END,
        CASE WHEN numnode(v_tsq_simple) > 0 AND i.search_tsv @@ v_tsq_simple THEN ts_rank_cd(i.search_tsv, v_tsq_simple, 1 | 32) ELSE 0 END
      ) AS rk_score
      FROM context.items i
      WHERE (p_include_archived OR i.archived_at IS NULL)
        AND (v_space IS NULL OR i.space = v_space OR EXISTS (
              SELECT 1 FROM context.item_circles ic WHERE ic.item_id = i.id AND ic.circle = v_space
            ))
        AND (v_tags  IS NULL OR i.tags @> v_tags)
        AND (
          (numnode(v_tsq_en)     > 0 AND i.search_tsv @@ v_tsq_en)
          OR (numnode(v_tsq_ru)  > 0 AND i.search_tsv @@ v_tsq_ru)
          OR (numnode(v_tsq_simple) > 0 AND i.search_tsv @@ v_tsq_simple)
        )
      ORDER BY rk_score DESC, i.updated_at DESC
      LIMIT v_pool
    ) b
  ),
  title_tag_hits AS (
    SELECT b.id, row_number() OVER (ORDER BY b.tt_score DESC, b.updated_at DESC) AS rk
    FROM (
      SELECT i.id, i.updated_at, GREATEST(
        CASE WHEN numnode(v_tsq_en)     > 0 AND (setweight(to_tsvector('english', public.unaccent(i.title)), 'A') || setweight(to_tsvector('simple', array_to_string(i.tags, ' ')), 'B')) @@ v_tsq_en
             THEN ts_rank(setweight(to_tsvector('english', public.unaccent(i.title)), 'A') || setweight(to_tsvector('simple', array_to_string(i.tags, ' ')), 'B'), v_tsq_en)     ELSE 0 END,
        CASE WHEN numnode(v_tsq_ru)     > 0 AND (setweight(to_tsvector('russian', public.unaccent(i.title)), 'A') || setweight(to_tsvector('simple', array_to_string(i.tags, ' ')), 'B')) @@ v_tsq_ru
             THEN ts_rank(setweight(to_tsvector('russian', public.unaccent(i.title)), 'A') || setweight(to_tsvector('simple', array_to_string(i.tags, ' ')), 'B'), v_tsq_ru)     ELSE 0 END,
        CASE WHEN numnode(v_tsq_simple) > 0 AND (setweight(to_tsvector('simple',  public.unaccent(i.title)), 'A') || setweight(to_tsvector('simple', array_to_string(i.tags, ' ')), 'B')) @@ v_tsq_simple
             THEN ts_rank(setweight(to_tsvector('simple',  public.unaccent(i.title)), 'A') || setweight(to_tsvector('simple', array_to_string(i.tags, ' ')), 'B'), v_tsq_simple) ELSE 0 END
      ) AS tt_score
      FROM context.items i
      WHERE (p_include_archived OR i.archived_at IS NULL)
        AND (v_space IS NULL OR i.space = v_space OR EXISTS (
              SELECT 1 FROM context.item_circles ic WHERE ic.item_id = i.id AND ic.circle = v_space
            ))
        AND (v_tags  IS NULL OR i.tags @> v_tags)
    ) b
    WHERE b.tt_score > 0
    ORDER BY b.tt_score DESC, b.updated_at DESC
    LIMIT v_pool
  ),
  fts_partial AS (
    SELECT b.id, row_number() OVER (ORDER BY b.rk_score DESC, b.updated_at DESC) AS rk
    FROM (
      SELECT i.id, i.updated_at, GREATEST(
        CASE WHEN v_tsq_or_en IS NOT NULL AND i.search_tsv @@ v_tsq_or_en THEN ts_rank_cd(i.search_tsv, v_tsq_or_en, 1 | 32) ELSE 0 END,
        CASE WHEN v_tsq_or_ru IS NOT NULL AND i.search_tsv @@ v_tsq_or_ru THEN ts_rank_cd(i.search_tsv, v_tsq_or_ru, 1 | 32) ELSE 0 END
      ) AS rk_score
      FROM context.items i
      WHERE (p_include_archived OR i.archived_at IS NULL)
        AND (v_space IS NULL OR i.space = v_space OR EXISTS (
              SELECT 1 FROM context.item_circles ic WHERE ic.item_id = i.id AND ic.circle = v_space
            ))
        AND (v_tags  IS NULL OR i.tags @> v_tags)
        AND (
          (v_tsq_or_en IS NOT NULL AND i.search_tsv @@ v_tsq_or_en)
          OR (v_tsq_or_ru IS NOT NULL AND i.search_tsv @@ v_tsq_or_ru)
        )
      ORDER BY rk_score DESC, i.updated_at DESC
      LIMIT v_pool
    ) b
  ),
  primary_hits AS MATERIALIZED (
    SELECT
      COALESCE(fe.id, tt.id, fp.id) AS id,
      (COALESCE(1.5 / (60.0 + fe.rk), 0.0)
       + COALESCE(1.6 / (60.0 + tt.rk), 0.0)
       + COALESCE(0.8 / (60.0 + fp.rk), 0.0))::DOUBLE PRECISION AS rrf_score,
      CASE
        WHEN tt.id IS NOT NULL AND fe.id IS NOT NULL THEN 'title+fts'
        WHEN fe.id IS NOT NULL THEN 'fts'
        WHEN tt.id IS NOT NULL THEN 'title'
        ELSE 'partial'
      END AS mtype
    FROM fts_exact fe
    FULL OUTER JOIN title_tag_hits tt ON tt.id = fe.id
    FULL OUTER JOIN fts_partial fp    ON fp.id = COALESCE(fe.id, tt.id)
  ),
  fuzzy_hits AS (
    SELECT b.id, row_number() OVER (ORDER BY b.fuzzy_score DESC, b.updated_at DESC) AS rk
    FROM (
      SELECT i.id, i.updated_at, GREATEST(
        CASE WHEN i.search_text ILIKE v_like ESCAPE '\' THEN 1.0 ELSE 0.0 END,
        public.word_similarity(v_norm, i.search_text)::DOUBLE PRECISION
      ) AS fuzzy_score
      FROM context.items i
      WHERE (SELECT count(*) FROM primary_hits) < 3
        AND (p_include_archived OR i.archived_at IS NULL)
        AND (v_space IS NULL OR i.space = v_space OR EXISTS (
              SELECT 1 FROM context.item_circles ic WHERE ic.item_id = i.id AND ic.circle = v_space
            ))
        AND (v_tags  IS NULL OR i.tags @> v_tags)
        AND (
          i.search_text ILIKE v_like ESCAPE '\'
          OR (length(v_norm) >= 4 AND public.word_similarity(v_norm, i.search_text) >= 0.58)
        )
      ORDER BY fuzzy_score DESC, i.updated_at DESC
      LIMIT v_pool
    ) b
  ),
  top_hits AS (
    SELECT
      COALESCE(p.id, fz.id) AS id,
      (COALESCE(p.rrf_score, 0.0) + COALESCE(0.6 / (60.0 + fz.rk), 0.0))::DOUBLE PRECISION AS rrf_score,
      COALESCE(p.mtype, 'fuzzy') AS mtype
    FROM primary_hits p
    FULL OUTER JOIN fuzzy_hits fz ON fz.id = p.id
    ORDER BY rrf_score DESC
    LIMIT v_limit
  )
  SELECT
    i.id, i.space, i.title,
    left(regexp_replace(
      CASE
        WHEN i.body = '' THEN ''
        WHEN numnode(v_tsq_en)     > 0 AND to_tsvector('english', left(i.body, 25000)) @@ v_tsq_en     THEN ts_headline('english', left(i.body, 25000), v_tsq_en,     'MaxFragments=2, MaxWords=22, MinWords=8, StartSel=**, StopSel=**, FragmentDelimiter= ... ')
        WHEN numnode(v_tsq_ru)     > 0 AND to_tsvector('russian', left(i.body, 25000)) @@ v_tsq_ru     THEN ts_headline('russian', left(i.body, 25000), v_tsq_ru,     'MaxFragments=2, MaxWords=22, MinWords=8, StartSel=**, StopSel=**, FragmentDelimiter= ... ')
        WHEN numnode(v_tsq_simple) > 0 AND to_tsvector('simple',  left(i.body, 25000)) @@ v_tsq_simple THEN ts_headline('simple',  left(i.body, 25000), v_tsq_simple, 'MaxFragments=2, MaxWords=22, MinWords=8, StartSel=**, StopSel=**, FragmentDelimiter= ... ')
        WHEN v_tsq_or_en IS NOT NULL AND to_tsvector('english', left(i.body, 25000)) @@ v_tsq_or_en    THEN ts_headline('english', left(i.body, 25000), v_tsq_or_en,  'MaxFragments=2, MaxWords=22, MinWords=8, StartSel=**, StopSel=**, FragmentDelimiter= ... ')
        WHEN v_tsq_or_ru IS NOT NULL AND to_tsvector('russian', left(i.body, 25000)) @@ v_tsq_or_ru    THEN ts_headline('russian', left(i.body, 25000), v_tsq_or_ru,  'MaxFragments=2, MaxWords=22, MinWords=8, StartSel=**, StopSel=**, FragmentDelimiter= ... ')
        ELSE left(i.body, 240)
      END,
      '\s+', ' ', 'g'
    ), 260),
    i.tags, i.external_key, i.starts_on, i.ends_on, i.version, i.updated_at, i.updated_by,
    t.rrf_score, t.mtype
  FROM top_hits t
  JOIN context.items i ON i.id = t.id
  ORDER BY t.rrf_score DESC, i.updated_at DESC;
END;
$$;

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
    NEW.search_tsv :=
      setweight(to_tsvector('english', public.unaccent(NEW.title)), 'A') ||
      setweight(to_tsvector('russian', public.unaccent(NEW.title)), 'A') ||
      setweight(to_tsvector('simple',  public.unaccent(NEW.title)), 'A') ||
      setweight(to_tsvector('simple',  array_to_string(NEW.tags, ' ')), 'B') ||
      setweight(to_tsvector('english', public.unaccent(left(NEW.body, 250000))), 'C') ||
      setweight(to_tsvector('russian', public.unaccent(left(NEW.body, 250000))), 'C') ||
      setweight(to_tsvector('simple',  public.unaccent(left(NEW.body, 250000))), 'C');
    NEW.search_text := left(
      public.unaccent(concat_ws(' ', NEW.title, array_to_string(NEW.tags, ' '), NEW.body)),
      4000
    );
  END IF;

  RETURN NEW;
END;
$$;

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
      context.user_directory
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

DROP FUNCTION IF EXISTS context.search_set_languages(REGCONFIG[]);
DROP FUNCTION IF EXISTS context.my_search_expansions(TEXT);
DROP TABLE IF EXISTS context.search_vocab;
DROP FUNCTION IF EXISTS context.search_vector(TEXT, TEXT[], TEXT);
DROP FUNCTION IF EXISTS context.search_norm(TEXT);
DROP TABLE IF EXISTS context.search_settings;

UPDATE context.items SET search_tsv =
      setweight(to_tsvector('english', public.unaccent(title)), 'A') ||
      setweight(to_tsvector('russian', public.unaccent(title)), 'A') ||
      setweight(to_tsvector('simple',  public.unaccent(title)), 'A') ||
      setweight(to_tsvector('simple',  array_to_string(tags, ' ')), 'B') ||
      setweight(to_tsvector('english', public.unaccent(left(body, 250000))), 'C') ||
      setweight(to_tsvector('russian', public.unaccent(left(body, 250000))), 'C') ||
      setweight(to_tsvector('simple',  public.unaccent(left(body, 250000))), 'C');
