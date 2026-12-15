-- Personal & family context database (PostgreSQL 18).
-- Single clean initial migration:
--   - 4 tables total (zero lookup tables): context.items, context.audit_log, vault.secrets, vault.files
--   - Single visibility/context boundary: `space` enforced by 2-line native Postgres RLS (`space_<name>` roles)
--     e.g. 'family' (shared), 'alice' (personal), 'bob' (personal), and later 'parents' / 'kid1' with zero DDL
--   - People & topics live in normalized `tags` (searchable via GIN + weighted EN/RU FTS + fallback trigram fuzzy)
--   - 100% built-in PostgreSQL 18 extensions only (`pg_trgm`, `unaccent` — zero third-party extensions)
--   - Whole-article Google Docs versioning via plain INSERT/UPDATE/SELECT (`context.item_versions`)

CREATE SCHEMA IF NOT EXISTS context;
CREATE SCHEMA IF NOT EXISTS vault;

-- ============================================================================
-- 1. Identity & Search Helpers
-- ============================================================================

CREATE OR REPLACE FUNCTION context.acting_role()
RETURNS TEXT LANGUAGE sql STABLE AS $$
  SELECT COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
$$;

CREATE OR REPLACE FUNCTION context.whoami()
RETURNS TABLE (
  db_user          TEXT,
  allowed_spaces   TEXT[],
  can_access_vault BOOLEAN
)
LANGUAGE sql STABLE SECURITY INVOKER AS $$
  SELECT
    current_user::TEXT,
    COALESCE(ARRAY(
      SELECT substring(r.rolname FROM 7) FROM pg_catalog.pg_roles r
      WHERE r.rolname LIKE 'space_%'
        AND pg_catalog.pg_has_role(current_user, r.oid, 'MEMBER')
      ORDER BY r.rolname
    ), '{}'::TEXT[]),
    pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE');
$$;

-- ============================================================================
-- 2. Core Tables (4 total)
-- ============================================================================

CREATE TABLE context.items (
  id           UUID PRIMARY KEY DEFAULT uuidv7(),
  space        TEXT NOT NULL CHECK (space ~ '^[a-z][a-z0-9_-]*$'),
  title        TEXT NOT NULL CHECK (btrim(title) <> ''),
  body         TEXT NOT NULL DEFAULT '',
  tags         TEXT[] NOT NULL DEFAULT '{}',
  starts_on    TIMESTAMPTZ,
  ends_on      TIMESTAMPTZ,
  external_key TEXT CHECK (external_key IS NULL OR (external_key <> '' AND external_key = btrim(external_key))),
  version      INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  archived_at  TIMESTAMPTZ,
  search_tsv   TSVECTOR NOT NULL DEFAULT ''::tsvector,
  search_text  TEXT NOT NULL DEFAULT '',
  created_by   TEXT NOT NULL DEFAULT current_user,
  updated_by   TEXT NOT NULL DEFAULT current_user,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE context.items IS
  'Single searchable table for family & personal context (1 doc = 1 row, Markdown body, tags for people & topics). Active filter is archived_at IS NULL. Keep raw passport numbers / SSNs in vault.secrets.';

CREATE INDEX idx_items_active      ON context.items (space, updated_at DESC) WHERE archived_at IS NULL;
CREATE UNIQUE INDEX idx_items_external_key
  ON context.items (space, external_key)
  WHERE external_key IS NOT NULL AND archived_at IS NULL;
CREATE INDEX idx_items_tags        ON context.items USING GIN (tags);
CREATE INDEX idx_items_ends_on     ON context.items (ends_on) WHERE ends_on IS NOT NULL AND archived_at IS NULL;
CREATE INDEX idx_items_search_tsv  ON context.items USING GIN (search_tsv);
CREATE INDEX idx_items_search_trgm ON context.items USING GIN (search_text gin_trgm_ops);

CREATE TABLE context.audit_log (
  id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  changed_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  table_name     TEXT NOT NULL CHECK (table_name IN ('context.items', 'vault.secrets', 'vault.files')),
  action         TEXT NOT NULL CHECK (action IN ('INSERT', 'UPDATE', 'DELETE')),
  item_id        UUID NOT NULL,
  item_version   INTEGER,
  space          TEXT NOT NULL,
  changed_by     TEXT NOT NULL,
  actor_app      TEXT,
  change_reason  TEXT,
  changed_fields TEXT[] NOT NULL DEFAULT '{}',
  old_data       JSONB,
  new_data       JSONB
);

COMMENT ON TABLE context.audit_log IS
  'Append-only, RLS-protected change & version history. For context.items: old_data holds diff-only prior values and new_data holds the full snapshot at item_version (exposed via context.item_versions). vault.secrets logs key names only; vault.files logs metadata only. App roles have SELECT only.';

CREATE INDEX idx_audit_log_item_time    ON context.audit_log (item_id, changed_at DESC, id DESC);
CREATE INDEX idx_audit_log_item_version ON context.audit_log (item_id, item_version DESC) WHERE table_name = 'context.items' AND item_version IS NOT NULL;
CREATE INDEX idx_audit_log_changed_at   ON context.audit_log (changed_at DESC, id DESC);
CREATE INDEX idx_audit_log_space        ON context.audit_log (space, changed_at DESC);

CREATE TABLE vault.secrets (
  item_id    UUID PRIMARY KEY REFERENCES context.items(id),
  data       JSONB NOT NULL CHECK (jsonb_typeof(data) = 'object'),
  updated_by TEXT NOT NULL DEFAULT current_user,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE vault.files (
  id           UUID PRIMARY KEY DEFAULT uuidv7(),
  item_id      UUID NOT NULL REFERENCES context.items(id),
  filename     TEXT NOT NULL CHECK (btrim(filename) <> ''),
  description  TEXT NOT NULL DEFAULT '',
  mime_type    TEXT NOT NULL DEFAULT '' CHECK (mime_type ~ '^[a-z0-9][a-z0-9.+_-]*/[a-z0-9][a-z0-9.+_-]*$'),
  external_uri TEXT CHECK (external_uri IS NULL OR btrim(external_uri) <> ''),
  size_bytes   INTEGER GENERATED ALWAYS AS (octet_length(data)) STORED,
  checksum     TEXT NOT NULL DEFAULT '',
  data         BYTEA CHECK (data IS NULL OR octet_length(data) <= 26214400),
  archived_at  TIMESTAMPTZ,
  created_by   TEXT NOT NULL DEFAULT current_user,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (data IS NOT NULL OR external_uri IS NOT NULL)
);

CREATE INDEX idx_vault_files_item ON vault.files (item_id) WHERE archived_at IS NULL;
CREATE UNIQUE INDEX uq_vault_files_item_uri
  ON vault.files (item_id, external_uri)
  WHERE external_uri IS NOT NULL AND archived_at IS NULL;

-- ============================================================================
-- 3. Row-Level Security (Native Postgres `space_<name>` Group Roles)
-- ============================================================================

ALTER TABLE context.items     ENABLE ROW LEVEL SECURITY;
ALTER TABLE context.audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE vault.secrets     ENABLE ROW LEVEL SECURITY;
ALTER TABLE vault.files       ENABLE ROW LEVEL SECURITY;

CREATE POLICY rls_items ON context.items
  USING (
    EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'space_' || space)
    AND pg_catalog.pg_has_role(current_user, 'space_' || space, 'MEMBER')
  )
  WITH CHECK (
    EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'space_' || space)
    AND pg_catalog.pg_has_role(current_user, 'space_' || space, 'MEMBER')
  );

CREATE POLICY rls_audit_log_select ON context.audit_log
  FOR SELECT
  USING (
    EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'space_' || space)
    AND pg_catalog.pg_has_role(current_user, 'space_' || space, 'MEMBER')
    AND (
      table_name NOT LIKE 'vault.%'
      OR pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
    )
  );

CREATE POLICY rls_vault_secrets ON vault.secrets
  USING (EXISTS (SELECT 1 FROM context.items i WHERE i.id = item_id))
  WITH CHECK (EXISTS (SELECT 1 FROM context.items i WHERE i.id = item_id));

CREATE POLICY rls_vault_files ON vault.files
  USING (EXISTS (SELECT 1 FROM context.items i WHERE i.id = item_id))
  WITH CHECK (EXISTS (SELECT 1 FROM context.items i WHERE i.id = item_id));

-- ============================================================================
-- 4. BEFORE Normalization, Versioning & Single Search-Text Triggers
-- ============================================================================

CREATE OR REPLACE FUNCTION context.trg_items_before_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER
SET search_path = context, public, pg_catalog AS $$
DECLARE
  v_internal CONSTANT TEXT[] := ARRAY['search_tsv', 'search_text', 'updated_at', 'updated_by', 'created_at', 'created_by', 'version'];
  v_searchable_changed BOOLEAN;
  v_meaningful_changed BOOLEAN;
BEGIN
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
    NEW.created_by := current_user;
    NEW.updated_by := current_user;
    NEW.created_at := now();
    NEW.updated_at := now();
    v_searchable_changed := TRUE;
  ELSE
    NEW.id         := OLD.id;
    NEW.created_by := OLD.created_by;
    NEW.created_at := OLD.created_at;

    v_searchable_changed :=
         NEW.title IS DISTINCT FROM OLD.title
      OR NEW.body  IS DISTINCT FROM OLD.body
      OR NEW.tags  IS DISTINCT FROM OLD.tags;

    v_meaningful_changed := (to_jsonb(NEW) - v_internal) IS DISTINCT FROM (to_jsonb(OLD) - v_internal);

    IF v_meaningful_changed THEN
      NEW.version    := OLD.version + 1;
      NEW.updated_by := current_user;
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

CREATE TRIGGER trg_items_before_write
  BEFORE INSERT OR UPDATE ON context.items
  FOR EACH ROW EXECUTE FUNCTION context.trg_items_before_write();

CREATE OR REPLACE FUNCTION context.trg_vault_secrets_before_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER AS $$
BEGIN
  NEW.updated_by := current_user;
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_vault_secrets_before_write
  BEFORE INSERT OR UPDATE ON vault.secrets
  FOR EACH ROW EXECUTE FUNCTION context.trg_vault_secrets_before_write();

CREATE OR REPLACE FUNCTION context.trg_vault_files_before_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER AS $$
BEGIN
  NEW.filename     := btrim(NEW.filename);
  NEW.description  := btrim(COALESCE(NEW.description, ''));
  NEW.external_uri := NULLIF(btrim(COALESCE(NEW.external_uri, '')), '');
  NEW.mime_type    := lower(btrim(COALESCE(NEW.mime_type, '')));

  -- Auto-detect common image/PDF MIME types from magic bytes when mime_type is omitted
  IF NEW.mime_type = '' AND NEW.data IS NOT NULL THEN
    NEW.mime_type := CASE
      WHEN substring(NEW.data FROM 1 FOR 5) = '\x255044462d'::bytea THEN 'application/pdf'
      WHEN substring(NEW.data FROM 1 FOR 3) = '\xffd8ff'::bytea THEN 'image/jpeg'
      WHEN substring(NEW.data FROM 1 FOR 8) = '\x89504e470d0a1a0a'::bytea THEN 'image/png'
      WHEN substring(NEW.data FROM 1 FOR 4) = '\x47494638'::bytea THEN 'image/gif'
      WHEN substring(NEW.data FROM 1 FOR 4) = '\x52494646'::bytea
       AND substring(NEW.data FROM 9 FOR 4) = '\x57454250'::bytea THEN 'image/webp'
      WHEN substring(NEW.data FROM 5 FOR 4) = '\x66747970'::bytea
       AND substring(NEW.data FROM 9 FOR 4) IN ('\x68656963'::bytea, '\x68656978'::bytea, '\x6d696631'::bytea) THEN 'image/heic'
      ELSE ''
    END;
  END IF;

  IF TG_OP = 'INSERT' THEN
    NEW.created_by := current_user;
    NEW.created_at := now();
    NEW.checksum   := CASE
      WHEN NEW.data IS NOT NULL THEN encode(sha256(NEW.data), 'hex')
      ELSE lower(btrim(COALESCE(NEW.checksum, '')))
    END;
  ELSE
    NEW.id         := OLD.id;
    NEW.item_id    := OLD.item_id;
    NEW.created_by := OLD.created_by;
    NEW.created_at := OLD.created_at;
    IF NEW.data IS DISTINCT FROM OLD.data THEN
      NEW.checksum := CASE
        WHEN NEW.data IS NOT NULL THEN encode(sha256(NEW.data), 'hex')
        ELSE lower(btrim(COALESCE(NEW.checksum, '')))
      END;
    ELSIF NEW.data IS NOT NULL THEN
      NEW.checksum := OLD.checksum;
    ELSE
      NEW.checksum := lower(btrim(COALESCE(NEW.checksum, '')));
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_vault_files_before_write
  BEFORE INSERT OR UPDATE ON vault.files
  FOR EACH ROW EXECUTE FUNCTION context.trg_vault_files_before_write();

-- ============================================================================
-- 5. Tamper-Proof Audit & Version History Triggers (SECURITY DEFINER)
-- ============================================================================

CREATE OR REPLACE FUNCTION context.trg_audit_items()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = context, pg_catalog AS $$
DECLARE
  v_internal CONSTANT TEXT[] := ARRAY['id', 'search_tsv', 'search_text', 'updated_at', 'updated_by', 'created_at', 'created_by', 'version'];
  v_actor    TEXT := context.acting_role();
  v_app      TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason   TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_old      JSONB;
  v_new      JSONB;
  v_changed  TEXT[];
  v_old_diff JSONB;
  v_space    TEXT;
BEGIN
  IF TG_OP = 'INSERT' THEN
    v_new := to_jsonb(NEW) - v_internal;
    INSERT INTO context.audit_log (table_name, action, item_id, item_version, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data)
    VALUES ('context.items', 'INSERT', NEW.id, NEW.version, NEW.space, v_actor, v_app, v_reason,
            ARRAY(SELECT k FROM jsonb_object_keys(v_new) AS k ORDER BY k), NULL, v_new);
    RETURN NEW;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    v_old := to_jsonb(OLD) - v_internal;
    v_new := to_jsonb(NEW) - v_internal;

    -- old_data is diff-only (just changed columns); new_data keeps the full version snapshot
    SELECT
      COALESCE(array_agg(k ORDER BY k), '{}'),
      COALESCE(jsonb_object_agg(k, v_old -> k), '{}'::jsonb)
    INTO v_changed, v_old_diff
    FROM jsonb_object_keys(v_new) AS k
    WHERE (v_old -> k) IS DISTINCT FROM (v_new -> k);

    IF cardinality(v_changed) = 0 THEN
      RETURN NEW;
    END IF;

    -- Prevent leaking personal content across space changes
    IF OLD.space IS DISTINCT FROM NEW.space THEN
      IF NEW.space IN ('family', 'parents') THEN
        v_space    := NEW.space;
        v_old_diff := jsonb_build_object('space', OLD.space, 'redacted', true);
      ELSE
        v_space := OLD.space;
        v_new   := jsonb_build_object('space', NEW.space, 'redacted', true);
      END IF;
    ELSE
      v_space := NEW.space;
    END IF;

    INSERT INTO context.audit_log (table_name, action, item_id, item_version, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data)
    VALUES ('context.items', 'UPDATE', NEW.id, NEW.version, v_space, v_actor, v_app, v_reason, v_changed, v_old_diff, v_new);
    RETURN NEW;
  END IF;

  INSERT INTO context.audit_log (table_name, action, item_id, item_version, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data)
  VALUES ('context.items', 'DELETE', OLD.id, OLD.version, OLD.space, v_actor, v_app, v_reason, '{}', to_jsonb(OLD) - v_internal, NULL);
  RETURN OLD;
END;
$$;

CREATE TRIGGER trg_audit_items
  AFTER INSERT OR UPDATE OR DELETE ON context.items
  FOR EACH ROW EXECUTE FUNCTION context.trg_audit_items();

-- Vault audit trigger: key names ONLY for vault.secrets; metadata ONLY for vault.files (NEVER secrets or bytes!)
CREATE OR REPLACE FUNCTION context.trg_audit_vault()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = context, vault, pg_catalog AS $$
DECLARE
  v_table   TEXT := TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME;
  v_actor   TEXT := context.acting_role();
  v_app     TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason  TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_item_id UUID := COALESCE(NEW.item_id, OLD.item_id);
  v_space   TEXT;
  v_changed TEXT[] := '{}';
  v_old     JSONB;
  v_new     JSONB;
BEGIN
  SELECT i.space INTO v_space FROM context.items i WHERE i.id = v_item_id;
  IF v_space IS NULL THEN RETURN COALESCE(NEW, OLD); END IF;

  IF TG_TABLE_NAME = 'secrets' THEN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
      v_old := jsonb_build_object('keys', COALESCE((SELECT jsonb_agg(k ORDER BY k) FROM jsonb_object_keys(OLD.data) AS k), '[]'::jsonb));
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
      v_new := jsonb_build_object('keys', COALESCE((SELECT jsonb_agg(k ORDER BY k) FROM jsonb_object_keys(NEW.data) AS k), '[]'::jsonb));
    END IF;
    IF TG_OP = 'INSERT' THEN
      v_changed := COALESCE(ARRAY(SELECT k FROM jsonb_object_keys(NEW.data) AS k ORDER BY k), '{}');
    ELSIF TG_OP = 'UPDATE' THEN
      v_changed := COALESCE(ARRAY(
        SELECT k FROM (SELECT jsonb_object_keys(OLD.data) AS k UNION SELECT jsonb_object_keys(NEW.data) AS k) u
        WHERE (OLD.data -> k) IS DISTINCT FROM (NEW.data -> k) OR (OLD.data ? k) IS DISTINCT FROM (NEW.data ? k)
        ORDER BY k
      ), '{}');
      IF cardinality(v_changed) = 0 THEN RETURN NEW; END IF;
    END IF;
  ELSE
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
      v_old := (to_jsonb(OLD) - ARRAY['data', 'item_id', 'created_by', 'created_at', 'id']) || jsonb_build_object('file_id', OLD.id);
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
      v_new := (to_jsonb(NEW) - ARRAY['data', 'item_id', 'created_by', 'created_at', 'id']) || jsonb_build_object('file_id', NEW.id);
    END IF;
    IF TG_OP = 'INSERT' THEN
      v_changed := ARRAY['filename', 'description', 'mime_type', 'external_uri', 'size_bytes', 'checksum'];
    ELSIF TG_OP = 'UPDATE' THEN
      SELECT
        COALESCE(array_agg(k ORDER BY k), '{}'),
        jsonb_build_object('file_id', OLD.id) || COALESCE(jsonb_object_agg(k, v_old -> k), '{}'::jsonb),
        jsonb_build_object('file_id', NEW.id) || COALESCE(jsonb_object_agg(k, v_new -> k), '{}'::jsonb)
      INTO v_changed, v_old, v_new
      FROM jsonb_object_keys(v_new) AS k
      WHERE k <> 'file_id' AND (v_old -> k) IS DISTINCT FROM (v_new -> k);
      IF cardinality(v_changed) = 0 THEN RETURN NEW; END IF;
    END IF;
  END IF;

  INSERT INTO context.audit_log (table_name, action, item_id, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data)
  VALUES (v_table, TG_OP, v_item_id, v_space, v_actor, v_app, v_reason, v_changed, v_old, v_new);
  RETURN COALESCE(NEW, OLD);
END;
$$;

CREATE TRIGGER trg_audit_vault_secrets
  AFTER INSERT OR UPDATE OR DELETE ON vault.secrets
  FOR EACH ROW EXECUTE FUNCTION context.trg_audit_vault();

CREATE TRIGGER trg_audit_vault_files
  AFTER INSERT OR UPDATE OR DELETE ON vault.files
  FOR EACH ROW EXECUTE FUNCTION context.trg_audit_vault();

REVOKE ALL ON FUNCTION context.trg_audit_items() FROM PUBLIC;
REVOKE ALL ON FUNCTION context.trg_audit_vault() FROM PUBLIC;

-- ============================================================================
-- 6. Unified Search for Agents (Built-in PG18 FTS + Fallback Fuzzy, RLS enforced)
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
      AND (v_space IS NULL OR i.space = v_space)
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
  -- OR-variant tsqueries for partial matches and snippet highlighting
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
        AND (v_space IS NULL OR i.space = v_space)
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
  -- Lightweight title + tags exact/stemmed boost (< 1 ms, never re-parses large bodies)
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
        AND (v_space IS NULL OR i.space = v_space)
        AND (v_tags  IS NULL OR i.tags @> v_tags)
    ) b
    WHERE b.tt_score > 0
    ORDER BY b.tt_score DESC, b.updated_at DESC
    LIMIT v_pool
  ),
  -- OR-query fallback for partial multi-word queries (e.g. one missing keyword)
  fts_partial AS (
    SELECT b.id, row_number() OVER (ORDER BY b.rk_score DESC, b.updated_at DESC) AS rk
    FROM (
      SELECT i.id, i.updated_at, GREATEST(
        CASE WHEN v_tsq_or_en IS NOT NULL AND i.search_tsv @@ v_tsq_or_en THEN ts_rank_cd(i.search_tsv, v_tsq_or_en, 1 | 32) ELSE 0 END,
        CASE WHEN v_tsq_or_ru IS NOT NULL AND i.search_tsv @@ v_tsq_or_ru THEN ts_rank_cd(i.search_tsv, v_tsq_or_ru, 1 | 32) ELSE 0 END
      ) AS rk_score
      FROM context.items i
      WHERE (p_include_archived OR i.archived_at IS NULL)
        AND (v_space IS NULL OR i.space = v_space)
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
  -- Trigram/substring fallback on lead search_text (runs ONLY when FTS finds < 3 hits)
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
        AND (v_space IS NULL OR i.space = v_space)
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

-- ============================================================================
-- 7. Agent-Friendly Views (SECURITY INVOKER -> RLS enforced)
-- ============================================================================

CREATE OR REPLACE VIEW context.active_items
WITH (security_invoker = true) AS
SELECT
  id, space, title, body, tags, external_key, starts_on, ends_on,
  version, created_by, updated_by, created_at, updated_at
FROM context.items
WHERE archived_at IS NULL;

CREATE OR REPLACE VIEW context.catalog
WITH (security_invoker = true) AS
SELECT
  i.space,
  t.tag,
  COUNT(*)::BIGINT AS item_count,
  MAX(i.updated_at) AS latest_update,
  MIN(i.ends_on) FILTER (WHERE i.ends_on IS NOT NULL) AS next_expiry
FROM context.items i
LEFT JOIN LATERAL unnest(CASE WHEN cardinality(i.tags) > 0 THEN i.tags ELSE ARRAY['(untagged)'] END) AS t(tag) ON TRUE
WHERE i.archived_at IS NULL
GROUP BY i.space, t.tag
ORDER BY i.space, item_count DESC, t.tag;

CREATE OR REPLACE VIEW context.expiring_soon
WITH (security_invoker = true) AS
SELECT
  id, space, title, tags, starts_on, ends_on,
  FLOOR(EXTRACT(EPOCH FROM (ends_on - now())) / 86400)::INTEGER AS days_left,
  updated_at
FROM context.items
WHERE archived_at IS NULL
  AND ends_on IS NOT NULL
  AND NOT ('travel' = ANY(tags) AND ends_on < now())
ORDER BY ends_on ASC;

CREATE OR REPLACE VIEW context.recent_changes
WITH (security_invoker = true) AS
SELECT
  a.id AS audit_id, a.changed_at, a.table_name, a.action, a.item_id, a.item_version,
  a.space,
  COALESCE(i.title, a.new_data->>'title', a.old_data->>'title') AS item_title,
  a.changed_by, a.actor_app, a.change_reason, a.changed_fields, a.old_data, a.new_data
FROM context.audit_log a
LEFT JOIN context.items i ON i.id = a.item_id
ORDER BY a.changed_at DESC, a.id DESC;

-- Google Docs-style revision timeline over context.audit_log (full typed state per version)
CREATE OR REPLACE VIEW context.item_versions
WITH (security_invoker = true) AS
SELECT
  item_id,
  item_version AS version,
  changed_at,
  changed_by,
  actor_app,
  change_reason,
  changed_fields,
  new_data->>'space'                      AS space,
  new_data->>'title'                      AS title,
  new_data->>'body'                       AS body,
  ARRAY(SELECT jsonb_array_elements_text(COALESCE(new_data->'tags', '[]'::jsonb))) AS tags,
  (new_data->>'starts_on')::TIMESTAMPTZ   AS starts_on,
  (new_data->>'ends_on')::TIMESTAMPTZ     AS ends_on,
  (new_data->>'archived_at')::TIMESTAMPTZ AS archived_at,
  old_data                                AS changed_from
FROM context.audit_log
WHERE table_name = 'context.items'
  AND action IN ('INSERT', 'UPDATE')
  AND new_data IS NOT NULL
  AND COALESCE((new_data->>'redacted')::BOOLEAN, FALSE) = FALSE;

-- Metadata-only view of active vault files (omits BYTEA so agents never dump binary hex)
CREATE OR REPLACE VIEW vault.active_files
WITH (security_invoker = true) AS
SELECT
  id, item_id, filename, description, mime_type, external_uri,
  (data IS NOT NULL) AS has_data,
  size_bytes, checksum, created_by, created_at
FROM vault.files
WHERE archived_at IS NULL;
