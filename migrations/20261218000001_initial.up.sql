-- PostgreSQL 18. Install pg_trgm and unaccent in public before migrating.
-- Helpers reference tables and views defined later in this transaction.
SET LOCAL check_function_bodies = off;
SET LOCAL search_path = pg_catalog;

-- Load pg_trgm before defining functions with a similarity threshold.
SELECT public.similarity('', '');

CREATE SCHEMA context;

CREATE SCHEMA ingest;

CREATE SCHEMA mcp;

CREATE SCHEMA vault;

CREATE FUNCTION context._acting_enabled_user_id() RETURNS uuid
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT u.id
  FROM context.users u
  WHERE u.id = context.acting_user_id()
    AND u.enabled = TRUE;
$$;

CREATE FUNCTION context._circle_access_any_for_user(p_circle text, p_user_id uuid) RETURNS smallint
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT COALESCE((
    SELECT context.role_rank(cm.role)
    FROM context.circle_members cm
    WHERE cm.circle = p_circle AND cm.user_id = p_user_id
  ), 0::SMALLINT);
$$;

CREATE FUNCTION context._circle_access_for_user(p_circle text, p_user_id uuid) RETURNS smallint
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT COALESCE((
    SELECT context.role_rank(cm.role)
    FROM context.circle_members cm
    JOIN context.circles c ON c.name = cm.circle AND c.archived_at IS NULL
    WHERE cm.circle = p_circle AND cm.user_id = p_user_id
  ), 0::SMALLINT);
$$;

CREATE FUNCTION context._item_access_for_user(p_item_id uuid, p_user_id uuid) RETURNS smallint
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT GREATEST(
    COALESCE((
      SELECT context.role_rank(im.role)
      FROM context.item_members im
      WHERE im.item_id = p_item_id AND im.user_id = p_user_id
    ), 0::SMALLINT),
    COALESCE((
      SELECT MAX(LEAST(context.role_rank(cm.role), context.role_rank(ic.access)))
      FROM context.item_circles ic
      JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
      JOIN context.circle_members cm ON cm.circle = ic.circle AND cm.user_id = p_user_id
      WHERE ic.item_id = p_item_id
    ), 0::SMALLINT)
  )::SMALLINT;
$$;

CREATE FUNCTION context._item_added_at_for_user(p_item_id uuid, p_user_id uuid) RETURNS timestamp with time zone
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT MIN(ts) FROM (
    SELECT im.added_at AS ts
    FROM context.item_members im
    WHERE im.item_id = p_item_id AND im.user_id = p_user_id
    UNION ALL
    SELECT GREATEST(ic.added_at, cm.joined_at) AS ts
    FROM context.item_circles ic
    JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
    JOIN context.circle_members cm ON cm.circle = ic.circle AND cm.user_id = p_user_id
    WHERE ic.item_id = p_item_id
  ) grants;
$$;

CREATE FUNCTION context._item_from_version_for_user(p_item_id uuid, p_user_id uuid) RETURNS integer
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT MIN(v) FROM (
    SELECT im.from_version AS v
    FROM context.item_members im
    WHERE im.item_id = p_item_id AND im.user_id = p_user_id
    UNION ALL
    SELECT ic.from_version AS v
    FROM context.item_circles ic
    JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
    JOIN context.circle_members cm ON cm.circle = ic.circle AND cm.user_id = p_user_id
    WHERE ic.item_id = p_item_id
  ) grants;
$$;

CREATE FUNCTION context._quota_charge(p_user uuid, p_resource text, delta bigint) RETURNS void
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog'
    AS $$
DECLARE
  limits RECORD;
  bucket TIMESTAMP;
  account UUID;
  total BIGINT;
BEGIN
  IF delta = 0 THEN RETURN; END IF;
  SELECT * INTO limits FROM context._quota_limits(p_user, p_resource);
  FOREACH account IN ARRAY ARRAY[NULL::uuid, p_user] LOOP
    INSERT INTO context.quota_usage(user_id, resource, used)
    VALUES (account, p_resource, 0) ON CONFLICT DO NOTHING;
    IF p_resource = 'embedding_bytes' AND account IS NULL THEN
      -- Read the clock after waiting so a queued request cannot undo rollover.
      PERFORM 1 FROM context.quota_usage
      WHERE user_id IS NULL AND resource = p_resource FOR UPDATE;
      bucket := date_trunc(limits.period, clock_timestamp() AT TIME ZONE 'UTC');
    END IF;
    UPDATE context.quota_usage
    SET used = CASE WHEN period_start IS DISTINCT FROM bucket THEN delta ELSE used + delta END,
        period_start = bucket
    WHERE resource = p_resource AND (user_id = account OR (account IS NULL AND user_id IS NULL))
    RETURNING used INTO STRICT total;
    IF delta > 0 AND total > (CASE WHEN account IS NULL THEN limits.server_cap ELSE limits.user_cap END) THEN
      RAISE EXCEPTION 'Quota exceeded' USING ERRCODE = 'LC429', DETAIL = p_resource;
    END IF;
    EXIT WHEN p_user IS NULL;
  END LOOP;
END;
$$;

CREATE FUNCTION context._quota_limits(p_user uuid, p_resource text, OUT server_cap bigint, OUT user_cap bigint, OUT period text) RETURNS record
    LANGUAGE plpgsql STABLE
    SET search_path TO 'pg_catalog'
    AS $$
DECLARE
  cfg JSONB := nullif(current_setting('myctx.quotas', true), '')::jsonb;
  account TEXT;
BEGIN
  IF cfg IS NULL THEN RETURN; END IF;
  IF cfg->'users' <> '{}'::jsonb THEN
    SELECT username INTO account FROM context.users WHERE id = p_user;
  END IF;
  server_cap := (cfg->'server'->>p_resource)::bigint;
  user_cap := coalesce(cfg->'users'->account->>p_resource, cfg->'per_user'->>p_resource)::bigint;
  period := coalesce(cfg->>'period', 'month');
END;
$$;

CREATE FUNCTION context._secret_from_version_for_user(p_item_id uuid, p_user_id uuid) RETURNS integer
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT MIN(v) FROM (
    SELECT im.from_secret_version AS v
    FROM context.item_members im
    WHERE im.item_id = p_item_id AND im.user_id = p_user_id
    UNION ALL
    SELECT ic.from_secret_version AS v
    FROM context.item_circles ic
    JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
    JOIN context.circle_members cm ON cm.circle = ic.circle AND cm.user_id = p_user_id
    WHERE ic.item_id = p_item_id
  ) grants;
$$;

CREATE FUNCTION context.acting_role() RETURNS text
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT context.acting_user();
$$;

CREATE FUNCTION context.acting_scopes() RETURNS text[]
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog'
    AS $$
  SELECT CASE
    WHEN NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.scopes', true), '')), '') IS NULL
      THEN '{}'::TEXT[]
    ELSE COALESCE(
      ARRAY(
        SELECT btrim(s)
        FROM unnest(
          string_to_array(
            pg_catalog.current_setting('myctx.scopes', true),
            ','
          )
        ) AS s
        WHERE btrim(s) <> ''
      ),
      '{}'::TEXT[]
    )
  END;
$$;

CREATE FUNCTION context.acting_user() RETURNS text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT u.username
  FROM context.users u
  WHERE u.id = context.acting_user_id()
    AND u.enabled = TRUE;
$$;

CREATE FUNCTION context.acting_user_id() RETURNS uuid
    LANGUAGE plpgsql STABLE
    SET search_path TO 'pg_catalog'
    AS $$
DECLARE
  v_raw TEXT;
BEGIN
  v_raw := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.user_id', true), '')), '');
  IF v_raw IS NULL THEN
    RETURN NULL;
  END IF;
  RETURN v_raw::UUID;
EXCEPTION WHEN invalid_text_representation THEN
  RETURN NULL;
END;
$$;

CREATE FUNCTION context.assert_upload_publishable(p_file_id uuid, p_external_uri text) RETURNS boolean
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog'
    AS $$
  SELECT EXISTS (
    SELECT 1
    FROM mcp.blob_uploads
    WHERE user_id = context.acting_user_id()
      AND file_id = p_file_id
      AND ('store:' || store_name || '/v1/' || blob_id::text) = p_external_uri
      AND status = 'object_committed'
  );
$$;

CREATE FUNCTION context.clear_item_embeddings() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context', 'pg_temp'
    AS $$
BEGIN
  DELETE FROM context.item_embeddings WHERE item_id = OLD.id;
  RETURN NULL;
END;
$$;

CREATE FUNCTION context.embedding_access(p_space text) RETURNS smallint
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context', 'pg_temp'
    AS $$
  SELECT CASE
    WHEN NOT EXISTS (SELECT FROM context.embedding_users
                     WHERE user_id = context._acting_enabled_user_id()) THEN 0::smallint
    WHEN p_space = context.acting_user() THEN 3::smallint
    WHEN EXISTS (SELECT FROM context.embedding_circles WHERE circle = p_space)
      THEN context.my_circle_access(p_space)
    ELSE 0::smallint
  END;
$$;

CREATE FUNCTION context.grant_static_roles() RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context', 'vault', 'mcp', 'ingest'
    AS $$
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
    GRANT SELECT, INSERT ON context.item_embeddings TO lifecontext_user;
    GRANT EXECUTE ON FUNCTION context.embedding_access(TEXT),
      context.reserve_embedding_bytes(BIGINT, UUID) TO lifecontext_user;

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
    GRANT SELECT, INSERT ON vault.file_pages TO lifecontext_vault;
    GRANT EXECUTE ON FUNCTION context.upload_budget(BOOLEAN, UUID) TO lifecontext_vault;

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

CREATE FUNCTION context.has_scope(p_required text) RETURNS boolean
    LANGUAGE plpgsql STABLE
    SET search_path TO 'pg_catalog', 'context'
    AS $$
DECLARE
  v_scopes TEXT[];
BEGIN
  IF p_required IS NULL
     OR p_required NOT IN (
       'context:read', 'context:write', 'sharing:write',
       'vault:read', 'vault:write',
       'sources:read', 'sources:write',
       'console:full'
     ) THEN
    RETURN FALSE;
  END IF;

  v_scopes := context.acting_scopes();
  IF cardinality(v_scopes) = 0 THEN
    RETURN FALSE;
  END IF;

  IF 'console:full' = ANY(v_scopes) THEN
    RETURN TRUE;
  END IF;

  RETURN CASE p_required
    WHEN 'context:write' THEN
      'context:write' = ANY(v_scopes) AND 'context:read' = ANY(v_scopes)
    WHEN 'sharing:write' THEN
      'sharing:write' = ANY(v_scopes) AND 'context:read' = ANY(v_scopes)
    WHEN 'vault:write' THEN
      'vault:write' = ANY(v_scopes) AND 'vault:read' = ANY(v_scopes)
    WHEN 'sources:write' THEN
      'sources:write' = ANY(v_scopes) AND 'sources:read' = ANY(v_scopes)
    WHEN 'context:read' THEN
      'context:read' = ANY(v_scopes)
    WHEN 'vault:read' THEN
      'vault:read' = ANY(v_scopes)
    WHEN 'sources:read' THEN
      'sources:read' = ANY(v_scopes)
    WHEN 'console:full' THEN
      FALSE
    ELSE FALSE
  END;
END;
$$;

CREATE FUNCTION context.item_current_space(p_item_id uuid) RETURNS text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT CASE
    WHEN context.has_scope('context:read')
         AND context._item_access_for_user(p_item_id, context._acting_enabled_user_id()) >= 1
      THEN (SELECT i.space FROM context.items i WHERE i.id = p_item_id)
    ELSE NULL
  END;
$$;

CREATE FUNCTION context.item_has_secret(p_item_id uuid) RETURNS boolean
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context', 'vault'
    AS $$
DECLARE
  v_uid UUID := context._acting_enabled_user_id();
BEGIN
  IF p_item_id IS NULL
     OR v_uid IS NULL
     OR NOT context.has_scope('context:read')
     OR context._item_access_for_user(p_item_id, v_uid) < 1 THEN
    RETURN FALSE;
  END IF;

  RETURN EXISTS (
    SELECT 1
    FROM vault.secrets s
    WHERE s.item_id = p_item_id
  );
END;
$$;

CREATE FUNCTION context.my_circle_access(p_circle text) RETURNS smallint
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT context._circle_access_for_user(p_circle, context._acting_enabled_user_id());
$$;

CREATE FUNCTION context.my_circle_access_any(p_circle text) RETURNS smallint
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT context._circle_access_any_for_user(p_circle, context._acting_enabled_user_id());
$$;

CREATE FUNCTION context.my_circle_member_exists(p_circle text) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT EXISTS (
    SELECT 1
    FROM context.circle_members cm
    WHERE cm.circle = p_circle
      AND cm.user_id = context._acting_enabled_user_id()
  );
$$;

CREATE FUNCTION context.my_circle_role(p_circle text) RETURNS text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT cm.role
  FROM context.circle_members cm
  JOIN context.circles c ON c.name = cm.circle AND c.archived_at IS NULL
  WHERE cm.circle = p_circle
    AND cm.user_id = context._acting_enabled_user_id();
$$;

CREATE FUNCTION context.my_circles() RETURNS TABLE(circle text, role text, auto_co_own boolean, description text, member_count bigint, item_count bigint)
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT
    c.name AS circle,
    cm.role,
    c.auto_co_own,
    c.description,
    (SELECT COUNT(*)::BIGINT FROM context.circle_members m WHERE m.circle = c.name) AS member_count,
    (SELECT COUNT(*)::BIGINT
     FROM context.item_circles ic
     JOIN context.items i ON i.id = ic.item_id
     WHERE ic.circle = c.name AND i.archived_at IS NULL) AS item_count
  FROM context.circles c
  JOIN context.circle_members cm
    ON cm.circle = c.name
   AND cm.user_id = context.acting_user_id()
  WHERE c.archived_at IS NULL
    AND context.my_is_enabled()
  ORDER BY c.name;
$$;

CREATE FUNCTION context.my_is_enabled() RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT EXISTS (
    SELECT 1
    FROM context.users u
    WHERE u.id = context.acting_user_id()
      AND u.enabled = TRUE
  );
$$;

CREATE FUNCTION context.my_item_access(p_item_id uuid) RETURNS smallint
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT context._item_access_for_user(p_item_id, context._acting_enabled_user_id());
$$;

CREATE FUNCTION context.my_item_access_name(p_item_id uuid) RETURNS text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT CASE context._item_access_for_user(p_item_id, context._acting_enabled_user_id())
    WHEN 3 THEN 'owner'
    WHEN 2 THEN 'write'
    WHEN 1 THEN 'read'
    ELSE NULL
  END;
$$;

CREATE FUNCTION context.my_item_added_at(p_item_id uuid) RETURNS timestamp with time zone
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT context._item_added_at_for_user(p_item_id, context._acting_enabled_user_id());
$$;

CREATE FUNCTION context.my_item_from_version(p_item_id uuid) RETURNS integer
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT context._item_from_version_for_user(p_item_id, context._acting_enabled_user_id());
$$;

CREATE FUNCTION context.my_search_expansions(p_word text) RETURNS TABLE(word text, weight real)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context', 'pg_temp'
    SET "pg_trgm.similarity_threshold" TO '0.4'
    AS $_$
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
$_$;

CREATE FUNCTION context.my_secret_from_version(p_item_id uuid) RETURNS integer
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT context._secret_from_version_for_user(p_item_id, context._acting_enabled_user_id());
$$;

CREATE FUNCTION context.reserve_embedding_bytes(p_bytes bigint, p_item uuid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog'
    AS $$
DECLARE
  account UUID := context._acting_enabled_user_id();
BEGIN
  IF account IS NULL OR NOT context.has_scope('context:read') OR p_bytes IS NULL OR p_bytes <= 0 THEN
    RAISE insufficient_privilege;
  END IF;
  IF p_item IS NOT NULL THEN
    SELECT o.user_id INTO account
    FROM context.items i JOIN context.quota_objects o ON o.object_id = i.id AND o.kind = 'content_bytes'
    WHERE i.id = p_item AND context.has_scope('context:write')
      AND context.embedding_access(i.space) >= 2 AND context.my_item_access(i.id) >= 2
      AND NOT ('no-embed' = ANY(i.tags));
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
  END IF;
  PERFORM context._quota_charge(account, 'embedding_bytes', p_bytes);
END;
$$;

CREATE FUNCTION context.resolve_user_id(p_username text) RETURNS uuid
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT u.id
  FROM context.users u
  WHERE u.username = lower(btrim(COALESCE(p_username, '')))
    AND u.enabled = TRUE;
$$;

CREATE FUNCTION context.revoke_my_sessions() RETURNS timestamp with time zone
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context', 'mcp'
    AS $$
DECLARE
  v_uid        UUID := context._acting_enabled_user_id();
  v_old_cutoff TIMESTAMPTZ;
  v_cutoff     TIMESTAMPTZ;
  v_next_sec   TIMESTAMPTZ;
BEGIN
  IF v_uid IS NULL OR NOT context.has_scope('console:full') THEN
    RAISE EXCEPTION 'permission denied: console:full scope and active user required to revoke sessions'
      USING ERRCODE = '42501';
  END IF;

  SELECT u.tokens_valid_after INTO v_old_cutoff
  FROM context.users u
  WHERE u.id = v_uid
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'permission denied: user account % is not active', v_uid
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;

  v_next_sec := date_trunc('second', now()) + interval '1 second';
  IF v_old_cutoff IS NOT NULL AND v_old_cutoff >= v_next_sec THEN
    v_cutoff := date_trunc('second', v_old_cutoff) + interval '1 second';
  ELSE
    v_cutoff := GREATEST(COALESCE(v_old_cutoff, to_timestamp(0)), v_next_sec);
  END IF;

  UPDATE context.users
  SET tokens_valid_after = v_cutoff
  WHERE id = v_uid;

  UPDATE mcp.web_sessions
  SET revoked_at = now()
  WHERE user_id = v_uid
    AND revoked_at IS NULL;

  RETURN v_cutoff;
END;
$$;

CREATE FUNCTION context.role_rank(p_role text) RETURNS smallint
    LANGUAGE sql IMMUTABLE
    AS $$
  SELECT CASE p_role
    WHEN 'owner' THEN 3::SMALLINT
    WHEN 'write' THEN 2::SMALLINT
    WHEN 'read'  THEN 1::SMALLINT
    ELSE 0::SMALLINT
  END;
$$;

CREATE FUNCTION context.search(p_query text DEFAULT NULL::text, p_space text DEFAULT NULL::text, p_tags text[] DEFAULT NULL::text[], p_include_archived boolean DEFAULT false, p_limit integer DEFAULT 10) RETURNS TABLE(id uuid, space text, title text, snippet text, tags text[], external_key text, starts_on timestamp with time zone, ends_on timestamp with time zone, version integer, updated_at timestamp with time zone, updated_by text, score double precision, match_type text)
    LANGUAGE plpgsql STABLE
    SET search_path TO 'context', 'public', 'pg_catalog'
    AS $_$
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
$_$;

CREATE FUNCTION context.search_norm(p_text text) RETURNS text
    LANGUAGE sql STABLE PARALLEL SAFE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
  SELECT btrim(regexp_replace(lower(public.unaccent(COALESCE(p_text, ''))), '[^[:alnum:]]+', ' ', 'g'));
$$;

COMMENT ON FUNCTION context.search_norm(p_text text) IS 'Search text normalisation shared by context.search_vector and context.search. Changing it requires recomputing context.items.search_tsv.';

CREATE FUNCTION context.search_set_languages(p_languages regconfig[]) RETURNS bigint
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'context', 'pg_temp'
    AS $$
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
  UPDATE context.items SET search_tsv = context.search_vector(title, tags || search_aliases, body);
  GET DIAGNOSTICS v_items = ROW_COUNT;
  RETURN v_items;
END;
$$;

CREATE FUNCTION context.search_vector(p_title text, p_tags text[], p_body text) RETURNS tsvector
    LANGUAGE plpgsql STABLE
    SET search_path TO 'pg_catalog', 'context', 'pg_temp'
    AS $$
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

CREATE FUNCTION context.track_storage_quota() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog'
    AS $$
DECLARE
  resource TEXT := TG_ARGV[0];
  account UUID;
  delta BIGINT;
BEGIN
  IF TG_OP = 'INSERT' THEN
    account := context.acting_user_id();
    INSERT INTO context.quota_objects VALUES (resource, NEW.id, account);
  ELSIF TG_OP = 'DELETE' THEN
    DELETE FROM context.quota_objects WHERE kind = resource AND object_id = OLD.id
    RETURNING user_id INTO STRICT account;
  ELSE
    SELECT user_id INTO STRICT account FROM context.quota_objects WHERE kind = resource AND object_id = OLD.id;
  END IF;
  IF resource = 'content_bytes' THEN
    IF TG_OP <> 'UPDATE' THEN
      PERFORM context._quota_charge(account, 'documents', CASE WHEN TG_OP = 'INSERT' THEN 1 ELSE -1 END);
    END IF;
    delta := coalesce(octet_length(NEW.title)::bigint + octet_length(NEW.body), 0)
           - coalesce(octet_length(OLD.title)::bigint + octet_length(OLD.body), 0);
  ELSE
    delta := coalesce(NEW.size_bytes, NEW.external_size_bytes, 0)
           - coalesce(OLD.size_bytes, OLD.external_size_bytes, 0);
  END IF;
  PERFORM context._quota_charge(account, resource, delta);
  RETURN NULL;
END;
$$;

CREATE FUNCTION context.trg_audit_acl() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
DECLARE
  v_table   TEXT := TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME;
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_app     TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason  TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
  v_item_id UUID := NULL;
  v_space   TEXT;
  v_old     JSONB := NULL;
  v_new     JSONB := NULL;
  v_changed TEXT[] := '{}';
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_pg_role = 'lifecontext_mcp' AND v_user_id IS NULL THEN
      v_actor := COALESCE(v_app, 'system');
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  -- Skip redundant noise from automatic creator bootstrap inside item/circle creation
  -- (while STILL logging auto-detach DELETEs from circle_members -> item_circles!)
  IF pg_trigger_depth() > 1 AND NOT (TG_TABLE_NAME = 'item_circles' AND TG_OP = 'DELETE') THEN
    RETURN COALESCE(NEW, OLD);
  END IF;

  IF TG_OP IN ('UPDATE', 'DELETE') THEN v_old := to_jsonb(OLD) - 'acl_ready'; END IF;
  IF TG_OP IN ('INSERT', 'UPDATE') THEN v_new := to_jsonb(NEW) - 'acl_ready'; END IF;

  IF TG_TABLE_NAME = 'circles' THEN
    v_space := COALESCE(NEW.name, OLD.name);
  ELSIF TG_TABLE_NAME = 'circle_members' THEN
    v_space := COALESCE(NEW.circle, OLD.circle);
  ELSIF TG_TABLE_NAME = 'item_members' THEN
    v_item_id := COALESCE(NEW.item_id, OLD.item_id);
    SELECT i.space INTO v_space FROM context.items i WHERE i.id = v_item_id;
  ELSIF TG_TABLE_NAME = 'item_circles' THEN
    v_item_id := COALESCE(NEW.item_id, OLD.item_id);
    v_space := COALESCE(NEW.circle, OLD.circle);
    IF pg_trigger_depth() > 1 AND TG_OP = 'DELETE' AND v_reason IS NULL THEN
      v_reason := 'Auto-detached after sole owner left circle';
    END IF;
  END IF;

  IF v_space IS NULL THEN
    RETURN COALESCE(NEW, OLD);
  END IF;

  IF TG_OP = 'INSERT' THEN
    v_changed := COALESCE(ARRAY(SELECT k FROM jsonb_object_keys(v_new) AS k ORDER BY k), '{}');
  ELSIF TG_OP = 'UPDATE' THEN
    v_changed := COALESCE(ARRAY(
      SELECT k FROM jsonb_object_keys(v_new) AS k
      WHERE (v_old -> k) IS DISTINCT FROM (v_new -> k)
      ORDER BY k
    ), '{}');
    IF cardinality(v_changed) = 0 THEN
      RETURN NEW;
    END IF;
  ELSE
    v_changed := COALESCE(ARRAY(SELECT k FROM jsonb_object_keys(v_old) AS k ORDER BY k), '{}');
  END IF;

  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    v_table, TG_OP, v_item_id, NULL, v_space,
    v_actor, v_app, v_reason, v_changed, v_old, v_new
  );

  RETURN COALESCE(NEW, OLD);
END;
$$;

CREATE FUNCTION context.trg_audit_item_links() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
DECLARE
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_app     TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason  TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
  v_from_id UUID := COALESCE(NEW.from_id, OLD.from_id);
  v_space   TEXT;
  v_old     JSONB := NULL;
  v_new     JSONB := NULL;
  v_changed TEXT[];
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  IF TG_OP = 'UPDATE' AND OLD.note IS NOT DISTINCT FROM NEW.note THEN
    RETURN NEW;
  END IF;

  SELECT i.space INTO v_space
  FROM context.items i
  WHERE i.id = v_from_id;

  IF v_space IS NULL THEN
    RETURN COALESCE(NEW, OLD);
  END IF;

  IF TG_OP = 'INSERT' THEN
    v_new := jsonb_build_object(
      'to_id',    NEW.to_id,
      'relation', NEW.relation,
      'note',     NEW.note
    );
    v_changed := ARRAY['note', 'relation', 'to_id'];
  ELSIF TG_OP = 'UPDATE' THEN
    v_old := jsonb_build_object(
      'to_id',    OLD.to_id,
      'relation', OLD.relation,
      'note',     OLD.note
    );
    v_new := jsonb_build_object(
      'to_id',    NEW.to_id,
      'relation', NEW.relation,
      'note',     NEW.note
    );
    v_changed := ARRAY['note'];
  ELSE
    v_old := jsonb_build_object(
      'to_id',    OLD.to_id,
      'relation', OLD.relation,
      'note',     OLD.note
    );
    v_changed := ARRAY['note', 'relation', 'to_id'];
  END IF;

  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'context.item_links', TG_OP, v_from_id, NULL, v_space,
    v_actor, v_app, v_reason, v_changed, v_old, v_new
  );

  RETURN COALESCE(NEW, OLD);
END;
$$;

CREATE FUNCTION context.trg_audit_items() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context', 'pg_temp'
    AS $$
DECLARE
  v_internal CONSTANT TEXT[] := ARRAY['id', 'search_aliases', 'search_tsv', 'search_text', 'updated_at', 'updated_by', 'created_at', 'created_by', 'version', 'acl_ready'];
  v_user_id  UUID := context.acting_user_id();
  v_actor    TEXT := context.acting_user();
  v_pg_role  TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_app      TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason   TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
  v_old      JSONB;
  v_new      JSONB;
  v_changed  TEXT[];
  v_old_diff JSONB;
  v_space    TEXT;
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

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

    SELECT
      COALESCE(array_agg(k ORDER BY k), '{}'),
      COALESCE(jsonb_object_agg(k, v_old -> k), '{}'::jsonb)
    INTO v_changed, v_old_diff
    FROM jsonb_object_keys(v_new) AS k
    WHERE (v_old -> k) IS DISTINCT FROM (v_new -> k);

    IF cardinality(v_changed) = 0 THEN
      RETURN NEW;
    END IF;

    IF OLD.space IS DISTINCT FROM NEW.space THEN
      IF EXISTS (SELECT 1 FROM context.circles c WHERE c.name = NEW.space) THEN
        v_space    := NEW.space;
        v_old_diff := jsonb_build_object('space', OLD.space, 'redacted', true);
      ELSIF EXISTS (SELECT 1 FROM context.circles c WHERE c.name = OLD.space) THEN
        v_space := OLD.space;
        v_new   := jsonb_build_object('space', NEW.space, 'redacted', true);
      ELSE
        -- Personal-to-personal rename (e.g. username rename): no circle boundary crossed
        v_space := NEW.space;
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

CREATE FUNCTION context.trg_audit_users() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
DECLARE
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_app     TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason  TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
  v_old_raw JSONB;
  v_old     JSONB := NULL;
  v_new     JSONB;
  v_changed TEXT[] := '{}';
BEGIN
  IF v_actor IS NULL THEN
    IF TG_OP = 'UPDATE'
       AND OLD.enabled = TRUE
       AND NEW.enabled = FALSE
       AND OLD.id = v_user_id THEN
      v_actor := NEW.username;
    ELSIF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_pg_role = 'lifecontext_mcp' AND v_user_id IS NULL THEN
      v_actor := COALESCE(v_app, 'system');
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  v_new := jsonb_build_object(
    'user_id',             NEW.id,
    'username',            NEW.username,
    'display_name',        NEW.display_name,
    'enabled',             NEW.enabled,
    'tokens_valid_after',  NEW.tokens_valid_after,
    'merged_into_user_id', NEW.merged_into_user_id
  );

  IF TG_OP = 'INSERT' THEN
    v_changed := ARRAY(SELECT k FROM jsonb_object_keys(v_new) AS k ORDER BY k);
  ELSE
    v_old_raw := jsonb_build_object(
      'user_id',             OLD.id,
      'username',            OLD.username,
      'display_name',        OLD.display_name,
      'enabled',             OLD.enabled,
      'tokens_valid_after',  OLD.tokens_valid_after,
      'merged_into_user_id', OLD.merged_into_user_id
    );

    SELECT
      COALESCE(array_agg(k ORDER BY k), '{}'),
      COALESCE(jsonb_object_agg(k, v_old_raw -> k), '{}'::jsonb)
    INTO v_changed, v_old
    FROM jsonb_object_keys(v_new) AS k
    WHERE (v_old_raw -> k) IS DISTINCT FROM (v_new -> k);

    IF cardinality(v_changed) = 0 THEN
      RETURN NEW;
    END IF;
  END IF;

  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'context.users', TG_OP, NULL, NULL, NEW.username,
    v_actor, v_app, v_reason, v_changed, v_old, v_new
  );

  RETURN NEW;
END;
$$;

CREATE FUNCTION context.trg_audit_vault() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context', 'vault'
    AS $$
DECLARE
  v_table   TEXT := TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME;
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_app     TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason  TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
  v_item_id UUID := COALESCE(NEW.item_id, OLD.item_id);
  v_ver     INTEGER := NULL;
  v_space   TEXT;
  v_changed TEXT[] := '{}';
  v_old     JSONB;
  v_new     JSONB;
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT i.space INTO v_space FROM context.items i WHERE i.id = v_item_id;
  IF v_space IS NULL THEN RETURN COALESCE(NEW, OLD); END IF;

  IF TG_TABLE_NAME = 'secrets' THEN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
      v_old := jsonb_build_object('keys', COALESCE((SELECT jsonb_agg(k ORDER BY k) FROM jsonb_object_keys(OLD.data) AS k), '[]'::jsonb));
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
      v_ver := NEW.version;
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

  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    v_table, TG_OP, v_item_id, v_ver, v_space, v_actor, v_app, v_reason, v_changed, v_old, v_new
  );

  IF TG_TABLE_NAME = 'secrets' AND TG_OP IN ('INSERT', 'UPDATE') THEN
    INSERT INTO vault.secret_versions (
      item_id, version, space, data, changed_fields, changed_at, changed_by, actor_app, change_reason
    )
    VALUES (
      v_item_id, v_ver, v_space, NEW.data, v_changed, NEW.updated_at, v_actor, v_app, v_reason
    );
  END IF;

  RETURN COALESCE(NEW, OLD);
END;
$$;

CREATE FUNCTION context.trg_circle_members_after_delete_detach() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
DECLARE
  v_item_ids UUID[];
BEGIN
  -- Parent circle row is already locked FOR UPDATE by trg_circle_members_before_write.
  -- Lock all candidate items in canonical ORDER BY id ASC before deleting item_circles links.
  SELECT COALESCE(ARRAY_AGG(locked.id ORDER BY locked.id), '{}'::UUID[])
  INTO v_item_ids
  FROM (
    SELECT i.id
    FROM context.items i
    JOIN context.item_circles ic ON ic.item_id = i.id AND ic.circle = OLD.circle
    WHERE NOT EXISTS (
      SELECT 1
      FROM context.item_members im
      JOIN context.circle_members cm ON cm.circle = OLD.circle AND cm.user_id = im.user_id
      WHERE im.item_id = i.id AND im.role = 'owner'
    )
    ORDER BY i.id ASC
    FOR UPDATE OF i
  ) locked;

  IF cardinality(v_item_ids) > 0 THEN
    DELETE FROM context.item_circles
    WHERE circle = OLD.circle AND item_id = ANY(v_item_ids);
  END IF;

  RETURN OLD;
END;
$$;

CREATE FUNCTION context.trg_circle_members_before_write() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
DECLARE
  v_caller_id    UUID := context.acting_user_id();
  v_actor        TEXT := context.acting_user();
  v_pg_role      TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_other_owners INTEGER;
  v_archived     TIMESTAMPTZ;
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_pg_role = 'lifecontext_mcp' AND v_caller_id IS NULL THEN
      v_actor := COALESCE(
        NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''),
        'system'
      );
    ELSIF v_caller_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_caller_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  IF TG_OP = 'INSERT' THEN
    NEW.circle := lower(btrim(NEW.circle));

    -- Canonical lock order: lock context.circles first
    SELECT c.archived_at INTO v_archived
    FROM context.circles c
    WHERE c.name = NEW.circle
    FOR SHARE;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Circle % does not exist', NEW.circle
        USING ERRCODE = '23503';
    END IF;
    IF v_archived IS NOT NULL AND pg_trigger_depth() = 1 THEN
      RAISE EXCEPTION 'Cannot add members to archived circle %', NEW.circle
        USING ERRCODE = '23514', DETAIL = 'circle_archived';
    END IF;

    IF NEW.user_id IS NULL OR NOT EXISTS (SELECT 1 FROM context.users WHERE id = NEW.user_id) THEN
      RAISE EXCEPTION 'User % does not exist', NEW.user_id
        USING ERRCODE = '23514', DETAIL = 'member_not_found';
    END IF;

    IF v_pg_role IN ('postgres', 'context', 'lifecontext_mcp')
       AND v_caller_id IS NULL
       AND NULLIF(btrim(COALESCE(NEW.invited_by, '')), '') IS NOT NULL THEN
      NEW.invited_by := lower(btrim(NEW.invited_by));
    ELSE
      NEW.invited_by := v_actor;
    END IF;
    NEW.joined_at := now();
    RETURN NEW;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    NEW.circle     := OLD.circle;
    NEW.user_id    := OLD.user_id;
    NEW.joined_at  := OLD.joined_at;
    NEW.invited_by := OLD.invited_by;

    IF OLD.role = 'owner' AND NEW.role <> 'owner' THEN
      IF OLD.user_id IS DISTINCT FROM v_caller_id AND pg_trigger_depth() = 1 THEN
        RAISE EXCEPTION 'Cannot demote another owner of circle %', OLD.circle
          USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_owner';
      END IF;

      -- Canonical lock order: lock parent circle row FOR UPDATE before counting remaining owners
      PERFORM 1 FROM context.circles WHERE name = OLD.circle FOR UPDATE;

      SELECT COUNT(*)::INTEGER INTO v_other_owners
      FROM context.circle_members
      WHERE circle = OLD.circle AND role = 'owner' AND user_id <> OLD.user_id;

      IF v_other_owners = 0 THEN
        RAISE EXCEPTION 'Cannot demote the last owner of circle %', OLD.circle
          USING ERRCODE = '23514', DETAIL = 'last_owner_protected';
      END IF;
    END IF;
    RETURN NEW;
  END IF;

  -- TG_OP = 'DELETE'
  PERFORM 1 FROM context.circles WHERE name = OLD.circle FOR UPDATE;

  IF OLD.role = 'owner' THEN
    IF OLD.user_id IS DISTINCT FROM v_caller_id AND pg_trigger_depth() = 1 THEN
      RAISE EXCEPTION 'Cannot remove another owner from circle %', OLD.circle
        USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_owner';
    END IF;

    SELECT COUNT(*)::INTEGER INTO v_other_owners
    FROM context.circle_members
    WHERE circle = OLD.circle AND role = 'owner' AND user_id <> OLD.user_id;

    IF v_other_owners = 0 THEN
      RAISE EXCEPTION 'Cannot remove the last owner from circle %', OLD.circle
        USING ERRCODE = '23514', DETAIL = 'last_owner_protected';
    END IF;
  END IF;

  RETURN OLD;
END;
$$;

CREATE FUNCTION context.trg_circles_after_insert_owner() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
DECLARE
  v_owner_id UUID;
BEGIN
  v_owner_id := context._acting_enabled_user_id();

  IF v_owner_id IS NULL THEN
    SELECT u.id INTO v_owner_id
    FROM context.users u
    WHERE u.username = NEW.created_by;
  END IF;

  IF v_owner_id IS NOT NULL THEN
    INSERT INTO context.circle_members (circle, user_id, role, invited_by, joined_at)
    VALUES (NEW.name, v_owner_id, 'owner', NEW.created_by, NEW.created_at)
    ON CONFLICT (circle, user_id) DO NOTHING;
  END IF;

  UPDATE context.circles SET acl_ready = TRUE WHERE name = NEW.name AND NOT acl_ready;
  RETURN NEW;
END;
$$;

CREATE FUNCTION context.trg_circles_before_write() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
DECLARE
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  NEW.name        := lower(btrim(NEW.name));
  NEW.description := btrim(COALESCE(NEW.description, ''));

  IF TG_OP = 'INSERT' THEN
    -- Serialize users <-> circles namespace collision check under shared per-name advisory lock
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(NEW.name, 7101));

    IF EXISTS (SELECT 1 FROM context.users WHERE username = NEW.name) THEN
      RAISE EXCEPTION 'Circle name % conflicts with an existing user', NEW.name
        USING ERRCODE = '23514', DETAIL = 'circle_name_reserved';
    END IF;

    -- Normal runtime roles cannot spoof created_by; offline owner/superuser bootstrap may pass explicit created_by
    IF v_pg_role NOT IN ('postgres', 'context') OR NULLIF(btrim(COALESCE(NEW.created_by, '')), '') IS NULL THEN
      NEW.created_by := v_actor;
    ELSE
      NEW.created_by := lower(btrim(NEW.created_by));
    END IF;
    NEW.created_at := now();
    NEW.acl_ready  := FALSE;
  ELSE
    NEW.name       := OLD.name;
    NEW.created_by := OLD.created_by;
    NEW.created_at := OLD.created_at;
    IF pg_trigger_depth() = 1 THEN
      NEW.acl_ready := OLD.acl_ready;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION context.trg_guard_vault_space_move() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context', 'vault'
    AS $$
DECLARE
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
BEGIN
  IF NEW.space IS DISTINCT FROM OLD.space
     AND pg_trigger_depth() = 1
     AND v_pg_role NOT IN ('postgres', 'context')
     AND (
       NOT pg_catalog.has_schema_privilege(v_pg_role, 'vault', 'USAGE')
       OR NOT context.my_is_enabled()
       OR NOT context.has_scope('vault:write')
     ) THEN
    IF EXISTS (SELECT 1 FROM vault.secrets WHERE item_id = OLD.id)
       OR EXISTS (SELECT 1 FROM vault.files WHERE item_id = OLD.id) THEN
      RAISE EXCEPTION 'permission denied: cannot move item with vault attachments without vault access'
        USING ERRCODE = '42501', DETAIL = 'vault_access_denied';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION context.trg_item_circles_after_delete_space_sync() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
DECLARE
  v_cur_space TEXT;
  v_ext_key   TEXT;
  v_created   TEXT;
  v_archived  TIMESTAMPTZ;
  v_new_space TEXT;
  v_new_ext   TEXT;
BEGIN
  SELECT i.space, i.external_key, i.created_by, i.archived_at
  INTO v_cur_space, v_ext_key, v_created, v_archived
  FROM context.items i
  WHERE i.id = OLD.item_id
  FOR UPDATE;

  IF NOT FOUND OR v_cur_space <> OLD.circle THEN
    RETURN OLD;
  END IF;

  -- Prefer another remaining active linked circle; otherwise a remaining owner's current personal username
  SELECT ic.circle INTO v_new_space
  FROM context.item_circles ic
  JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
  WHERE ic.item_id = OLD.item_id
  ORDER BY ic.circle ASC
  LIMIT 1;

  IF v_new_space IS NULL THEN
    SELECT u.username INTO v_new_space
    FROM context.item_members im
    JOIN context.users u ON u.id = im.user_id
    WHERE im.item_id = OLD.item_id AND im.role = 'owner'
    ORDER BY (u.username = v_created) DESC, u.username ASC
    LIMIT 1;
  END IF;

  IF v_new_space IS NULL OR v_new_space = v_cur_space THEN
    RETURN OLD;
  END IF;

  v_new_ext := v_ext_key;
  IF v_ext_key IS NOT NULL AND v_archived IS NULL THEN
    IF EXISTS (
      SELECT 1 FROM context.items
      WHERE space = v_new_space
        AND external_key = v_ext_key
        AND archived_at IS NULL
        AND id <> OLD.item_id
    ) THEN
      v_new_ext := left(v_ext_key, 175) || ':detached:' || left(OLD.item_id::TEXT, 8);
    END IF;
  END IF;

  UPDATE context.items
  SET space = v_new_space, external_key = v_new_ext
  WHERE id = OLD.item_id;

  RETURN OLD;
END;
$$;

CREATE FUNCTION context.trg_item_circles_after_insert_co_own() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
DECLARE
  v_auto_co_own BOOLEAN;
BEGIN
  IF NEW.access <> 'write' THEN
    RETURN NEW;
  END IF;

  SELECT c.auto_co_own INTO v_auto_co_own
  FROM context.circles c
  WHERE c.name = NEW.circle AND c.archived_at IS NULL;

  IF COALESCE(v_auto_co_own, FALSE) THEN
    INSERT INTO context.item_members (item_id, user_id, role)
    SELECT NEW.item_id, cm.user_id, 'owner'
    FROM context.circle_members cm
    WHERE cm.circle = NEW.circle AND cm.role = 'owner'
    ON CONFLICT (item_id, user_id) DO UPDATE
      SET role = 'owner'
      WHERE context.item_members.role <> 'owner';
  END IF;

  RETURN NEW;
END;
$$;

CREATE FUNCTION context.trg_item_circles_before_write() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context', 'vault'
    AS $$
DECLARE
  v_user_id  UUID := context.acting_user_id();
  v_actor    TEXT := context.acting_user();
  v_pg_role  TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_archived TIMESTAMPTZ;
  v_item_ver INTEGER;
  v_sec_ver  INTEGER;
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  IF TG_OP = 'INSERT' THEN
    NEW.circle := lower(btrim(NEW.circle));

    -- Canonical lock order: lock context.circles BEFORE context.items
    SELECT c.archived_at INTO v_archived
    FROM context.circles c
    WHERE c.name = NEW.circle
    FOR SHARE;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Circle % does not exist', NEW.circle
        USING ERRCODE = '23503';
    END IF;
    IF v_archived IS NOT NULL THEN
      RAISE EXCEPTION 'Cannot link item to archived circle %', NEW.circle
        USING ERRCODE = '23514', DETAIL = 'circle_archived';
    END IF;

    SELECT i.version INTO v_item_ver
    FROM context.items i
    WHERE i.id = NEW.item_id
    FOR SHARE;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Item % does not exist', NEW.item_id
        USING ERRCODE = '23503';
    END IF;

    SELECT s.version INTO v_sec_ver
    FROM vault.secrets s
    WHERE s.item_id = NEW.item_id;

    NEW.from_version        := v_item_ver;
    NEW.from_secret_version := CASE WHEN v_sec_ver IS NOT NULL THEN v_sec_ver + 1 ELSE 1 END;
    NEW.added_by            := v_actor;
    NEW.added_at            := now();
    RETURN NEW;
  END IF;

  NEW.item_id             := OLD.item_id;
  NEW.circle              := OLD.circle;
  NEW.from_version        := OLD.from_version;
  NEW.from_secret_version := OLD.from_secret_version;
  NEW.added_by            := OLD.added_by;
  NEW.added_at            := OLD.added_at;
  RETURN NEW;
END;
$$;

CREATE FUNCTION context.trg_item_links_before_write() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'context'
    AS $$
DECLARE
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  NEW.relation := lower(btrim(NEW.relation));
  NEW.note     := btrim(COALESCE(NEW.note, ''));

  IF TG_OP = 'INSERT' THEN
    NEW.created_by := v_actor;
    NEW.created_at := now();
  ELSE
    NEW.from_id    := OLD.from_id;
    NEW.to_id      := OLD.to_id;
    NEW.relation   := OLD.relation;
    NEW.created_by := OLD.created_by;
    NEW.created_at := OLD.created_at;
  END IF;

  RETURN NEW;
END;
$$;

CREATE FUNCTION context.trg_item_members_before_write() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context', 'vault'
    AS $$
DECLARE
  v_caller_id    UUID := context.acting_user_id();
  v_actor        TEXT := context.acting_user();
  v_pg_role      TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_item_ver     INTEGER;
  v_sec_ver      INTEGER;
  v_other_owners INTEGER;
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_caller_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_caller_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  IF TG_OP = 'INSERT' THEN
    IF NEW.user_id IS NULL OR NOT EXISTS (SELECT 1 FROM context.users WHERE id = NEW.user_id) THEN
      RAISE EXCEPTION 'User % does not exist', NEW.user_id
        USING ERRCODE = '23514', DETAIL = 'member_not_found';
    END IF;

    SELECT i.version INTO v_item_ver
    FROM context.items i
    WHERE i.id = NEW.item_id
    FOR SHARE;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Item % does not exist', NEW.item_id
        USING ERRCODE = '23503';
    END IF;

    SELECT s.version INTO v_sec_ver
    FROM vault.secrets s
    WHERE s.item_id = NEW.item_id;

    NEW.from_version        := v_item_ver;
    NEW.from_secret_version := CASE WHEN v_sec_ver IS NOT NULL THEN v_sec_ver + 1 ELSE 1 END;
    NEW.added_by            := v_actor;
    NEW.added_at            := now();
    RETURN NEW;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    NEW.item_id             := OLD.item_id;
    NEW.user_id             := OLD.user_id;
    NEW.from_version        := OLD.from_version;
    NEW.from_secret_version := OLD.from_secret_version;
    NEW.added_by            := OLD.added_by;
    NEW.added_at            := OLD.added_at;

    IF OLD.role = 'owner' AND NEW.role <> 'owner' THEN
      IF OLD.user_id IS DISTINCT FROM v_caller_id AND pg_trigger_depth() = 1 THEN
        RAISE EXCEPTION 'Cannot demote another owner of item %', OLD.item_id
          USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_owner';
      END IF;

      PERFORM 1 FROM context.items WHERE id = OLD.item_id FOR UPDATE;

      SELECT COUNT(*)::INTEGER INTO v_other_owners
      FROM context.item_members
      WHERE item_id = OLD.item_id AND role = 'owner' AND user_id <> OLD.user_id;

      IF v_other_owners = 0 THEN
        RAISE EXCEPTION 'Cannot demote the last owner of item %', OLD.item_id
          USING ERRCODE = '23514', DETAIL = 'last_owner_protected';
      END IF;
    END IF;
    RETURN NEW;
  END IF;

  -- TG_OP = 'DELETE'
  PERFORM 1 FROM context.items WHERE id = OLD.item_id FOR UPDATE;

  IF OLD.role = 'owner' THEN
    IF OLD.user_id IS DISTINCT FROM v_caller_id AND pg_trigger_depth() = 1 THEN
      RAISE EXCEPTION 'Cannot remove another owner from item %', OLD.item_id
        USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_owner';
    END IF;

    SELECT COUNT(*)::INTEGER INTO v_other_owners
    FROM context.item_members
    WHERE item_id = OLD.item_id AND role = 'owner' AND user_id <> OLD.user_id;

    IF v_other_owners = 0 THEN
      RAISE EXCEPTION 'Cannot remove the last owner from item %', OLD.item_id
        USING ERRCODE = '23514', DETAIL = 'last_owner_protected';
    END IF;
  END IF;

  RETURN OLD;
END;
$$;

CREATE FUNCTION context.trg_items_after_insert_acl() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
DECLARE
  v_owner_id UUID;
BEGIN
  v_owner_id := context._acting_enabled_user_id();

  IF v_owner_id IS NULL THEN
    SELECT u.id INTO v_owner_id
    FROM context.users u
    WHERE u.username = NEW.created_by;
  END IF;

  IF v_owner_id IS NULL THEN
    SELECT u.id INTO v_owner_id
    FROM context.users u
    WHERE u.username = NEW.space;
  END IF;

  IF v_owner_id IS NOT NULL THEN
    INSERT INTO context.item_members (item_id, user_id, role)
    VALUES (NEW.id, v_owner_id, 'owner')
    ON CONFLICT (item_id, user_id) DO NOTHING;
  END IF;

  IF EXISTS (SELECT 1 FROM context.circles c WHERE c.name = NEW.space AND c.archived_at IS NULL) THEN
    INSERT INTO context.item_circles (item_id, circle, access)
    VALUES (NEW.id, NEW.space, 'write')
    ON CONFLICT (item_id, circle) DO NOTHING;
  END IF;

  UPDATE context.items SET acl_ready = TRUE WHERE id = NEW.id AND NOT acl_ready;
  RETURN NEW;
END;
$$;

CREATE FUNCTION context.trg_items_after_space_change() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
BEGIN
  -- Skip internal space reassignments initiated by trg_item_circles_after_delete_space_sync
  IF pg_trigger_depth() > 1 OR OLD.space IS NOT DISTINCT FROM NEW.space THEN
    RETURN NEW;
  END IF;

  -- Detach old circle link if OLD.space was linked
  DELETE FROM context.item_circles
  WHERE item_id = NEW.id AND circle = OLD.space;

  -- Attach new circle link if NEW.space is an active circle (auto_co_own fires via item_circles trigger)
  IF EXISTS (SELECT 1 FROM context.circles c WHERE c.name = NEW.space AND c.archived_at IS NULL) THEN
    INSERT INTO context.item_circles (item_id, circle, access)
    VALUES (NEW.id, NEW.space, 'write')
    ON CONFLICT (item_id, circle) DO NOTHING;
  END IF;

  UPDATE context.items SET acl_ready = TRUE WHERE id = NEW.id AND NOT acl_ready;
  RETURN NEW;
END;
$$;

CREATE FUNCTION context.trg_items_before_write() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'context', 'public'
    AS $$
DECLARE
  v_internal CONSTANT TEXT[] := ARRAY['search_aliases', 'search_tsv', 'search_text', 'updated_at', 'updated_by', 'created_at', 'created_by', 'version', 'acl_ready'];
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
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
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

    -- Also applies to console edits and source sync. A writer can supply replacement
    -- terms in a second UPDATE in this transaction, even when the terms are identical.
    IF NEW.title IS DISTINCT FROM OLD.title OR NEW.body IS DISTINCT FROM OLD.body THEN
      NEW.search_aliases := '{}';
    END IF;
    v_searchable_changed :=
         NEW.title IS DISTINCT FROM OLD.title
      OR NEW.body  IS DISTINCT FROM OLD.body
      OR NEW.tags  IS DISTINCT FROM OLD.tags
      OR NEW.search_aliases IS DISTINCT FROM OLD.search_aliases;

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
    NEW.search_tsv := context.search_vector(NEW.title, NEW.tags || NEW.search_aliases, NEW.body);
    NEW.search_text := left(
      public.unaccent(concat_ws(' ', NEW.title, array_to_string(NEW.tags, ' '), NEW.body)),
      4000
    );
  END IF;

  RETURN NEW;
END;
$$;

CREATE FUNCTION context.trg_items_search_vocab() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context', 'pg_temp'
    AS $_$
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
$_$;

CREATE FUNCTION context.trg_users_after_rename_space_sync() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
BEGIN
  IF NEW.username IS NOT DISTINCT FROM OLD.username THEN
    RETURN NEW;
  END IF;

  -- Lock affected personal items in canonical ORDER BY id ASC before renaming space.
  -- Runs at pg_trigger_depth() = 2 inside context.items triggers, so trg_guard_vault_space_move
  -- and trg_items_before_write owner checks are cleanly bypassed for legitimate username renames.
  PERFORM 1
  FROM context.items i
  WHERE i.space = OLD.username
  ORDER BY i.id ASC
  FOR UPDATE;

  UPDATE context.items
  SET space = NEW.username
  WHERE space = OLD.username;

  RETURN NEW;
END;
$$;

CREATE FUNCTION context.trg_users_before_write() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
BEGIN
  NEW.username     := lower(btrim(COALESCE(NEW.username, '')));
  NEW.display_name := btrim(COALESCE(NEW.display_name, ''));

  IF TG_OP = 'INSERT' THEN
    -- Serialize users <-> circles namespace collision check under shared per-name advisory lock
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(NEW.username, 7101));

    IF EXISTS (SELECT 1 FROM context.circles WHERE name = NEW.username) THEN
      RAISE EXCEPTION 'Username % conflicts with an existing circle', NEW.username
        USING ERRCODE = '23514', DETAIL = 'username_conflicts_with_circle';
    END IF;

    NEW.created_at := now();
    NEW.updated_at := now();
  ELSE
    IF NEW.id IS DISTINCT FROM OLD.id THEN
      RAISE EXCEPTION 'User id % is immutable and cannot be changed', OLD.id
        USING ERRCODE = '23514', DETAIL = 'user_id_immutable';
    END IF;

    IF NEW.username IS DISTINCT FROM OLD.username THEN
      -- Lock both names in deterministic order under shared 7101 namespace lock
      PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(LEAST(OLD.username, NEW.username), 7101)
      );
      PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(GREATEST(OLD.username, NEW.username), 7101)
      );

      IF EXISTS (SELECT 1 FROM context.circles WHERE name = NEW.username) THEN
        RAISE EXCEPTION 'Username % conflicts with an existing circle', NEW.username
          USING ERRCODE = '23514', DETAIL = 'username_conflicts_with_circle';
      END IF;
    END IF;

    NEW.created_at := OLD.created_at;
    IF NEW.username IS DISTINCT FROM OLD.username
       OR NEW.display_name IS DISTINCT FROM OLD.display_name
       OR NEW.enabled IS DISTINCT FROM OLD.enabled
       OR NEW.tokens_valid_after IS DISTINCT FROM OLD.tokens_valid_after
       OR NEW.merged_into_user_id IS DISTINCT FROM OLD.merged_into_user_id THEN
      NEW.updated_at := now();
    ELSE
      NEW.updated_at := OLD.updated_at;
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

CREATE FUNCTION context.trg_vault_files_before_write() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'context'
    AS $$
DECLARE
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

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
    NEW.created_by := v_actor;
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

CREATE FUNCTION context.trg_vault_secrets_before_write() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'context'
    AS $$
DECLARE
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  IF TG_OP = 'INSERT' THEN
    NEW.version    := 1;
    NEW.updated_by := v_actor;
    NEW.updated_at := now();
  ELSE
    NEW.item_id := OLD.item_id;
    IF NEW.data IS DISTINCT FROM OLD.data THEN
      NEW.version    := OLD.version + 1;
      NEW.updated_by := v_actor;
      NEW.updated_at := now();
    ELSE
      NEW.version    := OLD.version;
      NEW.updated_by := OLD.updated_by;
      NEW.updated_at := OLD.updated_at;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION context.upload_budget(new_document boolean, edited_item uuid, OUT file_bytes bigint, OUT content_bytes bigint) RETURNS record
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog'
    AS $$
DECLARE
  uploader UUID := context._acting_enabled_user_id();
  creator UUID := uploader;
  prior BIGINT := 0;
  account UUID;
  limits RECORD;
  available BIGINT;
  metric TEXT;
BEGIN
  IF uploader IS NULL OR NOT context.has_scope('vault:write') THEN
    RAISE insufficient_privilege;
  END IF;
  IF edited_item IS NOT NULL THEN
    SELECT o.user_id, octet_length(i.title)::bigint + octet_length(i.body) INTO creator, prior
    FROM context.items i JOIN context.quota_objects o ON o.object_id = i.id AND o.kind = 'content_bytes'
    WHERE i.id = edited_item AND i.archived_at IS NULL AND context.has_scope('context:write')
      AND context.my_item_access(i.id) >= 2;
    IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
  END IF;
  FOREACH metric IN ARRAY ARRAY['documents','content_bytes','file_bytes'] LOOP
    CONTINUE WHEN metric = 'documents' AND NOT new_document;
    CONTINUE WHEN metric = 'content_bytes' AND NOT new_document AND edited_item IS NULL;
    account := CASE WHEN metric = 'file_bytes' THEN uploader ELSE creator END;
    SELECT * INTO limits FROM context._quota_limits(account, metric);
    available := least(
      limits.server_cap - coalesce((SELECT used FROM context.quota_usage WHERE user_id IS NULL AND resource = metric), 0),
      CASE WHEN account IS NOT NULL THEN limits.user_cap -
        coalesce((SELECT used FROM context.quota_usage WHERE user_id = account AND resource = metric), 0) END);
    IF metric = 'documents' AND available <= 0 THEN
      RAISE EXCEPTION 'Quota exceeded' USING ERRCODE = 'LC429', DETAIL = metric;
    ELSIF metric = 'content_bytes' AND available IS NOT NULL THEN
      content_bytes := prior + greatest(0, available);
    ELSIF metric = 'file_bytes' AND available IS NOT NULL THEN
      file_bytes := greatest(0, available);
    END IF;
  END LOOP;
END;
$$;

CREATE FUNCTION context.user_exists(p_username text) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT EXISTS (
    SELECT 1
    FROM context.users u
    WHERE u.username = lower(btrim(COALESCE(p_username, '')))
      AND u.enabled = TRUE
  );
$$;

CREATE FUNCTION context.vault_parent_item_meta(p_item_id uuid, p_require_write boolean DEFAULT false) RETURNS TABLE(id uuid, space text, archived_at timestamp with time zone, access_level smallint)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
DECLARE
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_uid     UUID := context._acting_enabled_user_id();
  v_req_sc  TEXT := CASE WHEN COALESCE(p_require_write, FALSE) THEN 'vault:write' ELSE 'vault:read' END;
  v_min_lvl SMALLINT := CASE WHEN COALESCE(p_require_write, FALSE) THEN 2 ELSE 1 END;
  v_lvl     SMALLINT;
BEGIN
  IF p_item_id IS NULL
     OR v_uid IS NULL
     OR NOT pg_catalog.has_schema_privilege(v_pg_role, 'vault', 'USAGE')
     OR NOT context.has_scope(v_req_sc) THEN
    RETURN;
  END IF;

  v_lvl := context._item_access_for_user(p_item_id, v_uid);
  IF v_lvl < v_min_lvl THEN
    RETURN;
  END IF;

  RETURN QUERY
  SELECT i.id, i.space, i.archived_at, v_lvl
  FROM context.items i
  WHERE i.id = p_item_id;
END;
$$;

CREATE FUNCTION context.whoami() RETURNS TABLE(user_id uuid, username text, allowed_spaces text[], active_scopes text[])
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'context'
    AS $$
  SELECT
    CASE WHEN x.u_name IS NULL THEN NULL::UUID ELSE x.u_id END,
    x.u_name,
    CASE
      WHEN x.u_name IS NULL OR NOT context.has_scope('context:read') THEN '{}'::TEXT[]
      ELSE COALESCE(ARRAY(
        SELECT s FROM (
          SELECT x.u_name AS s
          UNION
          SELECT cm.circle AS s
          FROM context.circle_members cm
          JOIN context.circles c ON c.name = cm.circle AND c.archived_at IS NULL
          WHERE cm.user_id = x.u_id
        ) u
        ORDER BY s
      ), ARRAY[x.u_name])
    END,
    CASE
      WHEN x.u_name IS NULL THEN '{}'::TEXT[]
      ELSE context.acting_scopes()
    END
  FROM (
    SELECT
      context.acting_user_id() AS u_id,
      context.acting_user()    AS u_name
  ) x;
$$;

CREATE FUNCTION mcp.advance_identity_tokens_valid_after(p_issuer text, p_subject text) RETURNS timestamp with time zone
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context', 'mcp'
    AS $$
DECLARE
  v_issuer   TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject  TEXT := btrim(COALESCE(p_subject, ''));
  v_next_sec TIMESTAMPTZ;
  v_cutoff   TIMESTAMPTZ;
BEGIN
  IF v_issuer = '' OR v_subject = '' THEN
    RETURN NULL;
  END IF;

  v_next_sec := date_trunc('second', now()) + interval '1 second';

  UPDATE mcp.user_identities
  SET tokens_valid_after = CASE
    WHEN tokens_valid_after IS NOT NULL AND tokens_valid_after >= v_next_sec
      THEN date_trunc('second', tokens_valid_after) + interval '1 second'
    ELSE GREATEST(COALESCE(tokens_valid_after, to_timestamp(0)), v_next_sec)
  END
  WHERE issuer = v_issuer
    AND subject = v_subject
  RETURNING tokens_valid_after INTO v_cutoff;

  RETURN v_cutoff;
END;
$$;

CREATE FUNCTION mcp.check_file_published(p_file_id uuid, p_external_uri text) RETURNS boolean
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog'
    AS $$
  SELECT EXISTS (
    SELECT 1
    FROM vault.files
    WHERE id = p_file_id
      AND external_uri = p_external_uri
  );
$$;

CREATE FUNCTION mcp.link_oidc_identity(p_user_id uuid, p_issuer text, p_subject text, p_email text DEFAULT ''::text, p_email_verified boolean DEFAULT false) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context', 'mcp'
    AS $_$
DECLARE
  v_issuer         TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject        TEXT := btrim(COALESCE(p_subject, ''));
  v_email          TEXT := btrim(COALESCE(p_email, ''));
  v_email_verified BOOLEAN;
  v_app            TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason         TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
  v_user           context.users%ROWTYPE;
  v_existing_uid   UUID;
  v_inserted       BOOLEAN;
BEGIN
  IF p_user_id IS NULL THEN
    RAISE EXCEPTION 'User account is missing or disabled'
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;

  IF v_issuer = ''
     OR char_length(v_issuer) > 1024
     OR v_issuer = '__legacy__'
     OR v_issuer ~ '[[:cntrl:]]'
     OR v_issuer !~ '^https?://[^[:space:]]+$' THEN
    RAISE EXCEPTION 'Invalid OIDC issuer'
      USING ERRCODE = '22023';
  END IF;

  IF v_subject = ''
     OR char_length(v_subject) > 255
     OR v_subject ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION 'Invalid OIDC subject'
      USING ERRCODE = '22023';
  END IF;

  IF char_length(v_email) > 320
     OR v_email ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION 'Invalid email'
      USING ERRCODE = '22023';
  END IF;

  v_email_verified := COALESCE(p_email_verified, FALSE) AND v_email <> '';

  -- Match mcp.provision_oidc_user lock partial order: 7105 -> 7104 -> context.users -> mcp.user_identities
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(v_issuer || chr(31) || v_subject, 7105)
  );
  PERFORM pg_catalog.pg_advisory_xact_lock(7104::BIGINT);

  SELECT u.* INTO v_user
  FROM context.users u
  WHERE u.id = p_user_id
  FOR UPDATE;

  IF NOT FOUND OR NOT v_user.enabled THEN
    RAISE EXCEPTION 'User account is missing or disabled'
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;

  SELECT ui.user_id INTO v_existing_uid
  FROM mcp.user_identities ui
  WHERE ui.issuer = v_issuer AND ui.subject = v_subject
  FOR UPDATE;

  IF FOUND AND v_existing_uid <> p_user_id THEN
    RAISE EXCEPTION 'OIDC identity is already linked to another user'
      USING ERRCODE = '23505', DETAIL = 'identity_already_linked';
  END IF;

  IF v_email_verified AND EXISTS (
    SELECT 1
    FROM mcp.user_identities ui
    WHERE ui.email_verified
      AND ui.email <> ''
      AND lower(btrim(ui.email)) = lower(v_email)
      AND ui.user_id <> p_user_id
  ) THEN
    RAISE EXCEPTION 'Verified email already belongs to an existing account'
      USING ERRCODE = '23505', DETAIL = 'verified_email_exists';
  END IF;

  INSERT INTO mcp.user_identities (issuer, subject, user_id, email, email_verified, last_login_at)
  VALUES (
    v_issuer,
    v_subject,
    p_user_id,
    CASE WHEN v_email_verified THEN v_email ELSE '' END,
    v_email_verified,
    now()
  )
  ON CONFLICT (issuer, subject) DO UPDATE
    SET email          = CASE
                           WHEN EXCLUDED.email_verified AND EXCLUDED.email <> '' THEN EXCLUDED.email
                           ELSE mcp.user_identities.email
                         END,
        email_verified = CASE
                           WHEN EXCLUDED.email_verified AND EXCLUDED.email <> '' THEN TRUE
                           ELSE mcp.user_identities.email_verified
                         END,
        last_login_at  = now()
    WHERE mcp.user_identities.user_id = EXCLUDED.user_id
  RETURNING (xmax = 0) INTO v_inserted;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'OIDC identity is already linked to another user'
      USING ERRCODE = '23505', DETAIL = 'identity_already_linked';
  END IF;

  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'mcp.user_identities',
    CASE WHEN v_inserted THEN 'INSERT' ELSE 'UPDATE' END,
    NULL,
    NULL,
    v_user.username,
    v_user.username,
    v_app,
    COALESCE(v_reason, 'Identity linked'),
    ARRAY['issuer', 'subject'],
    NULL,
    jsonb_build_object('user_id', p_user_id, 'issuer', v_issuer, 'subject', v_subject)
  );
END;
$_$;

CREATE FUNCTION mcp.provision_oidc_user(p_issuer text, p_subject text, p_preferred_username text, p_display_name text, p_email text, p_email_verified boolean DEFAULT false, p_starter_circles text[] DEFAULT '{}'::text[]) RETURNS TABLE(user_id uuid, username text, display_name text, enabled boolean, created boolean)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context', 'mcp', 'public'
    AS $_$
DECLARE
  v_issuer          TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject         TEXT := btrim(COALESCE(p_subject, ''));
  v_display_name    TEXT := btrim(COALESCE(p_display_name, ''));
  v_email           TEXT := btrim(COALESCE(p_email, ''));
  v_email_verified  BOOLEAN;
  v_existing        RECORD;
  v_base            TEXT;
  v_candidate       TEXT;
  v_suffix          INTEGER;
  v_suffix_str      TEXT;
  v_user_id         UUID;
  v_username        TEXT;
  v_circle          TEXT;
  v_circle_archived TIMESTAMPTZ;
  v_prev_user_id    TEXT;
  v_prev_actor      TEXT;
  v_prev_reason     TEXT;
BEGIN
  -- 1. Strict input validation
  IF v_issuer = ''
     OR char_length(v_issuer) > 1024
     OR v_issuer = '__legacy__'
     OR v_issuer ~ '[[:cntrl:]]'
     OR v_issuer !~ '^https?://[^[:space:]]+$' THEN
    RAISE EXCEPTION 'Invalid OIDC issuer'
      USING ERRCODE = '22023';
  END IF;

  IF v_subject = ''
     OR char_length(v_subject) > 255
     OR v_subject ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION 'Invalid OIDC subject'
      USING ERRCODE = '22023';
  END IF;

  IF char_length(v_display_name) > 120
     OR v_display_name ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION 'Invalid display name'
      USING ERRCODE = '22023';
  END IF;

  IF char_length(v_email) > 320
     OR v_email ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION 'Invalid email'
      USING ERRCODE = '22023';
  END IF;

  v_email_verified := COALESCE(p_email_verified, FALSE) AND v_email <> '';

  -- 2. Serialize concurrent logins/provisioning for the same (issuer, subject).
  --    Strict lock partial order: 7105 (per-identity) -> 7104 (slug alloc) -> 7101 (per-name).
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(v_issuer || chr(31) || v_subject, 7105)
  );

  -- 3. Fast path: check if (issuer, subject) is already bound
  SELECT u.id, u.username, u.display_name, u.enabled
  INTO v_existing
  FROM mcp.user_identities ui
  JOIN context.users u ON u.id = ui.user_id
  WHERE ui.issuer = v_issuer
    AND ui.subject = v_subject
  FOR UPDATE OF u;

  IF FOUND THEN
    IF NOT v_existing.enabled THEN
      RAISE EXCEPTION 'user account is disabled'
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    END IF;

    IF v_email_verified AND NOT EXISTS (
      SELECT 1
      FROM mcp.user_identities ui
      WHERE ui.email_verified
        AND ui.email <> ''
        AND lower(btrim(ui.email)) = lower(v_email)
        AND ui.user_id <> v_existing.id
    ) THEN
      UPDATE mcp.user_identities
      SET last_login_at  = now(),
          email          = v_email,
          email_verified = TRUE
      WHERE issuer = v_issuer
        AND subject = v_subject;
    ELSE
      UPDATE mcp.user_identities
      SET last_login_at = now()
      WHERE issuer = v_issuer
        AND subject = v_subject;
    END IF;

    RETURN QUERY
    SELECT
      v_existing.id,
      v_existing.username,
      v_existing.display_name,
      v_existing.enabled,
      FALSE;
    RETURN;
  END IF;

  -- 4. Acquire global provisioning lock so concurrent slug allocation and verified-email checks cannot race
  PERFORM pg_catalog.pg_advisory_xact_lock(7104::BIGINT);

  -- Re-check after acquiring 7104 in case mcp.redeem_invite or mcp.link_oidc_identity bound this identity
  SELECT u.id, u.username, u.display_name, u.enabled
  INTO v_existing
  FROM mcp.user_identities ui
  JOIN context.users u ON u.id = ui.user_id
  WHERE ui.issuer = v_issuer
    AND ui.subject = v_subject
  FOR UPDATE OF u;

  IF FOUND THEN
    IF NOT v_existing.enabled THEN
      RAISE EXCEPTION 'user account is disabled'
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    END IF;

    IF v_email_verified AND NOT EXISTS (
      SELECT 1
      FROM mcp.user_identities ui
      WHERE ui.email_verified
        AND ui.email <> ''
        AND lower(btrim(ui.email)) = lower(v_email)
        AND ui.user_id <> v_existing.id
    ) THEN
      UPDATE mcp.user_identities
      SET last_login_at  = now(),
          email          = v_email,
          email_verified = TRUE
      WHERE issuer = v_issuer
        AND subject = v_subject;
    ELSE
      UPDATE mcp.user_identities
      SET last_login_at = now()
      WHERE issuer = v_issuer
        AND subject = v_subject;
    END IF;

    RETURN QUERY
    SELECT
      v_existing.id,
      v_existing.username,
      v_existing.display_name,
      v_existing.enabled,
      FALSE;
    RETURN;
  END IF;

  -- Reject auto-provisioning a duplicate account when another user already holds this verified email
  IF v_email_verified AND EXISTS (
    SELECT 1
    FROM mcp.user_identities ui
    WHERE ui.email_verified
      AND ui.email <> ''
      AND lower(btrim(ui.email)) = lower(v_email)
  ) THEN
    RAISE EXCEPTION 'Verified email already belongs to an existing account'
      USING ERRCODE = '23505', DETAIL = 'verified_email_exists';
  END IF;

  -- 5. Derive sanitized, non-reserved username slug base (<= 63 chars)
  v_base := lower(public.unaccent(COALESCE(p_preferred_username, '')));
  v_base := regexp_replace(v_base, '[^a-z0-9_]+', '_', 'g');
  v_base := regexp_replace(v_base, '_+', '_', 'g');
  v_base := btrim(v_base, '_');

  IF v_base = '' THEN
    v_base := 'u_user';
  ELSIF v_base !~ '^[a-z]'
        OR v_base LIKE 'space_%'
        OR v_base LIKE 'pg_%'
        OR v_base IN (
          'postgres', 'context', 'lifecontext_app', 'lifecontext_mcp',
          'lifecontext_user', 'lifecontext_vault', 'public'
        ) THEN
    v_base := 'u_' || v_base;
  END IF;

  v_base := left(v_base, 63);

  -- 6. Deterministically allocate a non-colliding username across context.users AND context.circles
  v_username := NULL;
  v_candidate := v_base;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_candidate, 7101));
  IF NOT EXISTS (SELECT 1 FROM context.users u WHERE u.username = v_candidate)
     AND NOT EXISTS (SELECT 1 FROM context.circles c WHERE c.name = v_candidate) THEN
    v_username := v_candidate;
  ELSE
    IF v_base IN ('space', 'pg') THEN
      v_base := 'u_' || v_base;
      v_candidate := v_base;
      PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_candidate, 7101));
      IF NOT EXISTS (SELECT 1 FROM context.users u WHERE u.username = v_candidate)
         AND NOT EXISTS (SELECT 1 FROM context.circles c WHERE c.name = v_candidate) THEN
        v_username := v_candidate;
      END IF;
    END IF;
    IF v_username IS NULL THEN
      FOR v_suffix IN 2..10000 LOOP
        v_suffix_str := '_' || v_suffix::text;
        v_candidate := left(v_base, 63 - char_length(v_suffix_str)) || v_suffix_str;
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_candidate, 7101));
        IF NOT EXISTS (SELECT 1 FROM context.users u WHERE u.username = v_candidate)
           AND NOT EXISTS (SELECT 1 FROM context.circles c WHERE c.name = v_candidate) THEN
          v_username := v_candidate;
          EXIT;
        END IF;
      END LOOP;
    END IF;
  END IF;

  IF v_username IS NULL THEN
    RAISE EXCEPTION 'Unable to allocate unique username for preferred slug %', v_base
      USING ERRCODE = '53000';
  END IF;

  -- 7. Insert user, bind identity (storing email ONLY when verified), join starter circles
  v_prev_user_id := pg_catalog.current_setting('myctx.user_id', true);
  v_prev_actor   := pg_catalog.current_setting('myctx.actor', true);
  v_prev_reason  := pg_catalog.current_setting('myctx.reason', true);

  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  PERFORM pg_catalog.set_config('myctx.actor', 'oidc_auto_provision', true);
  PERFORM pg_catalog.set_config('myctx.reason', 'auto-provisioned via ' || v_issuer, true);

  BEGIN
    INSERT INTO context.users (username, display_name, enabled)
    VALUES (v_username, v_display_name, TRUE)
    RETURNING id INTO v_user_id;

    INSERT INTO mcp.user_identities (issuer, subject, user_id, email, email_verified, last_login_at)
    VALUES (
      v_issuer,
      v_subject,
      v_user_id,
      CASE WHEN v_email_verified THEN v_email ELSE '' END,
      v_email_verified,
      now()
    );

    -- Non-secret audit row for identity binding (NEVER logs email)
    INSERT INTO context.audit_log (
      table_name, action, item_id, item_version, space,
      changed_by, actor_app, change_reason, changed_fields, old_data, new_data
    )
    VALUES (
      'mcp.user_identities', 'INSERT', NULL, NULL, v_username,
      'oidc_auto_provision', 'oidc_auto_provision', 'auto-provisioned via ' || v_issuer,
      ARRAY['issuer', 'subject'],
      NULL,
      jsonb_build_object('user_id', v_user_id, 'issuer', v_issuer, 'subject', v_subject)
    );

    FOR v_circle IN
      SELECT DISTINCT lower(btrim(c))
      FROM unnest(COALESCE(p_starter_circles, '{}'::TEXT[])) AS c
      WHERE btrim(c) <> ''
      ORDER BY 1 ASC
    LOOP
      SELECT c.archived_at INTO v_circle_archived
      FROM context.circles c
      WHERE c.name = v_circle
      FOR SHARE;

      IF FOUND AND v_circle_archived IS NULL THEN
        INSERT INTO context.circle_members (circle, user_id, role, invited_by)
        VALUES (v_circle, v_user_id, 'write', 'oidc_auto_provision')
        ON CONFLICT ON CONSTRAINT circle_members_pkey DO NOTHING;
      END IF;
    END LOOP;
  EXCEPTION WHEN OTHERS THEN
    PERFORM pg_catalog.set_config('myctx.user_id', COALESCE(v_prev_user_id, ''), true);
    PERFORM pg_catalog.set_config('myctx.actor', COALESCE(v_prev_actor, ''), true);
    PERFORM pg_catalog.set_config('myctx.reason', COALESCE(v_prev_reason, ''), true);
    RAISE;
  END;

  PERFORM pg_catalog.set_config('myctx.user_id', COALESCE(v_prev_user_id, ''), true);
  PERFORM pg_catalog.set_config('myctx.actor', COALESCE(v_prev_actor, ''), true);
  PERFORM pg_catalog.set_config('myctx.reason', COALESCE(v_prev_reason, ''), true);

  RETURN QUERY
  SELECT
    v_user_id,
    v_username,
    v_display_name,
    TRUE,
    TRUE;
END;
$_$;

CREATE FUNCTION mcp.redeem_invite(p_token_hash bytea, p_issuer text, p_subject text, p_email text DEFAULT ''::text, p_email_verified boolean DEFAULT false) RETURNS TABLE(user_id uuid, username text, display_name text)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context', 'mcp'
    AS $_$
DECLARE
  v_issuer          TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject         TEXT := btrim(COALESCE(p_subject, ''));
  v_email           TEXT := left(btrim(COALESCE(p_email, '')), 320);
  v_email_verified  BOOLEAN;
  v_app             TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason          TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
  v_inv             mcp.user_invites%ROWTYPE;
  v_user            context.users%ROWTYPE;
  v_target_user_id  UUID;
  v_existing_uid    UUID;
  v_inserted        BOOLEAN;
  v_creator_uid     UUID;
  v_creator_name    TEXT;
  v_creator_enabled BOOLEAN;
  v_circle          TEXT;
  v_circle_archived TIMESTAMPTZ;
  v_prev_user_id    TEXT;
BEGIN
  IF p_token_hash IS NULL OR octet_length(p_token_hash) <> 32 THEN
    RAISE EXCEPTION 'Invite is invalid or expired'
      USING ERRCODE = '23514', DETAIL = 'invite_invalid_or_expired';
  END IF;

  IF v_issuer = ''
     OR v_issuer = '__legacy__'
     OR v_issuer !~ '^https?://[^[:space:]]+$'
     OR v_subject = '' THEN
    RAISE EXCEPTION 'Invalid OIDC issuer or subject'
      USING ERRCODE = '22023';
  END IF;

  v_email_verified := COALESCE(p_email_verified, FALSE) AND v_email <> '';

  -- Read target user_id unlocked first so we lock context.users BEFORE mcp.user_invites.
  SELECT inv.user_id INTO v_target_user_id
  FROM mcp.user_invites inv
  WHERE inv.token_hash = p_token_hash;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Invite is invalid or expired'
      USING ERRCODE = '23514', DETAIL = 'invite_invalid_or_expired';
  END IF;

  SELECT u.* INTO v_user
  FROM context.users u
  WHERE u.id = v_target_user_id
  FOR UPDATE;

  SELECT inv.* INTO v_inv
  FROM mcp.user_invites inv
  WHERE inv.token_hash = p_token_hash
  FOR UPDATE;

  IF NOT FOUND
     OR v_inv.redeemed_at IS NOT NULL
     OR v_inv.revoked_at IS NOT NULL
     OR v_inv.expires_at <= now() THEN
    RAISE EXCEPTION 'Invite is invalid or expired'
      USING ERRCODE = '23514', DETAIL = 'invite_invalid_or_expired';
  END IF;

  IF v_user.id IS NULL OR NOT v_user.enabled THEN
    RAISE EXCEPTION 'Target user account is disabled'
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;

  -- Enforce optional issuer restriction
  IF NULLIF(btrim(COALESCE(v_inv.allowed_issuer, '')), '') IS NOT NULL
     AND btrim(v_inv.allowed_issuer) <> v_issuer THEN
    RAISE EXCEPTION 'Invite is restricted to a different identity provider'
      USING ERRCODE = '42501', DETAIL = 'invite_issuer_mismatch';
  END IF;

  -- Enforce optional verified-email restriction
  IF NULLIF(btrim(COALESCE(v_inv.expected_email, '')), '') IS NOT NULL
     AND (
       NOT v_email_verified
       OR lower(v_email) <> lower(btrim(v_inv.expected_email))
     ) THEN
    RAISE EXCEPTION 'Invite requires a verified email matching the invited address'
      USING ERRCODE = '42501', DETAIL = 'invite_email_mismatch';
  END IF;

  -- Check cross-user identity conflict BEFORE mutating invite so rollback leaves invite unconsumed
  SELECT ui.user_id INTO v_existing_uid
  FROM mcp.user_identities ui
  WHERE ui.issuer = v_issuer AND ui.subject = v_subject
  FOR UPDATE;

  IF FOUND AND v_existing_uid <> v_user.id THEN
    RAISE EXCEPTION 'OIDC identity is already linked to another user'
      USING ERRCODE = '23505', DETAIL = 'identity_already_linked';
  END IF;

  INSERT INTO mcp.user_identities (issuer, subject, user_id, email, email_verified, last_login_at)
  VALUES (
    v_issuer,
    v_subject,
    v_user.id,
    CASE WHEN v_email_verified THEN v_email ELSE '' END,
    v_email_verified,
    now()
  )
  ON CONFLICT (issuer, subject) DO UPDATE
    SET email          = CASE
                           WHEN EXCLUDED.email_verified AND EXCLUDED.email <> '' THEN EXCLUDED.email
                           ELSE mcp.user_identities.email
                         END,
        email_verified = CASE
                           WHEN EXCLUDED.email_verified AND EXCLUDED.email <> '' THEN TRUE
                           ELSE mcp.user_identities.email_verified
                         END,
        last_login_at  = now()
    WHERE mcp.user_identities.user_id = EXCLUDED.user_id
  RETURNING (xmax = 0) INTO v_inserted;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'OIDC identity is already linked to another user'
      USING ERRCODE = '23505', DETAIL = 'identity_already_linked';
  END IF;

  UPDATE mcp.user_invites
  SET redeemed_at = now()
  WHERE token_hash = p_token_hash;

  -- Non-secret audit rows (NEVER logs token_hash, raw token, or email)
  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'mcp.user_invites', 'UPDATE', NULL, NULL, v_user.username,
    v_user.username, v_app, COALESCE(v_reason, 'Invite redeemed'),
    ARRAY['status'],
    jsonb_build_object('user_id', v_user.id, 'invite_id', v_inv.id, 'status', 'pending'),
    jsonb_build_object(
      'user_id',         v_user.id,
      'invite_id',       v_inv.id,
      'starter_circles', to_jsonb(v_inv.starter_circles),
      'expires_at',      v_inv.expires_at,
      'status',          'redeemed'
    )
  );

  IF v_inserted THEN
    INSERT INTO context.audit_log (
      table_name, action, item_id, item_version, space,
      changed_by, actor_app, change_reason, changed_fields, old_data, new_data
    )
    VALUES (
      'mcp.user_identities', 'INSERT', NULL, NULL, v_user.username,
      v_user.username, v_app, COALESCE(v_reason, 'Identity linked via invite'),
      ARRAY['issuer', 'subject'],
      NULL,
      jsonb_build_object('user_id', v_user.id, 'issuer', v_issuer, 'subject', v_subject)
    );
  END IF;

  -- Apply starter_circles in canonical ORDER BY c ASC without downgrading existing circle owners
  IF cardinality(v_inv.starter_circles) > 0 THEN
    v_creator_uid     := v_inv.created_by_user_id;
    v_creator_name    := v_inv.created_by;
    v_creator_enabled := FALSE;

    IF v_creator_uid IS NOT NULL THEN
      SELECT cu.username, cu.enabled INTO v_creator_name, v_creator_enabled
      FROM context.users cu
      WHERE cu.id = v_creator_uid;
    ELSIF v_inv.created_by IN ('context', 'postgres') THEN
      v_creator_enabled := TRUE;
    ELSE
      SELECT cu.id, cu.username, cu.enabled INTO v_creator_uid, v_creator_name, v_creator_enabled
      FROM context.users cu
      WHERE cu.username = v_inv.created_by;
    END IF;

    IF COALESCE(v_creator_enabled, FALSE) THEN
      v_prev_user_id := pg_catalog.current_setting('myctx.user_id', true);
      IF v_creator_uid IS NOT NULL THEN
        PERFORM pg_catalog.set_config('myctx.user_id', v_creator_uid::TEXT, true);
      ELSE
        PERFORM pg_catalog.set_config('myctx.user_id', '', true);
      END IF;
      BEGIN
        FOR v_circle IN
          SELECT DISTINCT lower(btrim(c))
          FROM unnest(v_inv.starter_circles) AS c
          WHERE btrim(c) <> ''
          ORDER BY 1 ASC
        LOOP
          SELECT c.archived_at INTO v_circle_archived
          FROM context.circles c
          WHERE c.name = v_circle
          FOR SHARE;

          IF FOUND
             AND v_circle_archived IS NULL
             AND (
               v_creator_uid IS NULL
               OR context._circle_access_for_user(v_circle, v_creator_uid) = 3
             ) THEN
            INSERT INTO context.circle_members (circle, user_id, role, invited_by)
            VALUES (v_circle, v_user.id, 'write', v_creator_name)
            ON CONFLICT ON CONSTRAINT circle_members_pkey DO NOTHING;
          END IF;
        END LOOP;
      EXCEPTION WHEN OTHERS THEN
        PERFORM pg_catalog.set_config('myctx.user_id', COALESCE(v_prev_user_id, ''), true);
        RAISE;
      END;
      PERFORM pg_catalog.set_config('myctx.user_id', COALESCE(v_prev_user_id, ''), true);
    END IF;
  END IF;

  RETURN QUERY SELECT v_user.id, v_user.username, v_user.display_name;
END;
$_$;

CREATE FUNCTION mcp.touch_identity_login(p_issuer text, p_subject text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context', 'mcp'
    AS $$
DECLARE
  v_issuer  TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject TEXT := btrim(COALESCE(p_subject, ''));
BEGIN
  IF v_issuer = '' OR v_subject = '' THEN
    RETURN;
  END IF;

  UPDATE mcp.user_identities
  SET last_login_at = now()
  WHERE issuer = v_issuer
    AND subject = v_subject;
END;
$$;

CREATE FUNCTION mcp.unlink_oidc_identity(p_user_id uuid, p_issuer text, p_subject text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context', 'mcp'
    AS $$
DECLARE
  v_issuer        TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject       TEXT := btrim(COALESCE(p_subject, ''));
  v_app           TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason        TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
  v_user          context.users%ROWTYPE;
  v_total_ids     INTEGER;
  v_target_exists BOOLEAN;
BEGIN
  IF p_user_id IS NULL THEN
    RAISE EXCEPTION 'User account is missing or disabled'
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;

  IF v_issuer = '' OR v_subject = '' THEN
    RAISE EXCEPTION 'OIDC identity not found'
      USING ERRCODE = '02000', DETAIL = 'identity_not_found';
  END IF;

  SELECT u.* INTO v_user
  FROM context.users u
  WHERE u.id = p_user_id
  FOR UPDATE;

  IF NOT FOUND OR NOT v_user.enabled THEN
    RAISE EXCEPTION 'User account is missing or disabled'
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;

  SELECT
    COUNT(*)::INTEGER,
    BOOL_OR(ui.issuer = v_issuer AND ui.subject = v_subject)
  INTO v_total_ids, v_target_exists
  FROM (
    SELECT issuer, subject
    FROM mcp.user_identities
    WHERE user_id = p_user_id
    ORDER BY issuer ASC, subject ASC
    FOR UPDATE
  ) ui;

  IF NOT COALESCE(v_target_exists, FALSE) THEN
    RAISE EXCEPTION 'OIDC identity not found for user %', p_user_id
      USING ERRCODE = '02000', DETAIL = 'identity_not_found';
  END IF;

  IF v_total_ids <= 1 THEN
    RAISE EXCEPTION 'Cannot unlink the last remaining OIDC identity'
      USING ERRCODE = '23514', DETAIL = 'last_identity';
  END IF;

  DELETE FROM mcp.user_identities
  WHERE user_id = p_user_id
    AND issuer = v_issuer
    AND subject = v_subject;

  UPDATE mcp.web_sessions
  SET revoked_at = now()
  WHERE user_id = p_user_id
    AND identity_issuer = v_issuer
    AND identity_subject = v_subject
    AND revoked_at IS NULL;

  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'mcp.user_identities',
    'DELETE',
    NULL,
    NULL,
    v_user.username,
    v_user.username,
    v_app,
    COALESCE(v_reason, 'Identity unlinked'),
    ARRAY['issuer', 'subject'],
    jsonb_build_object('user_id', p_user_id, 'issuer', v_issuer, 'subject', v_subject),
    NULL
  );
END;
$$;

CREATE FUNCTION vault.clear_file_pages() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog'
    AS $$
BEGIN
  DELETE FROM vault.file_pages WHERE file_id = OLD.id;
  RETURN NEW;
END;
$$;

CREATE FUNCTION vault.log_secret_read(p_item_id uuid, p_version integer, p_space text, p_keys text[]) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context', 'vault'
    AS $$
DECLARE
  v_pg_role   TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_caller_id UUID := context._acting_enabled_user_id();
  v_caller    TEXT := context.acting_user();
  v_app       TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason    TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
  v_keys      TEXT[];
  v_valid     BOOLEAN;
BEGIN
  IF p_item_id IS NULL
     OR p_space IS NULL
     OR p_version IS NULL
     OR v_caller_id IS NULL
     OR v_caller IS NULL
     OR NOT pg_catalog.has_schema_privilege(v_pg_role, 'vault', 'USAGE')
     OR NOT context.my_is_enabled()
     OR NOT context.has_scope('vault:read')
     OR context._item_access_for_user(p_item_id, v_caller_id) < 1 THEN
    RAISE EXCEPTION 'permission denied for vault secret read audit'
      USING ERRCODE = '42501';
  END IF;

  SELECT (
    EXISTS (
      SELECT 1
      FROM context.items i
      JOIN vault.secrets s ON s.item_id = i.id
      WHERE i.id = p_item_id AND s.version = p_version AND i.space = p_space
    )
    OR EXISTS (
      SELECT 1
      FROM vault.secret_versions sv
      WHERE sv.item_id = p_item_id
        AND sv.version = p_version
        AND sv.space = p_space
        AND sv.version >= context._secret_from_version_for_user(p_item_id, v_caller_id)
    )
  ) INTO v_valid;

  IF NOT COALESCE(v_valid, FALSE) THEN
    RAISE EXCEPTION 'permission denied for vault secret read audit'
      USING ERRCODE = '42501';
  END IF;

  v_keys := COALESCE(
    ARRAY(
      SELECT DISTINCT left(k, 128)
      FROM unnest(COALESCE(p_keys, '{}'::TEXT[])) AS k
      WHERE k IS NOT NULL
      ORDER BY left(k, 128)
      LIMIT 64
    ),
    '{}'::TEXT[]
  );

  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'vault.secrets',
    'READ',
    p_item_id,
    p_version,
    p_space,
    v_caller,
    v_app,
    v_reason,
    v_keys,
    NULL,
    jsonb_build_object('keys', COALESCE(to_jsonb(v_keys), '[]'::jsonb))
  );
END;
$$;

CREATE TABLE context.items (
    id uuid DEFAULT uuidv7() NOT NULL,
    space text NOT NULL,
    title text NOT NULL,
    body text DEFAULT ''::text NOT NULL,
    tags text[] DEFAULT '{}'::text[] NOT NULL,
    starts_on timestamp with time zone,
    ends_on timestamp with time zone,
    external_key text,
    version integer DEFAULT 1 NOT NULL,
    archived_at timestamp with time zone,
    search_tsv tsvector DEFAULT ''::tsvector NOT NULL,
    search_text text DEFAULT ''::text NOT NULL,
    created_by text DEFAULT context.acting_user() NOT NULL,
    updated_by text DEFAULT context.acting_user() NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    acl_ready boolean DEFAULT true NOT NULL,
    search_aliases text[] DEFAULT '{}'::text[] NOT NULL,
    CONSTRAINT items_external_key_check CHECK (((external_key IS NULL) OR ((external_key <> ''::text) AND (external_key = btrim(external_key))))),
    CONSTRAINT items_search_aliases_check CHECK (((cardinality(search_aliases) <= 32) AND (COALESCE(array_ndims(search_aliases), 1) = 1) AND (array_position(search_aliases, NULL::text) IS NULL) AND (length(array_to_string(search_aliases, ' '::text)) <= 2048))),
    CONSTRAINT items_space_check CHECK ((space ~ '^[a-z][a-z0-9_-]*$'::text)),
    CONSTRAINT items_title_check CHECK ((btrim(title) <> ''::text)),
    CONSTRAINT items_version_check CHECK ((version >= 1))
);

COMMENT ON TABLE context.items IS 'Single searchable table for family & personal context (1 doc = 1 row, Markdown body, tags for people & topics). Active filter is archived_at IS NULL. Keep raw passport numbers / SSNs in vault.secrets.';

COMMENT ON COLUMN context.items.search_aliases IS 'Derived synonyms, translations and alternate spellings. Searchable by every reader of this item.';

CREATE VIEW context.active_items WITH (security_invoker='true') AS
 SELECT id,
    space,
    title,
    body,
    tags,
    external_key,
    starts_on,
    ends_on,
    version,
    created_by,
    updated_by,
    created_at,
    updated_at
   FROM context.items
  WHERE (archived_at IS NULL);

CREATE TABLE context.audit_log (
    id bigint NOT NULL,
    changed_at timestamp with time zone DEFAULT now() NOT NULL,
    table_name text NOT NULL,
    action text NOT NULL,
    item_id uuid,
    item_version integer,
    space text NOT NULL,
    changed_by text NOT NULL,
    actor_app text,
    change_reason text,
    changed_fields text[] DEFAULT '{}'::text[] NOT NULL,
    old_data jsonb,
    new_data jsonb,
    CONSTRAINT audit_log_action_check CHECK ((action = ANY (ARRAY['INSERT'::text, 'UPDATE'::text, 'DELETE'::text, 'READ'::text]))),
    CONSTRAINT audit_log_item_id_table_check CHECK ((((table_name = ANY (ARRAY['context.circles'::text, 'context.circle_members'::text, 'context.users'::text, 'mcp.user_invites'::text, 'mcp.user_identities'::text])) AND (item_id IS NULL)) OR ((table_name <> ALL (ARRAY['context.circles'::text, 'context.circle_members'::text, 'context.users'::text, 'mcp.user_invites'::text, 'mcp.user_identities'::text])) AND (item_id IS NOT NULL)))),
    CONSTRAINT audit_log_table_name_check CHECK ((table_name = ANY (ARRAY['context.items'::text, 'vault.secrets'::text, 'vault.files'::text, 'context.circles'::text, 'context.circle_members'::text, 'context.item_members'::text, 'context.item_circles'::text, 'context.item_links'::text, 'context.users'::text, 'mcp.user_invites'::text, 'mcp.user_identities'::text])))
);

COMMENT ON TABLE context.audit_log IS 'Append-only, RLS-protected change & version history. For context.items: old_data holds diff-only prior values and new_data holds the full snapshot at item_version (exposed via context.item_versions). vault.secrets logs key names only; vault.files logs metadata only. App roles have SELECT only.';

ALTER TABLE context.audit_log ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME context.audit_log_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);

CREATE VIEW context.catalog WITH (security_invoker='true') AS
 SELECT i.space,
    t.tag,
    count(*) AS item_count,
    max(i.updated_at) AS latest_update,
    min(i.ends_on) FILTER (WHERE (i.ends_on IS NOT NULL)) AS next_expiry
   FROM (context.items i
     LEFT JOIN LATERAL unnest(
        CASE
            WHEN (cardinality(i.tags) > 0) THEN i.tags
            ELSE ARRAY['(untagged)'::text]
        END) t(tag) ON (true))
  WHERE (i.archived_at IS NULL)
  GROUP BY i.space, t.tag
  ORDER BY i.space, (count(*)) DESC, t.tag;

CREATE TABLE context.circle_members (
    circle text NOT NULL,
    role text NOT NULL,
    invited_by text DEFAULT context.acting_user() NOT NULL,
    joined_at timestamp with time zone DEFAULT now() NOT NULL,
    user_id uuid NOT NULL,
    CONSTRAINT circle_members_role_check CHECK ((role = ANY (ARRAY['owner'::text, 'write'::text, 'read'::text])))
);

CREATE TABLE context.circles (
    name text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    auto_co_own boolean DEFAULT false NOT NULL,
    created_by text DEFAULT context.acting_user() NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    archived_at timestamp with time zone,
    acl_ready boolean DEFAULT false NOT NULL,
    CONSTRAINT circles_description_check CHECK ((char_length(description) <= 500)),
    CONSTRAINT circles_name_check CHECK (((name ~ '^[a-z][a-z0-9_-]*$'::text) AND (char_length(name) <= 63) AND (name !~~ 'space_%'::text) AND (name !~~ 'pg_%'::text) AND (name <> ALL (ARRAY['postgres'::text, 'context'::text, 'lifecontext_app'::text, 'lifecontext_mcp'::text, 'lifecontext_user'::text, 'lifecontext_vault'::text, 'public'::text]))))
);

CREATE TABLE context.embedding_circles (
    circle text NOT NULL
);

CREATE TABLE context.embedding_users (
    user_id uuid NOT NULL
);

CREATE VIEW context.expiring_soon WITH (security_invoker='true') AS
 SELECT id,
    space,
    title,
    tags,
    starts_on,
    ends_on,
    (floor((EXTRACT(epoch FROM (ends_on - now())) / (86400)::numeric)))::integer AS days_left,
    updated_at
   FROM context.items
  WHERE ((archived_at IS NULL) AND (ends_on IS NOT NULL) AND (NOT (('travel'::text = ANY (tags)) AND (ends_on < now()))))
  ORDER BY ends_on;

CREATE TABLE context.item_circles (
    item_id uuid NOT NULL,
    circle text NOT NULL,
    access text DEFAULT 'write'::text NOT NULL,
    from_version integer DEFAULT 1 NOT NULL,
    from_secret_version integer DEFAULT 1 NOT NULL,
    added_by text DEFAULT context.acting_user() NOT NULL,
    added_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT item_circles_access_check CHECK ((access = ANY (ARRAY['write'::text, 'read'::text]))),
    CONSTRAINT item_circles_from_secret_version_check CHECK ((from_secret_version >= 1)),
    CONSTRAINT item_circles_from_version_check CHECK ((from_version >= 1))
);

CREATE TABLE context.item_embeddings (
    item_id uuid NOT NULL,
    model text NOT NULL,
    chunk_no integer NOT NULL,
    start_char integer NOT NULL,
    end_char integer NOT NULL,
    embedding real[] NOT NULL,
    CONSTRAINT item_embeddings_check CHECK ((end_char >= start_char)),
    CONSTRAINT item_embeddings_chunk_no_check CHECK ((chunk_no >= 0)),
    CONSTRAINT item_embeddings_embedding_check CHECK (((array_ndims(embedding) = 1) AND (array_lower(embedding, 1) = 1) AND ((cardinality(embedding) >= 2) AND (cardinality(embedding) <= 4096)) AND
CASE
    WHEN (model ~~ 'compatible/v1/%'::text) THEN (split_part(model, '/'::text, 3) = (cardinality(embedding))::text)
    ELSE (cardinality(embedding) = 1024)
END AND (array_position(embedding, NULL::real) IS NULL) AND ('-Infinity'::real < ALL (embedding)) AND ('Infinity'::real > ALL (embedding)) AND ((0)::real <> ANY (embedding)))),
    CONSTRAINT item_embeddings_model_check CHECK (((length(model) >= 1) AND (length(model) <= 128))),
    CONSTRAINT item_embeddings_start_char_check CHECK ((start_char >= 0))
);

CREATE TABLE context.item_links (
    from_id uuid NOT NULL,
    to_id uuid NOT NULL,
    relation text NOT NULL,
    note text DEFAULT ''::text NOT NULL,
    created_by text DEFAULT context.acting_user() NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT item_links_check CHECK ((from_id <> to_id)),
    CONSTRAINT item_links_note_check CHECK ((char_length(note) <= 500)),
    CONSTRAINT item_links_relation_check CHECK ((relation ~ '^[a-z][a-z0-9_]{0,31}$'::text))
);

CREATE TABLE context.item_members (
    item_id uuid NOT NULL,
    role text NOT NULL,
    from_version integer DEFAULT 1 NOT NULL,
    from_secret_version integer DEFAULT 1 NOT NULL,
    added_by text DEFAULT context.acting_user() NOT NULL,
    added_at timestamp with time zone DEFAULT now() NOT NULL,
    user_id uuid NOT NULL,
    CONSTRAINT item_members_from_secret_version_check CHECK ((from_secret_version >= 1)),
    CONSTRAINT item_members_from_version_check CHECK ((from_version >= 1)),
    CONSTRAINT item_members_role_check CHECK ((role = ANY (ARRAY['owner'::text, 'write'::text, 'read'::text])))
);

CREATE VIEW context.item_versions WITH (security_invoker='true') AS
 SELECT item_id,
    item_version AS version,
    changed_at,
    changed_by,
    actor_app,
    change_reason,
    changed_fields,
    (new_data ->> 'space'::text) AS space,
    (new_data ->> 'title'::text) AS title,
    (new_data ->> 'body'::text) AS body,
    ARRAY( SELECT jsonb_array_elements_text(COALESCE((audit_log.new_data -> 'tags'::text), '[]'::jsonb)) AS jsonb_array_elements_text) AS tags,
    ((new_data ->> 'starts_on'::text))::timestamp with time zone AS starts_on,
    ((new_data ->> 'ends_on'::text))::timestamp with time zone AS ends_on,
    ((new_data ->> 'archived_at'::text))::timestamp with time zone AS archived_at,
    old_data AS changed_from
   FROM context.audit_log
  WHERE ((table_name = 'context.items'::text) AND (action = ANY (ARRAY['INSERT'::text, 'UPDATE'::text])) AND (new_data IS NOT NULL) AND (COALESCE(((new_data ->> 'redacted'::text))::boolean, false) = false));

CREATE TABLE context.quota_objects (
    kind text NOT NULL,
    object_id uuid NOT NULL,
    user_id uuid,
    CONSTRAINT quota_objects_kind_check CHECK ((kind = ANY (ARRAY['content_bytes'::text, 'file_bytes'::text])))
);

CREATE TABLE context.quota_usage (
    user_id uuid,
    resource text NOT NULL,
    used bigint NOT NULL,
    period_start timestamp without time zone,
    CONSTRAINT quota_usage_resource_check CHECK ((resource = ANY (ARRAY['documents'::text, 'content_bytes'::text, 'file_bytes'::text, 'embedding_bytes'::text]))),
    CONSTRAINT quota_usage_used_check CHECK ((used >= 0))
);

CREATE VIEW context.recent_changes WITH (security_invoker='true') AS
 SELECT a.id AS audit_id,
    a.changed_at,
    a.table_name,
    a.action,
    a.item_id,
    a.item_version,
    a.space,
    COALESCE(i.title, (a.new_data ->> 'title'::text), (a.old_data ->> 'title'::text),
        CASE
            WHEN (a.table_name = ANY (ARRAY['context.users'::text, 'mcp.user_invites'::text, 'mcp.user_identities'::text])) THEN ('user:'::text || a.space)
            ELSE ('circle:'::text || a.space)
        END) AS item_title,
    a.changed_by,
    a.actor_app,
    a.change_reason,
    a.changed_fields,
    a.old_data,
    a.new_data
   FROM (context.audit_log a
     LEFT JOIN context.items i ON ((i.id = a.item_id)))
  ORDER BY a.changed_at DESC, a.id DESC;

CREATE TABLE context.search_settings (
    singleton boolean DEFAULT true NOT NULL,
    languages regconfig[] DEFAULT '{}'::regconfig[] NOT NULL,
    CONSTRAINT search_settings_singleton_check CHECK (singleton)
);

COMMENT ON TABLE context.search_settings IS 'One row. languages lists the text search configurations applied on top of the unstemmed simple one. Change it only through context.search_set_languages, which recomputes the index.';

CREATE TABLE context.search_vocab (
    word text NOT NULL
);

COMMENT ON TABLE context.search_vocab IS 'Every search lexeme of every item. Global across users: read only through context.my_search_expansions. Insert-only; a stale word matches no visible item and is ignored.';

CREATE TABLE context.users (
    id uuid DEFAULT uuidv7() NOT NULL,
    username text NOT NULL,
    display_name text DEFAULT ''::text NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    tokens_valid_after timestamp with time zone DEFAULT '-infinity'::timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    merged_into_user_id uuid,
    CONSTRAINT chk_context_users_no_self_merge CHECK (((merged_into_user_id IS NULL) OR (merged_into_user_id <> id))),
    CONSTRAINT users_display_name_check CHECK ((char_length(display_name) <= 120)),
    CONSTRAINT users_username_check CHECK (((username ~ '^[a-z][a-z0-9_]*$'::text) AND (char_length(username) <= 63) AND (username !~~ 'space_%'::text) AND (username !~~ 'pg_%'::text) AND (username <> ALL (ARRAY['postgres'::text, 'context'::text, 'lifecontext_app'::text, 'lifecontext_mcp'::text, 'lifecontext_user'::text, 'lifecontext_vault'::text, 'public'::text]))))
);

COMMENT ON TABLE context.users IS 'SQL-managed user accounts with immutable UUIDv7 id, renameable unique username, enabled flag, tokens_valid_after cutoff, and optional merged_into_user_id tombstone. Runtime proxy reads solely via mcp.users_ro; account lifecycle operations run offline via CLI.';

CREATE VIEW context.user_directory WITH (security_invoker='false') AS
 SELECT id,
    username,
    display_name,
    enabled
   FROM context.users
  WHERE ((context.acting_user_id() IS NOT NULL) AND context.my_is_enabled() AND context.has_scope('context:read'::text));

COMMENT ON VIEW context.user_directory IS 'Fail-closed non-privileged user directory view exposing only (id, username, display_name, enabled) to active authenticated app users holding context:read scope.';

CREATE TABLE ingest.audit_log (
    id bigint NOT NULL,
    occurred_at timestamp with time zone DEFAULT now() NOT NULL,
    owner_role text NOT NULL,
    source_id uuid,
    action text NOT NULL,
    actor text NOT NULL,
    auth_key_id text,
    session_jti text,
    enc_key_id text,
    details jsonb DEFAULT '{}'::jsonb NOT NULL,
    owner_user_id uuid,
    CONSTRAINT audit_log_action_check CHECK ((btrim(action) <> ''::text)),
    CONSTRAINT audit_log_actor_check CHECK ((btrim(actor) <> ''::text)),
    CONSTRAINT audit_log_details_check CHECK ((jsonb_typeof(details) = 'object'::text)),
    CONSTRAINT chk_ingest_audit_log_non_empty CHECK (((length(btrim(action)) > 0) AND (length(btrim(actor)) > 0)))
);

COMMENT ON TABLE ingest.audit_log IS 'Append-only audit log for /sources authentication, source mutations, and sync runs with non-secret key/session attribution. Granted SELECT, INSERT only to lifecontext_mcp; never logs passwords, cookies, or ciphertext.';

ALTER TABLE ingest.audit_log ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME ingest.audit_log_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);

CREATE TABLE ingest.email_triage (
    source_id uuid NOT NULL,
    external_key text NOT NULL,
    status text DEFAULT 'dismissed'::text NOT NULL,
    dismissed_at timestamp with time zone DEFAULT now() NOT NULL,
    owner_user_id uuid NOT NULL,
    CONSTRAINT chk_ingest_triage_external_key CHECK ((((external_key ~ '^email:[0-9a-f]{32}:[0-9a-f]{24}$'::text) AND (external_key ~~ (('email:'::text || replace(source_id::text, '-', '')) || ':%'::text))) OR ((external_key ~ '^paperless:[0-9a-f]{32}:[0-9]{1,12}$'::text) AND (external_key ~~ (('paperless:'::text || replace(source_id::text, '-', '')) || ':%'::text))))),
    CONSTRAINT email_triage_status_check CHECK ((status = 'dismissed'::text))
);

COMMENT ON TABLE ingest.email_triage IS 'Per-user hash-only triage state (dismissed/skipped feed items). Stores only source-bound email:<source32>:<hash24> or paperless:<source32>:<doc_id> keys (zero subject, sender, title, or body). Granted SELECT, INSERT, DELETE only to lifecontext_mcp.';

CREATE TABLE ingest.imap_cursors (
    source_id uuid NOT NULL,
    folder text NOT NULL,
    uidvalidity bigint NOT NULL,
    last_uid bigint NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT imap_cursors_folder_check CHECK ((btrim(folder) <> ''::text)),
    CONSTRAINT imap_cursors_last_uid_check CHECK ((last_uid >= 0)),
    CONSTRAINT imap_cursors_uidvalidity_check CHECK ((uidvalidity >= 0))
);

COMMENT ON TABLE ingest.imap_cursors IS 'Incremental IMAP UIDVALIDITY + last synced UID watermarks per (source_id, folder).';

CREATE TABLE ingest.sources (
    id uuid DEFAULT uuidv7() NOT NULL,
    aad_owner text CONSTRAINT sources_owner_role_not_null NOT NULL,
    name text NOT NULL,
    kind text NOT NULL,
    config jsonb NOT NULL,
    credentials_enc bytea NOT NULL,
    credentials_nonce bytea NOT NULL,
    key_version smallint DEFAULT 1 NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    last_sync_at timestamp with time zone,
    last_success_at timestamp with time zone,
    next_sync_at timestamp with time zone,
    last_sync_count integer DEFAULT 0 NOT NULL,
    consecutive_errors smallint DEFAULT 0 NOT NULL,
    last_error text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    owner_user_id uuid NOT NULL,
    CONSTRAINT chk_ingest_sources_aad_owner_non_empty CHECK ((btrim(aad_owner) <> ''::text)),
    CONSTRAINT chk_ingest_sources_key_version CHECK ((key_version = ANY (ARRAY[1, 2]))),
    CONSTRAINT chk_ingest_sources_kind CHECK (kind IN ('imap', 'paperless')),
    CONSTRAINT sources_config_check CHECK ((jsonb_typeof(config) = 'object'::text)),
    CONSTRAINT sources_consecutive_errors_check CHECK ((consecutive_errors >= 0)),
    CONSTRAINT sources_credentials_enc_check CHECK ((octet_length(credentials_enc) > 0)),
    CONSTRAINT sources_credentials_nonce_check CHECK ((octet_length(credentials_nonce) = 12)),
    CONSTRAINT sources_key_version_check CHECK ((key_version >= 1)),
    CONSTRAINT sources_kind_check CHECK ((kind ~ '^[a-z][a-z0-9_]*$'::text)),
    CONSTRAINT sources_last_sync_count_check CHECK ((last_sync_count >= 0)),
    CONSTRAINT sources_name_check CHECK (((btrim(name) <> ''::text) AND (char_length(name) <= 120)))
);

COMMENT ON TABLE ingest.sources IS 'Per-user connected ingestion sources (IMAP, Paperless) with AES-256-GCM encrypted credentials. Keyed by owner_user_id -> context.users(id); aad_owner stores immutable AAD owner string (legacy slug or owner_user_id::text) so ciphertexts survive username renames with zero re-encryption. Accessed solely by lifecontext_mcp.';

CREATE TABLE mcp.auth_audit_log (
    id bigint NOT NULL,
    occurred_at timestamp with time zone DEFAULT now() NOT NULL,
    user_id uuid,
    action text NOT NULL,
    actor text NOT NULL,
    provider_id text,
    session_id uuid,
    details jsonb DEFAULT '{}'::jsonb NOT NULL,
    CONSTRAINT auth_audit_log_action_check CHECK (((btrim(action) <> ''::text) AND (char_length(action) <= 64))),
    CONSTRAINT auth_audit_log_actor_check CHECK (((btrim(actor) <> ''::text) AND (char_length(actor) <= 128))),
    CONSTRAINT auth_audit_log_details_check CHECK ((jsonb_typeof(details) = 'object'::text)),
    CONSTRAINT auth_audit_log_provider_id_check CHECK (((provider_id IS NULL) OR (char_length(provider_id) <= 64)))
);

COMMENT ON TABLE mcp.auth_audit_log IS 'Append-only always-on security lifecycle audit log (independent of [sources].enabled). lifecontext_mcp holds SELECT and INSERT only.';

CREATE SEQUENCE mcp.auth_audit_log_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE mcp.auth_audit_log_id_seq OWNED BY mcp.auth_audit_log.id;

CREATE TABLE mcp.auth_transactions (
    id uuid DEFAULT uuidv7() NOT NULL,
    tx_hash bytea NOT NULL,
    purpose text NOT NULL,
    provider_id text NOT NULL,
    state_hash bytea NOT NULL,
    nonce text NOT NULL,
    pkce_verifier text NOT NULL,
    return_to text DEFAULT '/'::text NOT NULL,
    invite_token_hash bytea,
    link_user_id uuid,
    require_fresh_auth boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    consumed_at timestamp with time zone,
    CONSTRAINT auth_transactions_invite_token_hash_check CHECK (((invite_token_hash IS NULL) OR (octet_length(invite_token_hash) = 32))),
    CONSTRAINT auth_transactions_nonce_check CHECK ((btrim(nonce) <> ''::text)),
    CONSTRAINT auth_transactions_pkce_verifier_check CHECK ((btrim(pkce_verifier) <> ''::text)),
    CONSTRAINT auth_transactions_provider_id_check CHECK ((btrim(provider_id) <> ''::text)),
    CONSTRAINT auth_transactions_purpose_check CHECK ((purpose = ANY (ARRAY['login'::text, 'invite'::text, 'link'::text, 'reauth'::text]))),
    CONSTRAINT auth_transactions_state_hash_check CHECK ((octet_length(state_hash) = 32)),
    CONSTRAINT auth_transactions_tx_hash_check CHECK ((octet_length(tx_hash) = 32))
);

COMMENT ON TABLE mcp.auth_transactions IS 'Durable single-use OIDC PKCE / invite / identity-link / fresh-reauth transactions bound to browser cookies. Accessed solely by lifecontext_mcp.';

CREATE TABLE mcp.blob_upload_parts (
    upload_id uuid NOT NULL,
    part_number integer NOT NULL,
    etag text NOT NULL,
    plaintext_bytes bigint NOT NULL,
    ciphertext_bytes bigint NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT blob_upload_parts_ciphertext_bytes_check CHECK ((ciphertext_bytes > 0)),
    CONSTRAINT blob_upload_parts_etag_check CHECK ((btrim(etag) <> ''::text)),
    CONSTRAINT blob_upload_parts_part_number_check CHECK (((part_number >= 1) AND (part_number <= 10000))),
    CONSTRAINT blob_upload_parts_plaintext_bytes_check CHECK ((plaintext_bytes > 0))
);

CREATE TABLE mcp.blob_uploads (
    id uuid DEFAULT uuidv7() NOT NULL,
    file_id uuid DEFAULT uuidv7() NOT NULL,
    user_id uuid NOT NULL,
    actor text NOT NULL,
    item_id uuid NOT NULL,
    replace_file_id uuid,
    capability_token_hash bytea,
    store_name text NOT NULL,
    store_id uuid NOT NULL,
    blob_id uuid NOT NULL,
    s3_key text NOT NULL,
    s3_upload_id text,
    s3_etag text,
    upload_mode text NOT NULL,
    encryption_mode text NOT NULL,
    format_version smallint DEFAULT 2 NOT NULL,
    chunk_size_bytes integer DEFAULT 1048576 NOT NULL,
    chunks_per_part integer NOT NULL,
    gen_id bigint NOT NULL,
    gen_commitment text NOT NULL,
    encrypted_dek bytea,
    filename text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    declared_mime_type text,
    resolved_mime_type text,
    reason text DEFAULT ''::text NOT NULL,
    total_size_bytes bigint NOT NULL,
    part_size_bytes bigint NOT NULL,
    total_parts integer NOT NULL,
    next_part_number integer DEFAULT 1 NOT NULL,
    in_flight_part integer,
    in_flight_attempt_id uuid,
    in_flight_lease_epoch bigint DEFAULT 0 NOT NULL,
    in_flight_until timestamp with time zone,
    sha256_checkpoint bytea,
    computed_sha256 text,
    expected_sha256 text,
    status text DEFAULT 'initializing'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT blob_uploads_actor_check CHECK ((btrim(actor) <> ''::text)),
    CONSTRAINT blob_uploads_capability_token_hash_check CHECK (((capability_token_hash IS NULL) OR (octet_length(capability_token_hash) = 32))),
    CONSTRAINT blob_uploads_check CHECK ((part_size_bytes = ((chunks_per_part)::bigint * (chunk_size_bytes)::bigint))),
    CONSTRAINT blob_uploads_check1 CHECK ((total_parts = ((((total_size_bytes - 1) / part_size_bytes) + 1))::integer)),
    CONSTRAINT blob_uploads_check2 CHECK (((next_part_number >= 1) AND (next_part_number <= (total_parts + 1)))),
    CONSTRAINT blob_uploads_check3 CHECK ((((status = 'initializing'::text) AND (s3_upload_id IS NULL) AND (next_part_number = 1)) OR ((status = ANY (ARRAY['open'::text, 'completing'::text, 'object_committed'::text, 'published'::text])) AND (s3_upload_id IS NOT NULL)) OR (status = ANY (ARRAY['abort_requested'::text, 'aborted'::text])))),
    CONSTRAINT blob_uploads_check4 CHECK ((((status = ANY (ARRAY['published'::text, 'aborted'::text])) AND (encrypted_dek IS NULL)) OR ((status <> ALL (ARRAY['published'::text, 'aborted'::text])) AND (encrypted_dek IS NOT NULL) AND (octet_length(encrypted_dek) = 72)))),
    CONSTRAINT blob_uploads_check5 CHECK ((((in_flight_part IS NULL) AND (in_flight_attempt_id IS NULL) AND (in_flight_until IS NULL)) OR ((status = 'open'::text) AND (in_flight_part IS NOT NULL) AND (in_flight_part = next_part_number) AND (in_flight_attempt_id IS NOT NULL) AND (in_flight_until IS NOT NULL) AND (in_flight_lease_epoch > 0)))),
    CONSTRAINT blob_uploads_check6 CHECK (((sha256_checkpoint IS NULL) OR (computed_sha256 IS NULL))),
    CONSTRAINT blob_uploads_check7 CHECK ((((next_part_number = 1) AND (sha256_checkpoint IS NULL) AND (computed_sha256 IS NULL) AND (resolved_mime_type IS NULL)) OR ((next_part_number BETWEEN 2 AND total_parts) AND (sha256_checkpoint IS NOT NULL) AND (computed_sha256 IS NULL) AND (resolved_mime_type IS NOT NULL)) OR ((next_part_number = (total_parts + 1)) AND (computed_sha256 IS NOT NULL) AND (sha256_checkpoint IS NULL) AND (resolved_mime_type IS NOT NULL)) OR (status = ANY (ARRAY['abort_requested'::text, 'aborted'::text])))),
    CONSTRAINT blob_uploads_check8 CHECK (((status <> ALL (ARRAY['completing'::text, 'object_committed'::text, 'published'::text])) OR ((next_part_number = (total_parts + 1)) AND (computed_sha256 IS NOT NULL) AND (resolved_mime_type IS NOT NULL)))),
    CONSTRAINT blob_uploads_chunk_size_bytes_check CHECK ((chunk_size_bytes = 1048576)),
    CONSTRAINT blob_uploads_chunks_per_part_check CHECK (((chunks_per_part >= 5) AND (chunks_per_part <= 5119))),
    CONSTRAINT blob_uploads_computed_sha256_check CHECK (((computed_sha256 IS NULL) OR (computed_sha256 ~ '^[0-9a-f]{64}$'::text))),
    CONSTRAINT blob_uploads_encryption_mode_check CHECK ((encryption_mode = 'encrypted'::text)),
    CONSTRAINT blob_uploads_expected_sha256_check CHECK (((expected_sha256 IS NULL) OR (expected_sha256 ~ '^[0-9a-f]{64}$'::text))),
    CONSTRAINT blob_uploads_filename_check CHECK ((btrim(filename) <> ''::text)),
    CONSTRAINT blob_uploads_format_version_check CHECK ((format_version = 2)),
    CONSTRAINT blob_uploads_gen_commitment_check CHECK ((gen_commitment ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT blob_uploads_gen_id_check CHECK (((gen_id >= 1) AND (gen_id <= '4294967295'::bigint))),
    CONSTRAINT blob_uploads_in_flight_lease_epoch_check CHECK ((in_flight_lease_epoch >= 0)),
    CONSTRAINT blob_uploads_in_flight_part_check CHECK (((in_flight_part IS NULL) OR ((in_flight_part >= 1) AND (in_flight_part <= 10000)))),
    CONSTRAINT blob_uploads_part_size_bytes_check CHECK ((part_size_bytes >= 5242880)),
    CONSTRAINT blob_uploads_s3_key_check CHECK ((btrim(s3_key) <> ''::text)),
    CONSTRAINT blob_uploads_s3_upload_id_check CHECK (((s3_upload_id IS NULL) OR (btrim(s3_upload_id) <> ''::text))),
    CONSTRAINT blob_uploads_sha256_checkpoint_check CHECK (((sha256_checkpoint IS NULL) OR (octet_length(sha256_checkpoint) = 106))),
    CONSTRAINT blob_uploads_status_check CHECK ((status = ANY (ARRAY['initializing'::text, 'open'::text, 'completing'::text, 'object_committed'::text, 'published'::text, 'abort_requested'::text, 'aborted'::text]))),
    CONSTRAINT blob_uploads_store_name_check CHECK ((store_name ~ '^[a-z][a-z0-9_]{0,31}$'::text)),
    CONSTRAINT blob_uploads_total_parts_check CHECK (((total_parts >= 1) AND (total_parts <= 10000))),
    CONSTRAINT blob_uploads_total_size_bytes_check CHECK ((total_size_bytes > 0)),
    CONSTRAINT blob_uploads_upload_mode_check CHECK ((upload_mode = 'proxied'::text))
);

CREATE TABLE mcp.logout_token_jtis (
    issuer text NOT NULL,
    jti text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT logout_token_jtis_issuer_check CHECK ((btrim(issuer) <> ''::text)),
    CONSTRAINT logout_token_jtis_jti_check CHECK ((btrim(jti) <> ''::text))
);

COMMENT ON TABLE mcp.logout_token_jtis IS 'Replay-defense cache for OIDC Back-Channel Logout token JTIs. Accessed solely by lifecontext_mcp.';

CREATE TABLE mcp.user_identities (
    issuer text NOT NULL,
    subject text NOT NULL,
    user_id uuid NOT NULL,
    email text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_login_at timestamp with time zone,
    email_verified boolean DEFAULT false NOT NULL,
    tokens_valid_after timestamp with time zone,
    CONSTRAINT user_identities_email_check CHECK ((char_length(email) <= 320)),
    CONSTRAINT user_identities_issuer_check CHECK (((btrim(issuer) <> ''::text) AND (issuer = btrim(issuer)))),
    CONSTRAINT user_identities_subject_check CHECK (((btrim(subject) <> ''::text) AND (subject = btrim(subject))))
);

COMMENT ON TABLE mcp.user_identities IS 'External OIDC (issuer, subject) -> context.users(id) bindings. lifecontext_mcp holds SELECT ONLY; mutations pass through SECURITY DEFINER RPCs.';

CREATE TABLE mcp.user_invites (
    token_hash bytea NOT NULL,
    id uuid DEFAULT uuidv7() NOT NULL,
    user_id uuid NOT NULL,
    created_by text NOT NULL,
    created_by_user_id uuid,
    starter_circles text[] DEFAULT '{}'::text[] NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    redeemed_at timestamp with time zone,
    revoked_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    allowed_issuer text,
    expected_email text,
    CONSTRAINT user_invites_check CHECK (((redeemed_at IS NULL) OR (revoked_at IS NULL))),
    CONSTRAINT user_invites_created_by_check CHECK ((btrim(created_by) <> ''::text)),
    CONSTRAINT user_invites_token_hash_check CHECK ((octet_length(token_hash) = 32))
);

COMMENT ON TABLE mcp.user_invites IS 'Single-use SHA-256 hashed onboarding invites for binding external OIDC identities to context.users(id). lifecontext_mcp holds SELECT ONLY; creation/revocation/redemption pass through SECURITY DEFINER RPCs.';

CREATE VIEW mcp.users_ro WITH (security_invoker='false') AS
 SELECT id AS user_id,
    username,
    display_name,
    enabled,
    tokens_valid_after,
    merged_into_user_id,
    created_at,
    updated_at
   FROM context.users;

COMMENT ON VIEW mcp.users_ro IS 'Read-only view owned by context (security_invoker = false) exposing user_id and auth metadata to lifecontext_mcp with ZERO USAGE on schema context.';

CREATE TABLE mcp.web_sessions (
    id uuid DEFAULT uuidv7() NOT NULL,
    token_hash bytea NOT NULL,
    user_id uuid NOT NULL,
    identity_issuer text NOT NULL,
    identity_subject text NOT NULL,
    upstream_sid text,
    csrf_secret bytea NOT NULL,
    authenticated_at timestamp with time zone NOT NULL,
    eligibility_checked_at timestamp with time zone NOT NULL,
    last_seen_at timestamp with time zone NOT NULL,
    idle_expires_at timestamp with time zone NOT NULL,
    absolute_expires_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    user_agent text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT web_sessions_check CHECK ((idle_expires_at <= absolute_expires_at)),
    CONSTRAINT web_sessions_csrf_secret_check CHECK ((octet_length(csrf_secret) = 32)),
    CONSTRAINT web_sessions_identity_issuer_check CHECK ((btrim(identity_issuer) <> ''::text)),
    CONSTRAINT web_sessions_identity_subject_check CHECK ((btrim(identity_subject) <> ''::text)),
    CONSTRAINT web_sessions_token_hash_check CHECK ((octet_length(token_hash) = 32)),
    CONSTRAINT web_sessions_user_agent_check CHECK ((char_length(user_agent) <= 256))
);

COMMENT ON TABLE mcp.web_sessions IS 'Durable sliding Console BFF sessions keyed by SHA-256 hashed opaque session tokens. Accessed solely by lifecontext_mcp.';

CREATE TABLE vault.files (
    id uuid DEFAULT uuidv7() NOT NULL,
    item_id uuid NOT NULL,
    filename text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    mime_type text DEFAULT ''::text NOT NULL,
    external_uri text,
    size_bytes integer GENERATED ALWAYS AS (octet_length(data)) STORED,
    checksum text DEFAULT ''::text NOT NULL,
    data bytea,
    archived_at timestamp with time zone,
    created_by text DEFAULT context.acting_user() NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    external_size_bytes bigint,
    CONSTRAINT files_check CHECK (((data IS NOT NULL) OR (external_uri IS NOT NULL))),
    CONSTRAINT files_data_check CHECK (((data IS NULL) OR (octet_length(data) <= 26214400))),
    CONSTRAINT files_external_size_bytes_check CHECK (((external_size_bytes IS NULL) OR (external_size_bytes >= 0))),
    CONSTRAINT files_external_uri_check CHECK (((external_uri IS NULL) OR (btrim(external_uri) <> ''::text))),
    CONSTRAINT files_filename_check CHECK ((btrim(filename) <> ''::text)),
    CONSTRAINT files_mime_type_check CHECK ((mime_type ~ '^[a-z0-9][a-z0-9.+_-]*/[a-z0-9][a-z0-9.+_-]*$'::text))
);

COMMENT ON COLUMN vault.files.external_size_bytes IS 'Plaintext byte length for externally stored blobs (blob:sha256/* and store:<name>/v1/*); NULL for inline BYTEA or pre-migration external rows.';

CREATE VIEW vault.active_files WITH (security_invoker='true') AS
 SELECT id,
    item_id,
    filename,
    description,
    mime_type,
    external_uri,
    (data IS NOT NULL) AS has_data,
    size_bytes,
    checksum,
    created_by,
    created_at,
    external_size_bytes
   FROM vault.files
  WHERE (archived_at IS NULL);

CREATE TABLE vault.file_pages (
    file_id uuid NOT NULL,
    checksum text NOT NULL,
    extractor integer NOT NULL,
    page_no integer NOT NULL,
    body text NOT NULL,
    CONSTRAINT file_pages_body_check CHECK ((octet_length(body) <= 2097152)),
    CONSTRAINT file_pages_extractor_check CHECK ((extractor > 0)),
    CONSTRAINT file_pages_page_no_check CHECK (((page_no >= 1) AND (page_no <= 100)))
);

CREATE TABLE vault.secret_versions (
    id bigint NOT NULL,
    item_id uuid NOT NULL,
    version integer NOT NULL,
    space text NOT NULL,
    data jsonb NOT NULL,
    changed_fields text[] DEFAULT '{}'::text[] NOT NULL,
    changed_at timestamp with time zone DEFAULT now() NOT NULL,
    changed_by text NOT NULL,
    actor_app text,
    change_reason text,
    CONSTRAINT secret_versions_data_check CHECK ((jsonb_typeof(data) = 'object'::text)),
    CONSTRAINT secret_versions_version_check CHECK ((version >= 1))
);

ALTER TABLE vault.secret_versions ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME vault.secret_versions_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);

CREATE TABLE vault.secrets (
    item_id uuid NOT NULL,
    data jsonb NOT NULL,
    updated_by text DEFAULT context.acting_user() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    version integer DEFAULT 1 NOT NULL,
    CONSTRAINT secrets_data_check CHECK ((jsonb_typeof(data) = 'object'::text)),
    CONSTRAINT secrets_data_max_bytes CHECK ((octet_length((data)::text) <= 65536)),
    CONSTRAINT secrets_version_check CHECK ((version >= 1))
);

ALTER TABLE ONLY mcp.auth_audit_log ALTER COLUMN id SET DEFAULT nextval('mcp.auth_audit_log_id_seq'::regclass);

ALTER TABLE ONLY context.audit_log
    ADD CONSTRAINT audit_log_pkey PRIMARY KEY (id);

ALTER TABLE ONLY context.circle_members
    ADD CONSTRAINT circle_members_pkey PRIMARY KEY (circle, user_id);

ALTER TABLE ONLY context.circles
    ADD CONSTRAINT circles_pkey PRIMARY KEY (name);

ALTER TABLE ONLY context.embedding_circles
    ADD CONSTRAINT embedding_circles_pkey PRIMARY KEY (circle);

ALTER TABLE ONLY context.embedding_users
    ADD CONSTRAINT embedding_users_pkey PRIMARY KEY (user_id);

ALTER TABLE ONLY context.item_circles
    ADD CONSTRAINT item_circles_pkey PRIMARY KEY (item_id, circle);

ALTER TABLE ONLY context.item_embeddings
    ADD CONSTRAINT item_embeddings_pkey PRIMARY KEY (item_id, model, chunk_no);

ALTER TABLE ONLY context.item_links
    ADD CONSTRAINT item_links_pkey PRIMARY KEY (from_id, to_id, relation);

ALTER TABLE ONLY context.item_members
    ADD CONSTRAINT item_members_pkey PRIMARY KEY (item_id, user_id);

ALTER TABLE ONLY context.items
    ADD CONSTRAINT items_pkey PRIMARY KEY (id);

ALTER TABLE ONLY context.quota_objects
    ADD CONSTRAINT quota_objects_pkey PRIMARY KEY (kind, object_id);

ALTER TABLE ONLY context.quota_usage
    ADD CONSTRAINT quota_usage_user_id_resource_key UNIQUE NULLS NOT DISTINCT (user_id, resource);

ALTER TABLE ONLY context.search_settings
    ADD CONSTRAINT search_settings_pkey PRIMARY KEY (singleton);

ALTER TABLE ONLY context.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);

ALTER TABLE ONLY context.users
    ADD CONSTRAINT users_username_key UNIQUE (username);

ALTER TABLE ONLY ingest.audit_log
    ADD CONSTRAINT audit_log_pkey PRIMARY KEY (id);

ALTER TABLE ONLY ingest.email_triage
    ADD CONSTRAINT email_triage_pkey PRIMARY KEY (source_id, external_key);

ALTER TABLE ONLY ingest.imap_cursors
    ADD CONSTRAINT imap_cursors_pkey PRIMARY KEY (source_id, folder);

ALTER TABLE ONLY ingest.sources
    ADD CONSTRAINT sources_pkey PRIMARY KEY (id);

ALTER TABLE ONLY mcp.auth_audit_log
    ADD CONSTRAINT auth_audit_log_pkey PRIMARY KEY (id);

ALTER TABLE ONLY mcp.auth_transactions
    ADD CONSTRAINT auth_transactions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY mcp.auth_transactions
    ADD CONSTRAINT auth_transactions_state_hash_key UNIQUE (state_hash);

ALTER TABLE ONLY mcp.auth_transactions
    ADD CONSTRAINT auth_transactions_tx_hash_key UNIQUE (tx_hash);

ALTER TABLE ONLY mcp.blob_upload_parts
    ADD CONSTRAINT blob_upload_parts_pkey PRIMARY KEY (upload_id, part_number);

ALTER TABLE ONLY mcp.blob_uploads
    ADD CONSTRAINT blob_uploads_blob_id_key UNIQUE (blob_id);

ALTER TABLE ONLY mcp.blob_uploads
    ADD CONSTRAINT blob_uploads_file_id_key UNIQUE (file_id);

ALTER TABLE ONLY mcp.blob_uploads
    ADD CONSTRAINT blob_uploads_pkey PRIMARY KEY (id);

ALTER TABLE ONLY mcp.logout_token_jtis
    ADD CONSTRAINT logout_token_jtis_pkey PRIMARY KEY (issuer, jti);

ALTER TABLE ONLY mcp.user_identities
    ADD CONSTRAINT user_identities_pkey PRIMARY KEY (issuer, subject);

ALTER TABLE ONLY mcp.user_invites
    ADD CONSTRAINT user_invites_id_key UNIQUE (id);

ALTER TABLE ONLY mcp.user_invites
    ADD CONSTRAINT user_invites_pkey PRIMARY KEY (token_hash);

ALTER TABLE ONLY mcp.web_sessions
    ADD CONSTRAINT web_sessions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY mcp.web_sessions
    ADD CONSTRAINT web_sessions_token_hash_key UNIQUE (token_hash);

ALTER TABLE ONLY vault.file_pages
    ADD CONSTRAINT file_pages_pkey PRIMARY KEY (file_id, checksum, extractor, page_no);

ALTER TABLE ONLY vault.files
    ADD CONSTRAINT files_pkey PRIMARY KEY (id);

ALTER TABLE ONLY vault.secret_versions
    ADD CONSTRAINT secret_versions_item_id_version_key UNIQUE (item_id, version);

ALTER TABLE ONLY vault.secret_versions
    ADD CONSTRAINT secret_versions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY vault.secrets
    ADD CONSTRAINT secrets_pkey PRIMARY KEY (item_id);

CREATE INDEX idx_audit_log_changed_at ON context.audit_log USING btree (changed_at DESC, id DESC);

CREATE INDEX idx_audit_log_item_time ON context.audit_log USING btree (item_id, changed_at DESC, id DESC);

CREATE INDEX idx_audit_log_item_version ON context.audit_log USING btree (item_id, item_version DESC) WHERE ((table_name = 'context.items'::text) AND (item_version IS NOT NULL));

CREATE INDEX idx_audit_log_space ON context.audit_log USING btree (space, changed_at DESC);

CREATE INDEX idx_circle_members_user_id ON context.circle_members USING btree (user_id, circle);

CREATE INDEX idx_context_users_enabled ON context.users USING btree (id) WHERE enabled;

CREATE INDEX idx_item_circles_circle ON context.item_circles USING btree (circle, item_id);

CREATE INDEX idx_item_links_to_id ON context.item_links USING btree (to_id, relation, from_id);

CREATE INDEX idx_item_members_user_id ON context.item_members USING btree (user_id, item_id);

CREATE INDEX idx_items_active ON context.items USING btree (space, updated_at DESC) WHERE (archived_at IS NULL);

CREATE INDEX idx_items_ends_on ON context.items USING btree (ends_on) WHERE ((ends_on IS NOT NULL) AND (archived_at IS NULL));

CREATE UNIQUE INDEX idx_items_external_key ON context.items USING btree (space, external_key) WHERE ((external_key IS NOT NULL) AND (archived_at IS NULL));

CREATE INDEX idx_items_search_trgm ON context.items USING gin (search_text public.gin_trgm_ops);

CREATE INDEX idx_items_search_tsv ON context.items USING gin (search_tsv);

CREATE INDEX idx_items_tags ON context.items USING gin (tags);

CREATE INDEX idx_search_vocab_trgm ON context.search_vocab USING gin (word public.gin_trgm_ops);

CREATE INDEX idx_search_vocab_word ON context.search_vocab USING btree (word);

CREATE INDEX idx_ingest_audit_log_owner ON ingest.audit_log USING btree (owner_role, occurred_at DESC);

CREATE INDEX idx_ingest_audit_log_owner_user_id ON ingest.audit_log USING btree (owner_user_id, occurred_at DESC);

CREATE INDEX idx_ingest_audit_log_source ON ingest.audit_log USING btree (source_id, occurred_at DESC) WHERE (source_id IS NOT NULL);

CREATE INDEX idx_ingest_email_triage_owner_key ON ingest.email_triage USING btree (owner_user_id, external_key);

CREATE INDEX idx_ingest_email_triage_owner_source ON ingest.email_triage USING btree (owner_user_id, source_id);

CREATE INDEX idx_ingest_sources_due ON ingest.sources USING btree (next_sync_at NULLS FIRST) WHERE enabled;

CREATE UNIQUE INDEX uq_ingest_sources_owner_name ON ingest.sources USING btree (owner_user_id, lower(name));

CREATE INDEX idx_mcp_auth_audit_log_user_time ON mcp.auth_audit_log USING btree (user_id, occurred_at DESC, id DESC);

CREATE INDEX idx_mcp_auth_transactions_expires ON mcp.auth_transactions USING btree (expires_at);

CREATE INDEX idx_mcp_blob_uploads_sweeper ON mcp.blob_uploads USING btree (status, expires_at, updated_at) WHERE (status <> ALL (ARRAY['published'::text, 'aborted'::text]));

CREATE INDEX idx_mcp_blob_uploads_user_active ON mcp.blob_uploads USING btree (user_id, created_at DESC) WHERE (status = ANY (ARRAY['initializing'::text, 'open'::text, 'completing'::text, 'object_committed'::text]));

CREATE INDEX idx_mcp_logout_token_jtis_expires ON mcp.logout_token_jtis USING btree (expires_at);

CREATE INDEX idx_mcp_user_identities_user_id ON mcp.user_identities USING btree (user_id);

CREATE INDEX idx_mcp_user_identities_verified_email ON mcp.user_identities USING btree (lower(btrim(email))) WHERE (email_verified AND (email <> ''::text));

CREATE INDEX idx_mcp_user_invites_expires ON mcp.user_invites USING btree (expires_at) WHERE ((redeemed_at IS NULL) AND (revoked_at IS NULL));

CREATE INDEX idx_mcp_user_invites_user_id ON mcp.user_invites USING btree (user_id) WHERE ((redeemed_at IS NULL) AND (revoked_at IS NULL));

CREATE INDEX idx_mcp_web_sessions_expires ON mcp.web_sessions USING btree (absolute_expires_at);

CREATE INDEX idx_mcp_web_sessions_identity ON mcp.web_sessions USING btree (identity_issuer, identity_subject) WHERE (revoked_at IS NULL);

CREATE INDEX idx_mcp_web_sessions_upstream_sid ON mcp.web_sessions USING btree (identity_issuer, upstream_sid) WHERE ((upstream_sid IS NOT NULL) AND (revoked_at IS NULL));

CREATE INDEX idx_mcp_web_sessions_user_active ON mcp.web_sessions USING btree (user_id, last_seen_at DESC) WHERE (revoked_at IS NULL);

CREATE UNIQUE INDEX uq_mcp_blob_uploads_cap_hash ON mcp.blob_uploads USING btree (capability_token_hash) WHERE ((capability_token_hash IS NOT NULL) AND (status <> 'aborted'::text));

CREATE INDEX idx_vault_files_item ON vault.files USING btree (item_id) WHERE (archived_at IS NULL);

CREATE INDEX idx_vault_secret_versions_item_ver ON vault.secret_versions USING btree (item_id, version DESC);

CREATE UNIQUE INDEX uq_vault_files_item_uri ON vault.files USING btree (item_id, external_uri) WHERE ((external_uri IS NOT NULL) AND (archived_at IS NULL));

CREATE TRIGGER clear_item_embeddings AFTER UPDATE ON context.items FOR EACH ROW WHEN (((old.title IS DISTINCT FROM new.title) OR (old.body IS DISTINCT FROM new.body) OR (old.space IS DISTINCT FROM new.space) OR (old.archived_at IS DISTINCT FROM new.archived_at) OR (('no-embed'::text = ANY (old.tags)) IS DISTINCT FROM ('no-embed'::text = ANY (new.tags))))) EXECUTE FUNCTION context.clear_item_embeddings();

CREATE TRIGGER track_document_quota AFTER INSERT OR DELETE OR UPDATE OF title, body ON context.items FOR EACH ROW EXECUTE FUNCTION context.track_storage_quota('content_bytes');

CREATE TRIGGER trg_audit_circle_members AFTER INSERT OR DELETE OR UPDATE ON context.circle_members FOR EACH ROW EXECUTE FUNCTION context.trg_audit_acl();

CREATE TRIGGER trg_audit_circles AFTER INSERT OR UPDATE ON context.circles FOR EACH ROW EXECUTE FUNCTION context.trg_audit_acl();

CREATE TRIGGER trg_audit_item_circles AFTER INSERT OR DELETE OR UPDATE ON context.item_circles FOR EACH ROW EXECUTE FUNCTION context.trg_audit_acl();

CREATE TRIGGER trg_audit_item_links AFTER INSERT OR DELETE OR UPDATE ON context.item_links FOR EACH ROW EXECUTE FUNCTION context.trg_audit_item_links();

CREATE TRIGGER trg_audit_item_members AFTER INSERT OR DELETE OR UPDATE ON context.item_members FOR EACH ROW EXECUTE FUNCTION context.trg_audit_acl();

CREATE TRIGGER trg_audit_items AFTER INSERT OR DELETE OR UPDATE ON context.items FOR EACH ROW EXECUTE FUNCTION context.trg_audit_items();

CREATE TRIGGER trg_audit_users AFTER INSERT OR UPDATE ON context.users FOR EACH ROW EXECUTE FUNCTION context.trg_audit_users();

CREATE TRIGGER trg_circle_members_after_delete_detach AFTER DELETE ON context.circle_members FOR EACH ROW EXECUTE FUNCTION context.trg_circle_members_after_delete_detach();

CREATE TRIGGER trg_circle_members_before_write BEFORE INSERT OR DELETE OR UPDATE ON context.circle_members FOR EACH ROW EXECUTE FUNCTION context.trg_circle_members_before_write();

CREATE TRIGGER trg_circles_after_insert_owner AFTER INSERT ON context.circles FOR EACH ROW EXECUTE FUNCTION context.trg_circles_after_insert_owner();

CREATE TRIGGER trg_circles_before_write BEFORE INSERT OR UPDATE ON context.circles FOR EACH ROW EXECUTE FUNCTION context.trg_circles_before_write();

CREATE TRIGGER trg_item_circles_after_delete_space_sync AFTER DELETE ON context.item_circles FOR EACH ROW EXECUTE FUNCTION context.trg_item_circles_after_delete_space_sync();

CREATE TRIGGER trg_item_circles_after_insert_co_own AFTER INSERT ON context.item_circles FOR EACH ROW EXECUTE FUNCTION context.trg_item_circles_after_insert_co_own();

CREATE TRIGGER trg_item_circles_before_write BEFORE INSERT OR UPDATE ON context.item_circles FOR EACH ROW EXECUTE FUNCTION context.trg_item_circles_before_write();

CREATE TRIGGER trg_item_links_before_write BEFORE INSERT OR UPDATE ON context.item_links FOR EACH ROW EXECUTE FUNCTION context.trg_item_links_before_write();

CREATE TRIGGER trg_item_members_before_write BEFORE INSERT OR DELETE OR UPDATE ON context.item_members FOR EACH ROW EXECUTE FUNCTION context.trg_item_members_before_write();

CREATE TRIGGER trg_items_after_insert_acl AFTER INSERT ON context.items FOR EACH ROW EXECUTE FUNCTION context.trg_items_after_insert_acl();

CREATE TRIGGER trg_items_after_space_change AFTER UPDATE OF space ON context.items FOR EACH ROW EXECUTE FUNCTION context.trg_items_after_space_change();

CREATE TRIGGER trg_items_before_write BEFORE INSERT OR UPDATE ON context.items FOR EACH ROW EXECUTE FUNCTION context.trg_items_before_write();

CREATE TRIGGER trg_items_guard_vault_space_move BEFORE UPDATE OF space ON context.items FOR EACH ROW EXECUTE FUNCTION context.trg_guard_vault_space_move();

CREATE TRIGGER trg_items_search_vocab_insert AFTER INSERT ON context.items FOR EACH ROW EXECUTE FUNCTION context.trg_items_search_vocab();

CREATE TRIGGER trg_items_search_vocab_update AFTER UPDATE ON context.items FOR EACH ROW WHEN ((new.search_tsv IS DISTINCT FROM old.search_tsv)) EXECUTE FUNCTION context.trg_items_search_vocab();

CREATE TRIGGER trg_users_after_rename_space_sync AFTER UPDATE OF username ON context.users FOR EACH ROW EXECUTE FUNCTION context.trg_users_after_rename_space_sync();

CREATE TRIGGER trg_users_before_write BEFORE INSERT OR UPDATE ON context.users FOR EACH ROW EXECUTE FUNCTION context.trg_users_before_write();

CREATE TRIGGER clear_file_pages AFTER UPDATE OF checksum, archived_at ON vault.files FOR EACH ROW WHEN (((old.checksum IS DISTINCT FROM new.checksum) OR (new.archived_at IS NOT NULL))) EXECUTE FUNCTION vault.clear_file_pages();

CREATE TRIGGER track_file_quota AFTER INSERT OR DELETE OR UPDATE OF data, external_size_bytes ON vault.files FOR EACH ROW EXECUTE FUNCTION context.track_storage_quota('file_bytes');

CREATE TRIGGER trg_audit_vault_files AFTER INSERT OR DELETE OR UPDATE ON vault.files FOR EACH ROW EXECUTE FUNCTION context.trg_audit_vault();

CREATE TRIGGER trg_audit_vault_secrets AFTER INSERT OR DELETE OR UPDATE ON vault.secrets FOR EACH ROW EXECUTE FUNCTION context.trg_audit_vault();

CREATE TRIGGER trg_vault_files_before_write BEFORE INSERT OR UPDATE ON vault.files FOR EACH ROW EXECUTE FUNCTION context.trg_vault_files_before_write();

CREATE TRIGGER trg_vault_secrets_before_write BEFORE INSERT OR UPDATE ON vault.secrets FOR EACH ROW EXECUTE FUNCTION context.trg_vault_secrets_before_write();

ALTER TABLE ONLY context.circle_members
    ADD CONSTRAINT circle_members_circle_fkey FOREIGN KEY (circle) REFERENCES context.circles(name);

ALTER TABLE ONLY context.circle_members
    ADD CONSTRAINT circle_members_user_id_fkey FOREIGN KEY (user_id) REFERENCES context.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY context.embedding_circles
    ADD CONSTRAINT embedding_circles_circle_fkey FOREIGN KEY (circle) REFERENCES context.circles(name) ON DELETE CASCADE;

ALTER TABLE ONLY context.embedding_users
    ADD CONSTRAINT embedding_users_user_id_fkey FOREIGN KEY (user_id) REFERENCES context.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY context.item_circles
    ADD CONSTRAINT item_circles_circle_fkey FOREIGN KEY (circle) REFERENCES context.circles(name);

ALTER TABLE ONLY context.item_circles
    ADD CONSTRAINT item_circles_item_id_fkey FOREIGN KEY (item_id) REFERENCES context.items(id);

ALTER TABLE ONLY context.item_embeddings
    ADD CONSTRAINT item_embeddings_item_id_fkey FOREIGN KEY (item_id) REFERENCES context.items(id) ON DELETE CASCADE;

ALTER TABLE ONLY context.item_links
    ADD CONSTRAINT item_links_from_id_fkey FOREIGN KEY (from_id) REFERENCES context.items(id);

ALTER TABLE ONLY context.item_links
    ADD CONSTRAINT item_links_to_id_fkey FOREIGN KEY (to_id) REFERENCES context.items(id);

ALTER TABLE ONLY context.item_members
    ADD CONSTRAINT item_members_item_id_fkey FOREIGN KEY (item_id) REFERENCES context.items(id);

ALTER TABLE ONLY context.item_members
    ADD CONSTRAINT item_members_user_id_fkey FOREIGN KEY (user_id) REFERENCES context.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY context.users
    ADD CONSTRAINT users_merged_into_user_id_fkey FOREIGN KEY (merged_into_user_id) REFERENCES context.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY ingest.audit_log
    ADD CONSTRAINT audit_log_owner_user_id_fkey FOREIGN KEY (owner_user_id) REFERENCES context.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY ingest.email_triage
    ADD CONSTRAINT email_triage_owner_user_id_fkey FOREIGN KEY (owner_user_id) REFERENCES context.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY ingest.email_triage
    ADD CONSTRAINT email_triage_source_id_fkey FOREIGN KEY (source_id) REFERENCES ingest.sources(id) ON DELETE CASCADE;

ALTER TABLE ONLY ingest.imap_cursors
    ADD CONSTRAINT imap_cursors_source_id_fkey FOREIGN KEY (source_id) REFERENCES ingest.sources(id) ON DELETE CASCADE;

ALTER TABLE ONLY ingest.sources
    ADD CONSTRAINT sources_owner_user_id_fkey FOREIGN KEY (owner_user_id) REFERENCES context.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY mcp.auth_audit_log
    ADD CONSTRAINT auth_audit_log_user_id_fkey FOREIGN KEY (user_id) REFERENCES context.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY mcp.auth_transactions
    ADD CONSTRAINT auth_transactions_link_user_id_fkey FOREIGN KEY (link_user_id) REFERENCES context.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY mcp.blob_upload_parts
    ADD CONSTRAINT blob_upload_parts_upload_id_fkey FOREIGN KEY (upload_id) REFERENCES mcp.blob_uploads(id) ON DELETE CASCADE;

ALTER TABLE ONLY mcp.blob_uploads
    ADD CONSTRAINT blob_uploads_user_id_fkey FOREIGN KEY (user_id) REFERENCES context.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY mcp.user_identities
    ADD CONSTRAINT user_identities_user_id_fkey FOREIGN KEY (user_id) REFERENCES context.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY mcp.user_invites
    ADD CONSTRAINT user_invites_created_by_user_id_fkey FOREIGN KEY (created_by_user_id) REFERENCES context.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY mcp.user_invites
    ADD CONSTRAINT user_invites_user_id_fkey FOREIGN KEY (user_id) REFERENCES context.users(id) ON DELETE RESTRICT;

ALTER TABLE ONLY mcp.web_sessions
    ADD CONSTRAINT web_sessions_user_id_fkey FOREIGN KEY (user_id) REFERENCES context.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY vault.file_pages
    ADD CONSTRAINT file_pages_file_id_fkey FOREIGN KEY (file_id) REFERENCES vault.files(id) ON DELETE CASCADE;

ALTER TABLE ONLY vault.files
    ADD CONSTRAINT files_item_id_fkey FOREIGN KEY (item_id) REFERENCES context.items(id);

ALTER TABLE ONLY vault.secret_versions
    ADD CONSTRAINT secret_versions_item_id_fkey FOREIGN KEY (item_id) REFERENCES context.items(id);

ALTER TABLE ONLY vault.secrets
    ADD CONSTRAINT secrets_item_id_fkey FOREIGN KEY (item_id) REFERENCES context.items(id);

ALTER TABLE context.audit_log ENABLE ROW LEVEL SECURITY;

ALTER TABLE context.circle_members ENABLE ROW LEVEL SECURITY;

ALTER TABLE context.circles ENABLE ROW LEVEL SECURITY;

ALTER TABLE context.embedding_circles ENABLE ROW LEVEL SECURITY;

ALTER TABLE context.embedding_users ENABLE ROW LEVEL SECURITY;

CREATE POLICY embeddings_insert ON context.item_embeddings FOR INSERT WITH CHECK ((context.has_scope('context:write'::text) AND (EXISTS ( SELECT 1
   FROM context.items i
  WHERE ((i.id = item_embeddings.item_id) AND (context.embedding_access(i.space) >= 2) AND (context.my_item_access(i.id) >= 2) AND (NOT ('no-embed'::text = ANY (i.tags))) AND (item_embeddings.end_char <= length(i.body)))))));

CREATE POLICY embeddings_read ON context.item_embeddings FOR SELECT USING ((context.has_scope('context:read'::text) AND (EXISTS ( SELECT 1
   FROM context.items i
  WHERE ((i.id = item_embeddings.item_id) AND (context.embedding_access(i.space) >= 1) AND (NOT ('no-embed'::text = ANY (i.tags))))))));

ALTER TABLE context.item_circles ENABLE ROW LEVEL SECURITY;

ALTER TABLE context.item_embeddings ENABLE ROW LEVEL SECURITY;

ALTER TABLE context.item_links ENABLE ROW LEVEL SECURITY;

ALTER TABLE context.item_members ENABLE ROW LEVEL SECURITY;

ALTER TABLE context.items ENABLE ROW LEVEL SECURITY;

ALTER TABLE context.quota_objects ENABLE ROW LEVEL SECURITY;

ALTER TABLE context.quota_usage ENABLE ROW LEVEL SECURITY;

CREATE POLICY rls_audit_log_scope_select ON context.audit_log AS RESTRICTIVE FOR SELECT USING (
CASE
    WHEN (table_name = ANY (ARRAY['context.items'::text, 'context.circles'::text, 'context.circle_members'::text, 'context.item_members'::text, 'context.item_circles'::text, 'context.item_links'::text])) THEN context.has_scope('context:read'::text)
    WHEN (table_name = ANY (ARRAY['vault.secrets'::text, 'vault.files'::text])) THEN context.has_scope('vault:read'::text)
    WHEN (table_name = ANY (ARRAY['context.users'::text, 'mcp.user_invites'::text, 'mcp.user_identities'::text])) THEN context.has_scope('console:full'::text)
    ELSE false
END);

CREATE POLICY rls_audit_log_select ON context.audit_log FOR SELECT USING (
CASE
    WHEN (table_name = ANY (ARRAY['context.circles'::text, 'context.circle_members'::text])) THEN context.my_circle_member_exists(space)
    WHEN (table_name = 'context.items'::text) THEN ((context.my_item_access(item_id) >= 1) AND ((context.my_item_from_version(item_id) = 1) OR (item_version > context.my_item_from_version(item_id)) OR ((item_version = context.my_item_from_version(item_id)) AND ((old_data IS NULL) OR (COALESCE(((old_data ->> 'redacted'::text))::boolean, false) = true)))))
    WHEN (table_name = 'vault.secrets'::text) THEN (context.my_is_enabled() AND has_schema_privilege(CURRENT_USER, 'vault'::text, 'USAGE'::text) AND (context.my_item_access(item_id) >= 1) AND ((context.my_secret_from_version(item_id) = 1) OR (COALESCE(item_version, 0) >= context.my_secret_from_version(item_id)) OR ((action = 'READ'::text) AND (changed_at >= context.my_item_added_at(item_id)))))
    WHEN (table_name = 'vault.files'::text) THEN (context.my_is_enabled() AND has_schema_privilege(CURRENT_USER, 'vault'::text, 'USAGE'::text) AND (context.my_item_access(item_id) >= 1) AND ((context.my_item_from_version(item_id) = 1) OR (changed_at >= context.my_item_added_at(item_id))))
    WHEN (table_name = ANY (ARRAY['context.item_members'::text, 'context.item_circles'::text])) THEN ((context.my_item_access(item_id) >= 1) AND ((context.my_item_from_version(item_id) = 1) OR (changed_at >= context.my_item_added_at(item_id))))
    WHEN (table_name = 'context.item_links'::text) THEN ((context.my_item_access(item_id) >= 1) AND (context.my_item_access(COALESCE(((new_data ->> 'to_id'::text))::uuid, ((old_data ->> 'to_id'::text))::uuid)) >= 1) AND ((context.my_item_from_version(item_id) = 1) OR (changed_at >= context.my_item_added_at(item_id))) AND ((context.my_item_from_version(COALESCE(((new_data ->> 'to_id'::text))::uuid, ((old_data ->> 'to_id'::text))::uuid)) = 1) OR (changed_at >= context.my_item_added_at(COALESCE(((new_data ->> 'to_id'::text))::uuid, ((old_data ->> 'to_id'::text))::uuid)))))
    WHEN (table_name = ANY (ARRAY['context.users'::text, 'mcp.user_invites'::text, 'mcp.user_identities'::text])) THEN (context.my_is_enabled() AND (COALESCE(NULLIF((new_data ->> 'user_id'::text), ''::text), NULLIF((old_data ->> 'user_id'::text), ''::text)) = (context.acting_user_id())::text))
    ELSE false
END);

CREATE POLICY rls_circle_members_delete ON context.circle_members FOR DELETE USING ((((context.my_circle_access(circle) = 3) AND (role <> 'owner'::text)) OR ((user_id = context.acting_user_id()) AND context.my_is_enabled())));

CREATE POLICY rls_circle_members_insert ON context.circle_members FOR INSERT WITH CHECK ((context.my_circle_access(circle) = 3));

CREATE POLICY rls_circle_members_scope_delete ON context.circle_members AS RESTRICTIVE FOR DELETE USING (context.has_scope('sharing:write'::text));

CREATE POLICY rls_circle_members_scope_insert ON context.circle_members AS RESTRICTIVE FOR INSERT WITH CHECK (context.has_scope('sharing:write'::text));

CREATE POLICY rls_circle_members_scope_select ON context.circle_members AS RESTRICTIVE FOR SELECT USING (context.has_scope('context:read'::text));

CREATE POLICY rls_circle_members_scope_update ON context.circle_members AS RESTRICTIVE FOR UPDATE USING (context.has_scope('sharing:write'::text)) WITH CHECK (context.has_scope('sharing:write'::text));

CREATE POLICY rls_circle_members_select ON context.circle_members FOR SELECT USING (context.my_circle_member_exists(circle));

CREATE POLICY rls_circle_members_update ON context.circle_members FOR UPDATE USING ((((context.my_circle_access(circle) = 3) AND (role <> 'owner'::text)) OR ((user_id = context.acting_user_id()) AND context.my_is_enabled() AND (role = 'owner'::text) AND (context.my_circle_access(circle) = 3)))) WITH CHECK ((role = ANY (ARRAY['owner'::text, 'write'::text, 'read'::text])));

CREATE POLICY rls_circles_insert ON context.circles FOR INSERT WITH CHECK ((created_by = context.acting_user()));

CREATE POLICY rls_circles_scope_insert ON context.circles AS RESTRICTIVE FOR INSERT WITH CHECK (context.has_scope('context:write'::text));

CREATE POLICY rls_circles_scope_select ON context.circles AS RESTRICTIVE FOR SELECT USING (context.has_scope('context:read'::text));

CREATE POLICY rls_circles_scope_update ON context.circles AS RESTRICTIVE FOR UPDATE USING (context.has_scope('context:write'::text)) WITH CHECK (context.has_scope('context:write'::text));

CREATE POLICY rls_circles_select ON context.circles FOR SELECT USING ((context.my_circle_member_exists(name) OR ((NOT acl_ready) AND (created_by = context.acting_user()))));

CREATE POLICY rls_circles_update ON context.circles FOR UPDATE USING ((context.my_circle_access_any(name) = 3)) WITH CHECK ((context.my_circle_access_any(name) = 3));

CREATE POLICY rls_item_circles_delete ON context.item_circles FOR DELETE USING (((context.my_item_access(item_id) = 3) OR (context.my_circle_access(circle) = 3)));

CREATE POLICY rls_item_circles_insert ON context.item_circles FOR INSERT WITH CHECK (((context.my_item_access(item_id) = 3) AND (context.my_circle_access(circle) >= 2)));

CREATE POLICY rls_item_circles_scope_delete ON context.item_circles AS RESTRICTIVE FOR DELETE USING (context.has_scope('sharing:write'::text));

CREATE POLICY rls_item_circles_scope_insert ON context.item_circles AS RESTRICTIVE FOR INSERT WITH CHECK ((context.has_scope('sharing:write'::text) OR (context.has_scope('context:write'::text) AND (circle = context.item_current_space(item_id)))));

CREATE POLICY rls_item_circles_scope_select ON context.item_circles AS RESTRICTIVE FOR SELECT USING (context.has_scope('context:read'::text));

CREATE POLICY rls_item_circles_scope_update ON context.item_circles AS RESTRICTIVE FOR UPDATE USING (context.has_scope('sharing:write'::text)) WITH CHECK (context.has_scope('sharing:write'::text));

CREATE POLICY rls_item_circles_select ON context.item_circles FOR SELECT USING ((context.my_item_access(item_id) >= 1));

CREATE POLICY rls_item_circles_update ON context.item_circles FOR UPDATE USING ((context.my_item_access(item_id) = 3)) WITH CHECK ((context.my_item_access(item_id) = 3));

CREATE POLICY rls_item_links_delete ON context.item_links FOR DELETE USING (((context.my_item_access(from_id) >= 2) AND (context.my_item_access(to_id) >= 1)));

CREATE POLICY rls_item_links_insert ON context.item_links FOR INSERT WITH CHECK (((context.my_item_access(from_id) >= 2) AND (context.my_item_access(to_id) >= 1)));

CREATE POLICY rls_item_links_scope_delete ON context.item_links AS RESTRICTIVE FOR DELETE USING (context.has_scope('context:write'::text));

CREATE POLICY rls_item_links_scope_insert ON context.item_links AS RESTRICTIVE FOR INSERT WITH CHECK (context.has_scope('context:write'::text));

CREATE POLICY rls_item_links_scope_select ON context.item_links AS RESTRICTIVE FOR SELECT USING (context.has_scope('context:read'::text));

CREATE POLICY rls_item_links_scope_update ON context.item_links AS RESTRICTIVE FOR UPDATE USING (context.has_scope('context:write'::text)) WITH CHECK (context.has_scope('context:write'::text));

CREATE POLICY rls_item_links_select ON context.item_links FOR SELECT USING (((context.my_item_access(from_id) >= 1) AND (context.my_item_access(to_id) >= 1)));

CREATE POLICY rls_item_links_update ON context.item_links FOR UPDATE USING (((context.my_item_access(from_id) >= 2) AND (context.my_item_access(to_id) >= 1))) WITH CHECK (((context.my_item_access(from_id) >= 2) AND (context.my_item_access(to_id) >= 1)));

CREATE POLICY rls_item_members_delete ON context.item_members FOR DELETE USING ((((context.my_item_access(item_id) = 3) AND (role <> 'owner'::text)) OR ((user_id = context.acting_user_id()) AND context.my_is_enabled())));

CREATE POLICY rls_item_members_insert ON context.item_members FOR INSERT WITH CHECK ((context.my_item_access(item_id) = 3));

CREATE POLICY rls_item_members_scope_delete ON context.item_members AS RESTRICTIVE FOR DELETE USING (context.has_scope('sharing:write'::text));

CREATE POLICY rls_item_members_scope_insert ON context.item_members AS RESTRICTIVE FOR INSERT WITH CHECK (context.has_scope('sharing:write'::text));

CREATE POLICY rls_item_members_scope_select ON context.item_members AS RESTRICTIVE FOR SELECT USING (context.has_scope('context:read'::text));

CREATE POLICY rls_item_members_scope_update ON context.item_members AS RESTRICTIVE FOR UPDATE USING (context.has_scope('sharing:write'::text)) WITH CHECK (context.has_scope('sharing:write'::text));

CREATE POLICY rls_item_members_select ON context.item_members FOR SELECT USING ((context.my_item_access(item_id) >= 1));

CREATE POLICY rls_item_members_update ON context.item_members FOR UPDATE USING ((((context.my_item_access(item_id) = 3) AND (role <> 'owner'::text)) OR ((user_id = context.acting_user_id()) AND context.my_is_enabled() AND (role = 'owner'::text) AND (context.my_item_access(item_id) = 3)))) WITH CHECK ((role = ANY (ARRAY['owner'::text, 'write'::text, 'read'::text])));

CREATE POLICY rls_items_insert ON context.items FOR INSERT WITH CHECK (((created_by = context.acting_user()) AND ((space = context.acting_user()) OR (context.my_circle_access(space) >= 2))));

CREATE POLICY rls_items_scope_insert ON context.items AS RESTRICTIVE FOR INSERT WITH CHECK (context.has_scope('context:write'::text));

CREATE POLICY rls_items_scope_select ON context.items AS RESTRICTIVE FOR SELECT USING (context.has_scope('context:read'::text));

CREATE POLICY rls_items_scope_update ON context.items AS RESTRICTIVE FOR UPDATE USING (context.has_scope('context:write'::text)) WITH CHECK (context.has_scope('context:write'::text));

CREATE POLICY rls_items_select ON context.items FOR SELECT USING (((context.my_item_access(id) >= 1) OR ((NOT acl_ready) AND (created_by = context.acting_user()))));

CREATE POLICY rls_items_update ON context.items FOR UPDATE USING ((context.my_item_access(id) >= 2)) WITH CHECK (((context.my_item_access(id) >= 2) AND ((space = context.acting_user()) OR (context.my_circle_access(space) >= 2) OR (space = context.item_current_space(id)))));

CREATE POLICY rls_search_settings_select ON context.search_settings FOR SELECT USING (true);

ALTER TABLE context.search_settings ENABLE ROW LEVEL SECURITY;

ALTER TABLE context.search_vocab ENABLE ROW LEVEL SECURITY;

ALTER TABLE vault.file_pages ENABLE ROW LEVEL SECURITY;

CREATE POLICY file_pages_insert ON vault.file_pages FOR INSERT WITH CHECK ((EXISTS ( SELECT
   FROM (vault.active_files f
     CROSS JOIN LATERAL context.vault_parent_item_meta(f.item_id, true) m(id, space, archived_at, access_level))
  WHERE ((f.id = file_pages.file_id) AND (f.checksum = file_pages.checksum) AND (m.archived_at IS NULL) AND (f.mime_type = 'application/pdf'::text)))));

CREATE POLICY file_pages_read ON vault.file_pages FOR SELECT USING ((EXISTS ( SELECT
   FROM (vault.active_files f
     CROSS JOIN LATERAL context.vault_parent_item_meta(f.item_id, false) m(id, space, archived_at, access_level))
  WHERE ((f.id = file_pages.file_id) AND (f.checksum = file_pages.checksum) AND (m.archived_at IS NULL)))));

ALTER TABLE vault.files ENABLE ROW LEVEL SECURITY;

CREATE POLICY rls_vault_files_insert ON vault.files FOR INSERT WITH CHECK ((context.my_is_enabled() AND has_schema_privilege(CURRENT_USER, 'vault'::text, 'USAGE'::text) AND (context.my_item_access(item_id) >= 2)));

CREATE POLICY rls_vault_files_scope_insert ON vault.files AS RESTRICTIVE FOR INSERT WITH CHECK (context.has_scope('vault:write'::text));

CREATE POLICY rls_vault_files_scope_select ON vault.files AS RESTRICTIVE FOR SELECT USING (context.has_scope('vault:read'::text));

CREATE POLICY rls_vault_files_scope_update ON vault.files AS RESTRICTIVE FOR UPDATE USING (context.has_scope('vault:write'::text)) WITH CHECK (context.has_scope('vault:write'::text));

CREATE POLICY rls_vault_files_select ON vault.files FOR SELECT USING ((context.my_is_enabled() AND has_schema_privilege(CURRENT_USER, 'vault'::text, 'USAGE'::text) AND (context.my_item_access(item_id) >= 1)));

CREATE POLICY rls_vault_files_update ON vault.files FOR UPDATE USING ((context.my_is_enabled() AND has_schema_privilege(CURRENT_USER, 'vault'::text, 'USAGE'::text) AND (context.my_item_access(item_id) >= 2))) WITH CHECK ((context.my_is_enabled() AND has_schema_privilege(CURRENT_USER, 'vault'::text, 'USAGE'::text) AND (context.my_item_access(item_id) >= 2)));

CREATE POLICY rls_vault_secret_versions_scope_select ON vault.secret_versions AS RESTRICTIVE FOR SELECT USING (context.has_scope('vault:read'::text));

CREATE POLICY rls_vault_secret_versions_select ON vault.secret_versions FOR SELECT USING ((context.my_is_enabled() AND has_schema_privilege(CURRENT_USER, 'vault'::text, 'USAGE'::text) AND (context.my_item_access(item_id) >= 1) AND (version >= context.my_secret_from_version(item_id))));

CREATE POLICY rls_vault_secrets_insert ON vault.secrets FOR INSERT WITH CHECK ((context.my_is_enabled() AND has_schema_privilege(CURRENT_USER, 'vault'::text, 'USAGE'::text) AND (context.my_item_access(item_id) >= 2)));

CREATE POLICY rls_vault_secrets_scope_insert ON vault.secrets AS RESTRICTIVE FOR INSERT WITH CHECK (context.has_scope('vault:write'::text));

CREATE POLICY rls_vault_secrets_scope_select ON vault.secrets AS RESTRICTIVE FOR SELECT USING (context.has_scope('vault:read'::text));

CREATE POLICY rls_vault_secrets_scope_update ON vault.secrets AS RESTRICTIVE FOR UPDATE USING (context.has_scope('vault:write'::text)) WITH CHECK (context.has_scope('vault:write'::text));

CREATE POLICY rls_vault_secrets_select ON vault.secrets FOR SELECT USING ((context.my_is_enabled() AND has_schema_privilege(CURRENT_USER, 'vault'::text, 'USAGE'::text) AND (context.my_item_access(item_id) >= 1)));

CREATE POLICY rls_vault_secrets_update ON vault.secrets FOR UPDATE USING ((context.my_is_enabled() AND has_schema_privilege(CURRENT_USER, 'vault'::text, 'USAGE'::text) AND (context.my_item_access(item_id) >= 2))) WITH CHECK ((context.my_is_enabled() AND has_schema_privilege(CURRENT_USER, 'vault'::text, 'USAGE'::text) AND (context.my_item_access(item_id) >= 2)));

ALTER TABLE vault.secret_versions ENABLE ROW LEVEL SECURITY;

ALTER TABLE vault.secrets ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON FUNCTION context._acting_enabled_user_id() FROM PUBLIC;

REVOKE ALL ON FUNCTION context._circle_access_any_for_user(p_circle text, p_user_id uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION context._circle_access_for_user(p_circle text, p_user_id uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION context._item_access_for_user(p_item_id uuid, p_user_id uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION context._item_added_at_for_user(p_item_id uuid, p_user_id uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION context._item_from_version_for_user(p_item_id uuid, p_user_id uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION context._quota_charge(p_user uuid, p_resource text, delta bigint) FROM PUBLIC;

REVOKE ALL ON FUNCTION context._quota_limits(p_user uuid, p_resource text, OUT server_cap bigint, OUT user_cap bigint, OUT period text) FROM PUBLIC;

REVOKE ALL ON FUNCTION context._secret_from_version_for_user(p_item_id uuid, p_user_id uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.acting_role() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.acting_scopes() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.acting_user() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.acting_user_id() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.assert_upload_publishable(p_file_id uuid, p_external_uri text) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.clear_item_embeddings() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.embedding_access(p_space text) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.has_scope(p_required text) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.item_current_space(p_item_id uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.item_has_secret(p_item_id uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.my_circle_access(p_circle text) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.my_circle_access_any(p_circle text) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.my_circle_member_exists(p_circle text) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.my_circle_role(p_circle text) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.my_circles() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.my_is_enabled() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.my_item_access(p_item_id uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.my_item_access_name(p_item_id uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.my_item_added_at(p_item_id uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.my_item_from_version(p_item_id uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.my_search_expansions(p_word text) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.my_secret_from_version(p_item_id uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.reserve_embedding_bytes(p_bytes bigint, p_item uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.resolve_user_id(p_username text) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.revoke_my_sessions() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.role_rank(p_role text) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.search(p_query text, p_space text, p_tags text[], p_include_archived boolean, p_limit integer) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.search_norm(p_text text) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.search_set_languages(p_languages regconfig[]) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.search_vector(p_title text, p_tags text[], p_body text) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.track_storage_quota() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_audit_acl() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_audit_item_links() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_audit_items() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_audit_users() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_audit_vault() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_circle_members_after_delete_detach() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_circle_members_before_write() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_circles_after_insert_owner() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_circles_before_write() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_guard_vault_space_move() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_item_circles_after_delete_space_sync() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_item_circles_after_insert_co_own() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_item_circles_before_write() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_item_links_before_write() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_item_members_before_write() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_items_after_insert_acl() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_items_after_space_change() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_items_before_write() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_items_search_vocab() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_users_after_rename_space_sync() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_users_before_write() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_vault_files_before_write() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.trg_vault_secrets_before_write() FROM PUBLIC;

REVOKE ALL ON FUNCTION context.upload_budget(new_document boolean, edited_item uuid, OUT file_bytes bigint, OUT content_bytes bigint) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.user_exists(p_username text) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.vault_parent_item_meta(p_item_id uuid, p_require_write boolean) FROM PUBLIC;

REVOKE ALL ON FUNCTION context.whoami() FROM PUBLIC;

REVOKE ALL ON FUNCTION mcp.advance_identity_tokens_valid_after(p_issuer text, p_subject text) FROM PUBLIC;

REVOKE ALL ON FUNCTION mcp.check_file_published(p_file_id uuid, p_external_uri text) FROM PUBLIC;

REVOKE ALL ON FUNCTION mcp.link_oidc_identity(p_user_id uuid, p_issuer text, p_subject text, p_email text, p_email_verified boolean) FROM PUBLIC;

REVOKE ALL ON FUNCTION mcp.provision_oidc_user(p_issuer text, p_subject text, p_preferred_username text, p_display_name text, p_email text, p_email_verified boolean, p_starter_circles text[]) FROM PUBLIC;

REVOKE ALL ON FUNCTION mcp.redeem_invite(p_token_hash bytea, p_issuer text, p_subject text, p_email text, p_email_verified boolean) FROM PUBLIC;

REVOKE ALL ON FUNCTION mcp.touch_identity_login(p_issuer text, p_subject text) FROM PUBLIC;

REVOKE ALL ON FUNCTION mcp.unlink_oidc_identity(p_user_id uuid, p_issuer text, p_subject text) FROM PUBLIC;

REVOKE ALL ON FUNCTION vault.clear_file_pages() FROM PUBLIC;

REVOKE ALL ON FUNCTION vault.log_secret_read(p_item_id uuid, p_version integer, p_space text, p_keys text[]) FROM PUBLIC;

INSERT INTO context.search_settings (languages) VALUES ('{english}');
SELECT context.grant_static_roles();

-- SQLx records the version in public within this transaction.
SET LOCAL search_path = public, context;
