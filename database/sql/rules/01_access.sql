-- Who is asking and what they can reach. Every other rule builds on this file.

-- Other logins of the PostgreSQL server have no business here. A temporary type can shadow a
-- built-in one inside a function with owner rights and run its CHECK as the owner. The server
-- creates no temporary objects.
DO $$ BEGIN
  EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO myctx_mcp', current_database());
END $$;

GRANT USAGE ON SCHEMA context, vault TO myctx_user;
GRANT USAGE ON SCHEMA mcp TO myctx_mcp;
GRANT USAGE ON SCHEMA ingest TO myctx_mcp, myctx_user;

CREATE FUNCTION context.acting_user() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT u.username
  FROM context.users u
  WHERE u.id = context.acting_user_id()
    AND u.enabled = TRUE;
$$;
GRANT EXECUTE ON FUNCTION context.acting_user() TO myctx_user;

-- The role of the caller. Inside a function with owner rights, current_user is the owner.
CREATE FUNCTION context.caller_role() RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
  SELECT COALESCE(NULLIF(NULLIF(current_setting('role', true), 'none'), ''), session_user);
$$;

-- Someone who works on the database directly. No request ever has these roles.
CREATE FUNCTION context.is_operator() RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
  SELECT context.caller_role() IN ('postgres', 'context');
$$;
GRANT EXECUTE ON FUNCTION context.caller_role(), context.is_operator() TO myctx_user;

-- Who to record for a change. NULL means the administrator or, if allowed, the server itself.
CREATE FUNCTION context.acting_person(p_allow_server boolean DEFAULT false) RETURNS uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
DECLARE
  v_user_id UUID := context.acting_user_id();
  v_actor   UUID := context._acting_enabled_user_id();
BEGIN
  IF v_actor IS NOT NULL
     OR context.is_operator()
     OR p_allow_server AND context.caller_role() = 'myctx_mcp' AND v_user_id IS NULL THEN
    RETURN v_actor;
  END IF;
  IF v_user_id IS NOT NULL THEN
    RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;
  RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
    USING ERRCODE = '42501';
END;
$$;
GRANT EXECUTE ON FUNCTION context.acting_person(boolean) TO myctx_user;

-- A person's current name, for display only. Empty for the administrator and the server.
CREATE FUNCTION context.person_name(p_id uuid) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT COALESCE((SELECT u.username FROM context.users u WHERE u.id = p_id), '');
$$;
GRANT EXECUTE ON FUNCTION context.person_name(uuid) TO myctx_user;

GRANT EXECUTE ON FUNCTION context.valid_tags(text[]) TO myctx_user;

CREATE FUNCTION context._acting_enabled_user_id() RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT u.id
  FROM context.users u
  WHERE u.id = context.acting_user_id()
    AND u.enabled = TRUE;
$$;

CREATE FUNCTION context._circle_access_any_for_user(p_circle text, p_user_id uuid) RETURNS smallint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT COALESCE((
    SELECT context.role_rank(cm.role)
    FROM context.circle_members cm
    WHERE cm.circle = p_circle AND cm.user_id = p_user_id
  ), 0::SMALLINT);
$$;

CREATE FUNCTION context._circle_access_for_user(p_circle text, p_user_id uuid) RETURNS smallint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT COALESCE((
    SELECT context.role_rank(cm.role)
    FROM context.circle_members cm
    JOIN context.circles c ON c.name = cm.circle AND c.archived_at IS NULL
    WHERE cm.circle = p_circle AND cm.user_id = p_user_id
  ), 0::SMALLINT);
$$;

CREATE FUNCTION context.acting_role() RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, context AS $$
  SELECT context.acting_user();
$$;
GRANT EXECUTE ON FUNCTION context.acting_role() TO myctx_user;

CREATE FUNCTION context.token_scopes() RETURNS text[]
LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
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

CREATE FUNCTION context.acting_user_id() RETURNS uuid
LANGUAGE plpgsql STABLE SET search_path = pg_catalog AS $$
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
GRANT EXECUTE ON FUNCTION context.acting_user_id() TO myctx_user;

CREATE FUNCTION context.has_scope(p_required text) RETURNS boolean
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, context AS $$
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
GRANT EXECUTE ON FUNCTION context.has_scope(text) TO myctx_user;

CREATE FUNCTION context.my_circle_access(p_circle text) RETURNS smallint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT context._circle_access_for_user(p_circle, context._acting_enabled_user_id());
$$;
GRANT EXECUTE ON FUNCTION context.my_circle_access(text) TO myctx_user;

CREATE FUNCTION context.my_circle_access_any(p_circle text) RETURNS smallint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT context._circle_access_any_for_user(p_circle, context._acting_enabled_user_id());
$$;
GRANT EXECUTE ON FUNCTION context.my_circle_access_any(text) TO myctx_user;

CREATE FUNCTION context.my_circle_member_exists(p_circle text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT EXISTS (
    SELECT 1
    FROM context.circle_members cm
    WHERE cm.circle = p_circle
      AND cm.user_id = context._acting_enabled_user_id()
  );
$$;
GRANT EXECUTE ON FUNCTION context.my_circle_member_exists(text) TO myctx_user;

CREATE FUNCTION context.my_is_enabled() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT EXISTS (
    SELECT 1
    FROM context.users u
    WHERE u.id = context.acting_user_id()
      AND u.enabled = TRUE
  );
$$;
GRANT EXECUTE ON FUNCTION context.my_is_enabled() TO myctx_user;

CREATE FUNCTION context.resolve_user_id(p_username text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT u.id
  FROM context.users u
  WHERE u.username = lower(btrim(COALESCE(p_username, '')))
    AND u.enabled = TRUE;
$$;
GRANT EXECUTE ON FUNCTION context.resolve_user_id(text) TO myctx_user;

CREATE FUNCTION context.role_rank(p_role text) RETURNS smallint
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE p_role
    WHEN 'owner' THEN 3::SMALLINT
    WHEN 'write' THEN 2::SMALLINT
    WHEN 'read'  THEN 1::SMALLINT
    ELSE 0::SMALLINT
  END;
$$;
GRANT EXECUTE ON FUNCTION context.role_rank(text) TO myctx_user;

CREATE FUNCTION context.whoami() RETURNS TABLE (
  user_id uuid, username text, allowed_spaces text[], active_scopes text[]
)
LANGUAGE sql STABLE SET search_path = pg_catalog, context AS $$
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
GRANT EXECUTE ON FUNCTION context.whoami() TO myctx_user;

-- Record readers may ask for a field. No OAuth permission releases it.
CREATE FUNCTION context.agent_scope_subset(original text[], limited boolean, files boolean) RETURNS text[]
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
  SELECT ARRAY(
    SELECT DISTINCT s FROM unnest(original) s
    WHERE s <> 'secrets:read'
      AND (files OR s NOT IN ('vault:read','vault:write'))
      AND (NOT limited OR s NOT IN ('sharing:write','sources:read','sources:write'))
    ORDER BY 1
  )
$$;
GRANT EXECUTE ON FUNCTION context.agent_scope_subset(text[], boolean, boolean) TO myctx_user;

-- Re-evaluate the ceiling in PostgreSQL for every transaction, including
-- previously minted file capabilities and resumed multipart uploads.
-- A transaction with scopes must say who acts: an assistant by its ID, the console by
-- console:full, or a server worker by the background label. A lost assistant ID used to mean
-- that no limits apply.
CREATE FUNCTION context.acting_scopes() RETURNS text[]
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  aid text := nullif(current_setting('myctx.agent_id',true),'');
  granted text[] := context.token_scopes();
BEGIN
  IF aid IS NOT NULL THEN
    RETURN coalesce((SELECT context.agent_scope_subset(granted,selected_only,files_enabled)
      FROM vault.agents WHERE user_id = context.acting_user_id() AND agent_id = aid),'{}');
  END IF;
  IF cardinality(granted) > 0 AND NOT 'console:full' = ANY(granted)
     AND current_setting('myctx.caller',true) IS DISTINCT FROM 'background' THEN
    -- A server bug. 42501 would reach the client as a normal refusal.
    RAISE EXCEPTION 'Unidentified caller';
  END IF;
  RETURN granted;
END;
$$;
GRANT EXECUTE ON FUNCTION context.acting_scopes() TO myctx_user;

CREATE FUNCTION context.agent_allows_document(uid uuid, aid text, doc uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT aid IS NULL OR EXISTS (
    SELECT FROM vault.agents g WHERE g.user_id = uid AND g.agent_id = aid AND (
      NOT g.selected_only OR EXISTS (
        SELECT FROM vault.agent_documents a WHERE a.user_id = uid AND a.agent_id = aid AND a.document_id = doc
      ) OR EXISTS (
        SELECT FROM vault.agent_circles a
        JOIN context.document_circles ic ON ic.circle = a.circle AND ic.document_id = doc
        JOIN context.circles c ON c.name = a.circle AND c.archived_at IS NULL
        WHERE a.user_id = uid AND a.agent_id = aid
      )
    )
  )
$$;

CREATE FUNCTION context.agent_allows_circle(target text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT nullif(current_setting('myctx.agent_id',true),'') IS NULL OR EXISTS (
    SELECT FROM vault.agents g WHERE g.user_id = context.acting_user_id()
      AND g.agent_id = current_setting('myctx.agent_id',true)
      AND (NOT g.selected_only OR EXISTS (
        SELECT FROM vault.agent_circles a WHERE a.user_id = g.user_id
          AND a.agent_id = g.agent_id AND a.circle = target))
  )
$$;
GRANT EXECUTE ON FUNCTION context.agent_allows_circle(text) TO myctx_user;

CREATE FUNCTION context._account_document_access(p_document_id uuid, p_user_id uuid) RETURNS smallint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT GREATEST(
    COALESCE((
      SELECT context.role_rank(im.role)
      FROM context.document_members im
      WHERE im.document_id = p_document_id AND im.user_id = p_user_id
    ), 0::SMALLINT),
    COALESCE((
      SELECT MAX(LEAST(context.role_rank(cm.role), context.role_rank(ic.access)))
      FROM context.document_circles ic
      JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
      JOIN context.circle_members cm ON cm.circle = ic.circle AND cm.user_id = p_user_id
      WHERE ic.document_id = p_document_id
    ), 0::SMALLINT)
  )::SMALLINT;
$$;

CREATE FUNCTION context._document_access_for_user(p_document_id uuid, p_user_id uuid) RETURNS smallint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE WHEN context.agent_allows_document(p_user_id,nullif(current_setting('myctx.agent_id',true),''),p_document_id)
    THEN context._account_document_access(p_document_id,p_user_id) ELSE 0::smallint END
$$;

CREATE FUNCTION context._document_added_at_for_user(
  p_document_id uuid, p_user_id uuid
) RETURNS timestamp with time zone
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT MIN(ts) FROM (
    SELECT im.added_at AS ts
    FROM context.document_members im
    WHERE im.document_id = p_document_id AND im.user_id = p_user_id
    UNION ALL
    SELECT GREATEST(ic.added_at, cm.joined_at) AS ts
    FROM context.document_circles ic
    JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
    JOIN context.circle_members cm ON cm.circle = ic.circle AND cm.user_id = p_user_id
    WHERE ic.document_id = p_document_id
  ) grants;
$$;

CREATE FUNCTION context._document_from_version_for_user(p_document_id uuid, p_user_id uuid) RETURNS integer
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT MIN(v) FROM (
    SELECT im.from_version AS v
    FROM context.document_members im
    WHERE im.document_id = p_document_id AND im.user_id = p_user_id
    UNION ALL
    SELECT ic.from_version AS v
    FROM context.document_circles ic
    JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
    JOIN context.circle_members cm ON cm.circle = ic.circle AND cm.user_id = p_user_id
    WHERE ic.document_id = p_document_id
  ) grants;
$$;

CREATE FUNCTION context._secret_from_version_for_user(p_document_id uuid, p_user_id uuid) RETURNS integer
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT MIN(v) FROM (
    SELECT im.from_secret_version AS v
    FROM context.document_members im
    WHERE im.document_id = p_document_id AND im.user_id = p_user_id
    UNION ALL
    SELECT ic.from_secret_version AS v
    FROM context.document_circles ic
    JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
    JOIN context.circle_members cm ON cm.circle = ic.circle AND cm.user_id = p_user_id
    WHERE ic.document_id = p_document_id
  ) grants;
$$;

CREATE FUNCTION context.document_current_space(p_document_id uuid) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT CASE
    WHEN context.has_scope('context:read')
         AND context._document_access_for_user(p_document_id, context._acting_enabled_user_id()) >= 1
      THEN (SELECT i.space FROM context.documents i WHERE i.id = p_document_id)
    ELSE NULL
  END;
$$;
GRANT EXECUTE ON FUNCTION context.document_current_space(uuid) TO myctx_user;

CREATE FUNCTION context.my_document_access_name(p_document_id uuid) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT CASE context._document_access_for_user(p_document_id, context._acting_enabled_user_id())
    WHEN 3 THEN 'owner'
    WHEN 2 THEN 'write'
    WHEN 1 THEN 'read'
    ELSE NULL
  END;
$$;
GRANT EXECUTE ON FUNCTION context.my_document_access_name(uuid) TO myctx_user;

CREATE FUNCTION context.my_document_access(p_document_id uuid) RETURNS smallint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT context._document_access_for_user(p_document_id, context._acting_enabled_user_id());
$$;
GRANT EXECUTE ON FUNCTION context.my_document_access(uuid) TO myctx_user;

CREATE FUNCTION context.my_document_added_at(p_document_id uuid) RETURNS timestamp with time zone
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT context._document_added_at_for_user(p_document_id, context._acting_enabled_user_id());
$$;
GRANT EXECUTE ON FUNCTION context.my_document_added_at(uuid) TO myctx_user;

CREATE FUNCTION context.my_document_from_version(p_document_id uuid) RETURNS integer
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT context._document_from_version_for_user(p_document_id, context._acting_enabled_user_id());
$$;
GRANT EXECUTE ON FUNCTION context.my_document_from_version(uuid) TO myctx_user;

CREATE FUNCTION context.my_secret_from_version(p_document_id uuid) RETURNS integer
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT context._secret_from_version_for_user(p_document_id, context._acting_enabled_user_id());
$$;
GRANT EXECUTE ON FUNCTION context.my_secret_from_version(uuid) TO myctx_user;

CREATE FUNCTION context.vault_parent_document_meta(
  p_document_id uuid, p_require_write boolean DEFAULT false
) RETURNS TABLE (id uuid, space context.space_name, archived_at timestamp with time zone, access_level smallint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
DECLARE
  v_uid     UUID := context._acting_enabled_user_id();
  v_req_sc  TEXT := CASE WHEN COALESCE(p_require_write, FALSE) THEN 'vault:write' ELSE 'vault:read' END;
  v_min_lvl SMALLINT := CASE WHEN COALESCE(p_require_write, FALSE) THEN 2 ELSE 1 END;
  v_lvl     SMALLINT;
BEGIN
  IF p_document_id IS NULL
     OR v_uid IS NULL
     OR NOT context.has_scope(v_req_sc) THEN
    RETURN;
  END IF;

  v_lvl := context._document_access_for_user(p_document_id, v_uid);
  IF v_lvl < v_min_lvl THEN
    RETURN;
  END IF;

  RETURN QUERY
  SELECT i.id, i.space, i.archived_at, v_lvl
  FROM context.documents i
  WHERE i.id = p_document_id;
END;
$$;
GRANT EXECUTE ON FUNCTION context.vault_parent_document_meta(uuid, boolean) TO myctx_user;

CREATE FUNCTION context.search_readable_documents() RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT doc FROM context._search_access()
$$;
GRANT EXECUTE ON FUNCTION context.search_readable_documents() TO myctx_user;

-- The read rule of _document_access_for_user for every document at once, for search and embeddings.
-- Never accept a caller-supplied grant list. Enrollment, archive state and query filters are separate.
CREATE FUNCTION context._search_access() RETURNS TABLE (doc uuid, access_level smallint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH request AS MATERIALIZED (
    SELECT context._acting_enabled_user_id() AS uid,
           nullif(current_setting('myctx.agent_id',true),'') AS aid
    WHERE context.has_scope('context:read')
  ), caller AS MATERIALIZED (
    SELECT r.uid,r.aid,coalesce(g.selected_only,false) AS limited
    FROM request r LEFT JOIN vault.agents g ON g.user_id=r.uid AND g.agent_id=r.aid
    WHERE r.uid IS NOT NULL AND (r.aid IS NULL OR g.agent_id IS NOT NULL)
  ), grants AS NOT MATERIALIZED (
    SELECT m.document_id,context.role_rank(m.role) AS level FROM caller u JOIN context.document_members m ON m.user_id=u.uid
    WHERE context.role_rank(m.role)>=1
    UNION ALL
    SELECT l.document_id,least(context.role_rank(m.role),context.role_rank(l.access))
    FROM caller u JOIN context.circle_members m ON m.user_id=u.uid
    JOIN context.circles c ON c.name=m.circle AND c.archived_at IS NULL
    JOIN context.document_circles l ON l.circle=c.name
    WHERE context.role_rank(m.role)>=1 AND context.role_rank(l.access)>=1
  ), selected AS NOT MATERIALIZED (
    SELECT a.document_id FROM caller u JOIN vault.agent_documents a ON a.user_id=u.uid AND a.agent_id=u.aid
    UNION ALL
    SELECT l.document_id FROM caller u JOIN vault.agent_circles a ON a.user_id=u.uid AND a.agent_id=u.aid
    JOIN context.circles c ON c.name=a.circle AND c.archived_at IS NULL
    JOIN context.document_circles l ON l.circle=c.name
  ), sample AS MATERIALIZED (
    -- A selected circle can contain the entire library. Inspect at most
    -- one extra link to choose a plan. Overlap can only favor the bulk
    -- plan earlier. Neither branch truncates the selection.
    SELECT document_id FROM selected LIMIT 129
  ), strategy AS MATERIALIZED (
    SELECT u.limited AND NOT EXISTS (SELECT FROM sample OFFSET 128) AS narrow
    FROM caller u
  )
  -- Drive both indexed grant lookups from the distinct selected IDs.
  -- A selection only restricts access. All current grants still compete
  -- for the strongest level, including grants from other active circles.
  SELECT s.document_id,max(p.level)
  FROM (SELECT DISTINCT document_id FROM sample) s
  CROSS JOIN LATERAL (
    SELECT g.level FROM grants g WHERE g.document_id=s.document_id OFFSET 0
  ) p
  WHERE (SELECT narrow FROM strategy)
  GROUP BY s.document_id
  UNION ALL
  SELECT p.document_id,max(p.level) FROM grants p CROSS JOIN caller u
  WHERE NOT (SELECT narrow FROM strategy)
    AND (NOT u.limited OR p.document_id IN (SELECT document_id FROM selected))
  GROUP BY p.document_id
$$;

CREATE FUNCTION context.search_document_levels() RETURNS TABLE (doc uuid, access_level smallint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT doc,access_level FROM context._search_access()
$$;
GRANT EXECUTE ON FUNCTION context.search_document_levels() TO myctx_user;

-- The server compares the applied migrations with its own before it starts.
-- The SQL demo applies the files with psql and has no such table.
DO $$
BEGIN
  IF to_regclass('public._sqlx_migrations') IS NOT NULL THEN
    GRANT SELECT (version, checksum, success) ON public._sqlx_migrations TO myctx_mcp;
  END IF;
END;
$$;
