-- Who is asking and what they can reach. Every other rule builds on this file.

-- Other logins of the PostgreSQL server have no business here. A temporary type can shadow a
-- built-in one inside a function with owner rights and run its CHECK as the owner. The server
-- creates no temporary objects.
DO $$ BEGIN
  EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO myctx_runtime', current_database());
END $$;

GRANT USAGE ON SCHEMA context TO myctx_request;
GRANT USAGE ON SCHEMA mcp TO myctx_runtime;
GRANT USAGE ON SCHEMA ingest TO myctx_runtime, myctx_request;

CREATE FUNCTION context.acting_user() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT u.username
  FROM context.users u
  WHERE u.id = context.acting_user_id()
    AND u.enabled = TRUE;
$$;
GRANT EXECUTE ON FUNCTION context.acting_user() TO myctx_request;

-- The role of the caller. Inside a function with owner rights, current_user is the owner.
CREATE FUNCTION context.caller_role() RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
  SELECT COALESCE(NULLIF(NULLIF(current_setting('role', true), 'none'), ''), session_user);
$$;

-- Someone who works on the database directly. No request ever has these roles.
CREATE FUNCTION context.is_operator() RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
  SELECT context.caller_role() IN ('postgres', 'myctx_owner');
$$;
GRANT EXECUTE ON FUNCTION context.caller_role(), context.is_operator() TO myctx_request;

-- Who to record for a change. NULL means the administrator or, if allowed, the server itself.
CREATE FUNCTION context.acting_person(p_allow_server boolean DEFAULT false) RETURNS uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
DECLARE
  v_user_id UUID := context.acting_user_id();
  v_actor   UUID := context._acting_enabled_user_id();
BEGIN
  IF v_actor IS NOT NULL
     OR context.is_operator()
     OR p_allow_server AND context.caller_role() = 'myctx_runtime' AND v_user_id IS NULL THEN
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
GRANT EXECUTE ON FUNCTION context.acting_person(boolean) TO myctx_request;

-- A person's current name, for display only. Empty for the administrator and the server.
CREATE FUNCTION context.person_name(p_id uuid) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT COALESCE((SELECT u.username FROM context.users u WHERE u.id = p_id), '');
$$;
GRANT EXECUTE ON FUNCTION context.person_name(uuid) TO myctx_request;

-- A person for others to read, such as Dad (dad). Everyone chooses their display name, so the username is always there.
CREATE FUNCTION context.person_label(p_username text, p_display_name text) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE WHEN lower(p_display_name) IN ('', p_username) THEN p_username
    ELSE p_display_name || ' (' || p_username || ')' END
$$;
GRANT EXECUTE ON FUNCTION context.person_label(text, text) TO myctx_request;

GRANT EXECUTE ON FUNCTION context.valid_tags(text[]) TO myctx_request;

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
GRANT EXECUTE ON FUNCTION context.acting_user_id() TO myctx_request;

CREATE FUNCTION context.has_scope(p_required text) RETURNS boolean
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, context AS $$
DECLARE
  v_scopes TEXT[];
BEGIN
  IF p_required IS NULL
     OR p_required NOT IN (
       'context:read', 'context:write', 'sharing:write',
       'vault:read', 'vault:write',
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
    WHEN 'context:read' THEN
      'context:read' = ANY(v_scopes)
    WHEN 'vault:read' THEN
      'vault:read' = ANY(v_scopes)
    WHEN 'console:full' THEN
      FALSE
    ELSE FALSE
  END;
END;
$$;
GRANT EXECUTE ON FUNCTION context.has_scope(text) TO myctx_request;

CREATE FUNCTION context.my_circle_access(p_circle text) RETURNS smallint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT context._circle_access_for_user(p_circle, context._acting_enabled_user_id());
$$;
GRANT EXECUTE ON FUNCTION context.my_circle_access(text) TO myctx_request;

CREATE FUNCTION context.my_circle_access_any(p_circle text) RETURNS smallint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT context._circle_access_any_for_user(p_circle, context._acting_enabled_user_id());
$$;
GRANT EXECUTE ON FUNCTION context.my_circle_access_any(text) TO myctx_request;

CREATE FUNCTION context.my_circle_member_exists(p_circle text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT EXISTS (
    SELECT 1
    FROM context.circle_members cm
    WHERE cm.circle = p_circle
      AND cm.user_id = context._acting_enabled_user_id()
  );
$$;
GRANT EXECUTE ON FUNCTION context.my_circle_member_exists(text) TO myctx_request;

CREATE FUNCTION context.my_is_enabled() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT EXISTS (
    SELECT 1
    FROM context.users u
    WHERE u.id = context.acting_user_id()
      AND u.enabled = TRUE
  );
$$;
GRANT EXECUTE ON FUNCTION context.my_is_enabled() TO myctx_request;

CREATE FUNCTION context.resolve_user_id(p_username text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT u.id
  FROM context.users u
  WHERE u.username = lower(btrim(COALESCE(p_username, '')))
    AND u.enabled = TRUE;
$$;
GRANT EXECUTE ON FUNCTION context.resolve_user_id(text) TO myctx_request;

CREATE FUNCTION context.role_rank(p_role text) RETURNS smallint
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE p_role
    WHEN 'owner' THEN 3::SMALLINT
    WHEN 'write' THEN 2::SMALLINT
    WHEN 'read'  THEN 1::SMALLINT
    ELSE 0::SMALLINT
  END;
$$;
GRANT EXECUTE ON FUNCTION context.role_rank(text) TO myctx_request;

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
GRANT EXECUTE ON FUNCTION context.whoami() TO myctx_request;

-- What a limited assistant cannot do, whatever its sign-in allows. The levels are not here: an approval
-- to edit must still find the right to write. The other three are old names that give nothing.
CREATE FUNCTION context.agent_scope_subset(original text[], limited boolean) RETURNS text[]
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
  SELECT ARRAY(
    SELECT DISTINCT s FROM unnest(original) s
    WHERE s NOT IN ('secrets:read','sources:read','sources:write') AND (NOT limited OR s <> 'sharing:write')
    ORDER BY 1
  )
$$;
GRANT EXECUTE ON FUNCTION context.agent_scope_subset(text[], boolean) TO myctx_request;

-- Re-evaluate the ceiling in PostgreSQL for every transaction, including
-- older upload and download links, and resumed multipart uploads.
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
    RETURN coalesce((SELECT context.agent_scope_subset(granted,selected_only)
      FROM context.agents WHERE user_id = context.acting_user_id() AND agent_id = aid),'{}');
  END IF;
  IF cardinality(granted) > 0 AND NOT 'console:full' = ANY(granted)
     AND current_setting('myctx.caller',true) IS DISTINCT FROM 'background' THEN
    -- A server bug. 42501 would reach the client as a normal refusal.
    RAISE EXCEPTION 'Unidentified caller';
  END IF;
  RETURN granted;
END;
$$;
GRANT EXECUTE ON FUNCTION context.acting_scopes() TO myctx_request;

-- acting_scopes gives no rights to a caller that is neither this, the console nor the server.
CREATE FUNCTION context.is_assistant() RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT nullif(current_setting('myctx.agent_id',true),'') IS NOT NULL
$$;

-- The person in the console, or the server that works for them with all rights. Never an assistant,
-- whatever its token says.
CREATE FUNCTION context.is_console() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT NOT context.is_assistant() AND context.has_scope('console:full') AND context.my_is_enabled()
$$;

-- What the person lets the assistant do with ordinary records without asking: 1 find, 2 read, 3 edit, and 0 for an
-- unknown one. The person themselves has no such limit, and neither has a worker of the server with fewer rights.
CREATE FUNCTION context.agent_level() RETURNS smallint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE WHEN context.is_assistant() THEN coalesce((
    SELECT array_position('{find,read,edit}', g.level::text) FROM context.agents g
    WHERE g.user_id = context.acting_user_id() AND g.agent_id = current_setting('myctx.agent_id',true)
  ), 0) ELSE 3 END::smallint
$$;

-- What the caller may do with ordinary records of a kind without asking: 0 nothing, 1 find, 2 read, 3 edit.
-- The sign-in and the person's setting for the assistant must both allow it. A sensitive record is
-- not ordinary: an assistant can only find it.
CREATE FUNCTION context.my_level(p_kind text) RETURNS smallint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE WHEN NOT context.my_is_enabled() THEN 0 WHEN context.is_console() THEN 3 ELSE least(
    CASE p_kind
      WHEN 'document' THEN CASE
        WHEN context.has_scope('context:write') THEN 3 WHEN context.has_scope('context:read') THEN 2 ELSE 0 END
      WHEN 'file' THEN CASE
        WHEN context.has_scope('vault:write') THEN 3 WHEN context.has_scope('vault:read') THEN 2
        WHEN context.has_scope('context:read') THEN 1 ELSE 0 END
      ELSE 0
    END,
    context.agent_level()
  ) END::smallint
$$;

-- Whether the caller may know about the connected accounts of the person: the person and the sync of the server always.
-- An assistant not if it is limited to a selection. Apps that cannot be identified share one entry, so nobody knows
-- which one would read the mail or the logins. The level does not matter.
CREATE FUNCTION context.may_see_accounts() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT context.has_scope('context:read') AND (NOT context.is_assistant() OR EXISTS (
    SELECT FROM context.agents g
    WHERE g.user_id = context.acting_user_id() AND g.agent_id = current_setting('myctx.agent_id',true)
      AND NOT g.selected_only AND g.client_id IS DISTINCT FROM 'external-as'))
$$;

-- The setting of an assistant for a connected account: its own one, or else the one of the account.
CREATE FUNCTION context._account_access(uid uuid, aid text, account uuid) RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce((SELECT o.access FROM context.agent_accounts o
    WHERE o.user_id = uid AND o.agent_id = aid AND o.connected_account_id = c.id), c.assistant_access)
  FROM ingest.connected_accounts c WHERE c.id = account AND c.owner_user_id = uid
$$;

-- The same for the calling assistant. NULL if there is no such account, or if it may not know about it.
CREATE FUNCTION context.my_account_access(account uuid) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT context._account_access(context.acting_user_id(), current_setting('myctx.agent_id',true), account)
  WHERE context.is_assistant() AND context.may_see_accounts()
$$;

-- Whether the caller may use a connected account of the person. Background work never uses a password manager, nor a
-- new kind before somebody decides about it.
CREATE FUNCTION context.may_use_account(account uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE WHEN context.is_assistant() THEN coalesce(context.my_account_access(account) = 'allow', false)
    ELSE context.may_see_accounts() AND EXISTS (
      SELECT FROM ingest.connected_accounts c WHERE c.id = account AND c.owner_user_id = context.acting_user_id()
        AND (context.is_console() OR c.kind IN ('imap', 'paperless'))) END
$$;

-- The connected account in the key of an import, such as email:<account>:<hash>.
CREATE FUNCTION context._account_of_key(key text) RETURNS uuid
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT substring(key FROM '^(?:email|thread|paperless):([0-9a-f]{32}):')::uuid
$$;
GRANT EXECUTE ON FUNCTION context.is_assistant(),
context.is_console(),
context.may_see_accounts(),
context.my_account_access(uuid),
context.may_use_account(uuid),
context.agent_level(),
context.my_level(text) TO myctx_request;

CREATE FUNCTION context.agent_allows_record(uid uuid, aid text, doc uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT aid IS NULL OR EXISTS (
    SELECT FROM context.agents g WHERE g.user_id = uid AND g.agent_id = aid AND (
      NOT g.selected_only OR EXISTS (
        SELECT FROM context.agent_records a WHERE a.user_id = uid AND a.agent_id = aid AND a.record_id = doc
      ) OR EXISTS (
        SELECT FROM context.agent_circles a
        JOIN context.record_circles ic ON ic.circle = a.circle AND ic.record_id = doc
        JOIN context.circles c ON c.name = a.circle AND c.archived_at IS NULL
        WHERE a.user_id = uid AND a.agent_id = aid
      )
    )
  )
$$;

CREATE FUNCTION context.agent_allows_circle(target text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT nullif(current_setting('myctx.agent_id',true),'') IS NULL OR EXISTS (
    SELECT FROM context.agents g WHERE g.user_id = context.acting_user_id()
      AND g.agent_id = current_setting('myctx.agent_id',true)
      AND (NOT g.selected_only OR EXISTS (
        SELECT FROM context.agent_circles a WHERE a.user_id = g.user_id
          AND a.agent_id = g.agent_id AND a.circle = target))
  )
$$;
GRANT EXECUTE ON FUNCTION context.agent_allows_circle(text) TO myctx_request;

-- The role of a person, directly or by a circle: 0 none, 1 read, 2 write, 3 owner. It counts neither the limits of
-- an assistant nor the trash, so no rule for reading can use it alone.
CREATE FUNCTION context._account_record_access(p_record_id uuid, p_user_id uuid) RETURNS smallint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT GREATEST(
    COALESCE((
      SELECT context.role_rank(im.role)
      FROM context.record_members im
      WHERE im.record_id = p_record_id AND im.user_id = p_user_id
    ), 0::SMALLINT),
    COALESCE((
      SELECT MAX(LEAST(context.role_rank(cm.role), context.role_rank(ic.access)))
      FROM context.record_circles ic
      JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
      JOIN context.circle_members cm ON cm.circle = ic.circle AND cm.user_id = p_user_id
      WHERE ic.record_id = p_record_id
    ), 0::SMALLINT)
  )::SMALLINT;
$$;

-- The same for the caller, with the limits of the assistant. Nobody reaches a record in the trash this way.
CREATE FUNCTION context._record_access_for_user(p_record_id uuid, p_user_id uuid) RETURNS smallint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce((
    SELECT context._account_record_access(r.id, p_user_id)
    FROM context.records r
    WHERE r.id = p_record_id AND r.deleted_at IS NULL
      AND context.agent_allows_record(p_user_id, nullif(current_setting('myctx.agent_id',true),''), r.id)
  ), 0)::smallint
$$;

CREATE FUNCTION context._record_added_at_for_user(
  p_record_id uuid, p_user_id uuid
) RETURNS timestamp with time zone
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT MIN(ts) FROM (
    SELECT im.added_at AS ts
    FROM context.record_members im
    WHERE im.record_id = p_record_id AND im.user_id = p_user_id
    UNION ALL
    SELECT GREATEST(ic.added_at, cm.joined_at) AS ts
    FROM context.record_circles ic
    JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
    JOIN context.circle_members cm ON cm.circle = ic.circle AND cm.user_id = p_user_id
    WHERE ic.record_id = p_record_id
  ) grants;
$$;

CREATE FUNCTION context.record_current_space(p_record_id uuid) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT CASE
    WHEN context.my_record_access(p_record_id) >= 1
      THEN (SELECT i.space FROM context.records i WHERE i.id = p_record_id)
    ELSE NULL
  END;
$$;
GRANT EXECUTE ON FUNCTION context.record_current_space(uuid) TO myctx_request;

CREATE FUNCTION context.my_record_access_name(p_record_id uuid) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT CASE context.my_record_access(p_record_id)
    WHEN 3 THEN 'owner'
    WHEN 2 THEN 'write'
    WHEN 1 THEN 'read'
    ELSE NULL
  END;
$$;
GRANT EXECUTE ON FUNCTION context.my_record_access_name(uuid) TO myctx_request;

-- The layer Find for one record: 0 if the caller cannot find it, or the role as above.
CREATE FUNCTION context.my_record_access(p_record_id uuid) RETURNS smallint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT coalesce((
    SELECT CASE WHEN context.my_level(r.kind) >= 1
      THEN context._record_access_for_user(r.id, context._acting_enabled_user_id()) ELSE 0 END
    FROM context.records r WHERE r.id = p_record_id
  ), 0)::smallint;
$$;
GRANT EXECUTE ON FUNCTION context.my_record_access(uuid) TO myctx_request;

CREATE FUNCTION context.my_record_added_at(p_record_id uuid) RETURNS timestamp with time zone
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT context._record_added_at_for_user(p_record_id, context._acting_enabled_user_id());
$$;
GRANT EXECUTE ON FUNCTION context.my_record_added_at(uuid) TO myctx_request;

-- The layer Read for one record: its text, versions, pages and contents without asking.
CREATE FUNCTION context.may_read(p_record_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT context.my_record_access(p_record_id) >= 1 AND EXISTS (
    SELECT FROM context.records r
    WHERE r.id = p_record_id AND context.my_level(r.kind) >= 2 AND NOT (r.sensitive AND context.is_assistant()))
$$;

-- Whether the caller may change the record without asking. An approval does not count here, because it never
-- allows to archive, move or share.
CREATE FUNCTION context.may_change(p_record_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT context.my_record_access(p_record_id) >= 2 AND EXISTS (
    SELECT FROM context.records r
    WHERE r.id = p_record_id AND context.my_level(r.kind) >= 3 AND NOT (r.sensitive AND context.is_assistant()))
$$;

-- Whether the caller may archive a record or restore it, also a sensitive one. That changes only the lists, not who can
-- open it.
CREATE FUNCTION context.may_archive(p_record_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT context.my_record_access(p_record_id) = 3 AND EXISTS (
    SELECT FROM context.records r WHERE r.id = p_record_id AND context.my_level(r.kind) >= 3)
$$;

-- Whether the caller may change who can see the record, so far as the scopes and the level of the assistant go. The
-- rules for sharing and moving also ask for the role, and stop an assistant where the person has to decide.
CREATE FUNCTION context.may_share(p_record_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT context.has_scope('sharing:write') AND context.my_record_access(p_record_id) >= 1 AND EXISTS (
    SELECT FROM context.records r WHERE r.id = p_record_id AND context.my_level(r.kind) >= 3)
$$;

-- What the person approved for this assistant and record: 'read', 'edit' or NULL. An app that cannot be
-- identified needs the token that asked, and never has an approval without an end.
CREATE FUNCTION context.my_grant(p_record_id uuid) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT g.level
  FROM context.record_grants g JOIN context.agents a USING (user_id, agent_id) JOIN context.records r ON r.id = g.record_id
  WHERE g.record_id = p_record_id AND g.user_id = context._acting_enabled_user_id()
    AND g.agent_id = nullif(current_setting('myctx.agent_id',true),'')
    AND g.level IS NOT NULL AND (g.ends_at IS NULL OR g.ends_at > clock_timestamp())
    AND (a.client_id <> 'external-as' OR g.ends_at IS NOT NULL
      AND g.binding = nullif(current_setting('myctx.secret_client',true),'')::jsonb ->> 'binding')
    AND context.my_record_access(r.id) >= 1
    AND context.has_scope(CASE r.kind WHEN 'file' THEN 'vault:read' ELSE 'context:read' END)
  ORDER BY g.level = 'edit' DESC LIMIT 1
$$;

-- Whether the caller may change the text, contents, title, tags, dates and prefix, also with an approval.
CREATE FUNCTION context.may_edit(p_record_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT context.may_change(p_record_id)
    OR context.my_record_access(p_record_id) >= 2 AND coalesce(context.my_grant(p_record_id) = 'edit', false)
      AND context.has_scope((SELECT CASE r.kind WHEN 'file' THEN 'vault:write' ELSE 'context:write' END
        FROM context.records r WHERE r.id = p_record_id))
$$;

-- Only owners in the console reach the trash, and nobody after the last day. Every other rule hides these
-- records, so only the functions of the trash ask this.
CREATE FUNCTION context.may_see_trash(p_record_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT context.is_console() AND EXISTS (
    SELECT FROM context.records r WHERE r.id = p_record_id AND r.purge_at > clock_timestamp()
      AND context._account_record_access(r.id, context._acting_enabled_user_id()) = 3)
$$;
GRANT EXECUTE ON FUNCTION context.may_read(uuid),
context.may_archive(uuid),
context.may_change(uuid),
context.may_share(uuid),
context.my_grant(uuid),
context.may_edit(uuid), context.may_see_trash(uuid) TO myctx_request;

-- Both layers for every record at once, for lists and search: the same answers as my_record_access and
-- may_read. Never accept a caller-supplied grant list. Archive state and filters are separate.
CREATE FUNCTION context.my_records() RETURNS TABLE (record_id uuid, access_level smallint, can_read boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH request AS MATERIALIZED (
    SELECT context._acting_enabled_user_id() AS uid, nullif(current_setting('myctx.agent_id',true),'') AS aid,
           context.is_assistant() AS assistant, context.my_level('document') AS documents, context.my_level('file') AS files
  ), caller AS MATERIALIZED (
    SELECT r.*,coalesce(g.selected_only,false) AS limited
    FROM request r LEFT JOIN context.agents g ON g.user_id=r.uid AND g.agent_id=r.aid
    WHERE r.uid IS NOT NULL AND (r.aid IS NULL OR g.agent_id IS NOT NULL) AND greatest(r.documents,r.files)>=1
  ), grants AS NOT MATERIALIZED (
    SELECT m.record_id,context.role_rank(m.role) AS level
    FROM caller u JOIN context.record_members m ON m.user_id=u.uid
    UNION ALL
    SELECT l.record_id,least(context.role_rank(m.role),context.role_rank(l.access))
    FROM caller u JOIN context.circle_members m ON m.user_id=u.uid
    JOIN context.circles c ON c.name=m.circle AND c.archived_at IS NULL
    JOIN context.record_circles l ON l.circle=c.name
  ), selected AS NOT MATERIALIZED (
    SELECT a.record_id FROM caller u JOIN context.agent_records a ON a.user_id=u.uid AND a.agent_id=u.aid
    UNION ALL
    SELECT l.record_id FROM caller u JOIN context.agent_circles a ON a.user_id=u.uid AND a.agent_id=u.aid
    JOIN context.circles c ON c.name=a.circle AND c.archived_at IS NULL
    JOIN context.record_circles l ON l.circle=c.name
  ), sample AS MATERIALIZED (
    -- A selected circle can contain the entire library. Inspect at most
    -- one extra link to choose a plan. Overlap can only favor the bulk
    -- plan earlier. Neither branch truncates the selection.
    SELECT record_id FROM selected LIMIT 129
  ), strategy AS MATERIALIZED (
    SELECT u.limited AND NOT EXISTS (SELECT FROM sample OFFSET 128) AS narrow
    FROM caller u
  ), best AS MATERIALIZED (
    -- Without statistics, the plan would otherwise find the grants again for each record.
    -- Drive both indexed grant lookups from the distinct selected IDs.
    -- A selection only restricts access. All current grants still compete
    -- for the strongest level, including grants from other active circles.
    SELECT s.record_id,max(p.level) AS level
    FROM (SELECT DISTINCT record_id FROM sample) s
    CROSS JOIN LATERAL (
      SELECT g.level FROM grants g WHERE g.record_id=s.record_id OFFSET 0
    ) p
    WHERE (SELECT narrow FROM strategy)
    GROUP BY s.record_id
    UNION ALL
    SELECT p.record_id,max(p.level) FROM grants p CROSS JOIN caller u
    WHERE NOT (SELECT narrow FROM strategy)
      AND (NOT u.limited OR p.record_id IN (SELECT record_id FROM selected))
    GROUP BY p.record_id
  )
  SELECT r.id,b.level::smallint,
    CASE r.kind WHEN 'document' THEN u.documents ELSE u.files END>=2 AND NOT (r.sensitive AND u.assistant)
  FROM best b JOIN context.records r ON r.id=b.record_id CROSS JOIN caller u
  WHERE b.level>=1 AND r.deleted_at IS NULL AND CASE r.kind WHEN 'document' THEN u.documents ELSE u.files END>=1
$$;
GRANT EXECUTE ON FUNCTION context.my_records() TO myctx_request;

-- The versions that can have pages and that the caller may read, for lists and search.
CREATE FUNCTION context.my_current_versions() RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT v.id
  FROM context.my_records() m
  JOIN context.record_versions v ON v.record_id = m.record_id AND v.replaced_at IS NULL
  WHERE m.can_read
$$;
GRANT EXECUTE ON FUNCTION context.my_current_versions() TO myctx_request;

-- The app that the log and the versions name.
CREATE FUNCTION context.acting_app() RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce(nullif(btrim(current_setting('myctx.actor', true)), ''), nullif(btrim(current_setting('application_name', true)), ''))
$$;

-- The server compares the applied migrations with its own before it starts.
-- The SQL demo applies the files with psql and has no such table.
DO $$
BEGIN
  IF to_regclass('public._sqlx_migrations') IS NOT NULL THEN
    GRANT SELECT (version, checksum, success) ON public._sqlx_migrations TO myctx_runtime;
  END IF;
END;
$$;
