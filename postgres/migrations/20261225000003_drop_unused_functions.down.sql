ALTER FUNCTION vault.request_secret_key(uuid,text,uuid) SECURITY DEFINER;

CREATE FUNCTION context.my_circle_role(p_circle text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT cm.role
  FROM context.circle_members cm
  JOIN context.circles c ON c.name = cm.circle AND c.archived_at IS NULL
  WHERE cm.circle = p_circle
    AND cm.user_id = context._acting_enabled_user_id();
$$;

CREATE FUNCTION context.user_exists(p_username text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT EXISTS (
    SELECT 1
    FROM context.users u
    WHERE u.username = lower(btrim(COALESCE(p_username, '')))
      AND u.enabled = TRUE
  );
$$;
REVOKE ALL ON FUNCTION context.my_circle_role(text), context.user_exists(text) FROM PUBLIC;

DO $$
DECLARE
  src text := pg_get_functiondef('context.grant_roles_before_page_words()'::regprocedure);
  users constant text := E'\n            context.resolve_user_id(TEXT),';
  roles constant text := E'\n            context.my_circle_member_exists(TEXT),';
BEGIN
  IF strpos(src,users) = 0 OR strpos(src,roles) = 0 THEN RAISE EXCEPTION 'the static grants have changed'; END IF;
  EXECUTE replace(replace(src,users,E'\n            context.user_exists(TEXT),' || users),
    roles,E'\n            context.my_circle_role(TEXT),' || roles);
  -- The roles do not exist yet when the schema is restored without them.
  IF to_regrole('myctx_user') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION context.my_circle_role(text), context.user_exists(text) TO myctx_user;
  END IF;
END;
$$;
