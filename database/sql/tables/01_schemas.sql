-- The schemas, and the functions that columns call. Changing one of these needs a migration.

-- acting_user() names a table that comes later.
SET LOCAL check_function_bodies = off;

CREATE SCHEMA context;
CREATE SCHEMA vault;
CREATE SCHEMA mcp;
CREATE SCHEMA ingest;

CREATE FUNCTION context.acting_user() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT u.username
  FROM context.users u
  WHERE u.id = context.acting_user_id()
    AND u.enabled = TRUE;
$$;
REVOKE ALL ON FUNCTION context.acting_user() FROM public;

-- Only the same bearer may supply a request's reported-name snapshot.
-- A refreshed token may reuse the account's display label, never its nonce.
CREATE FUNCTION vault.request_reported_name() RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce(nullif(current_setting('myctx.reported_name',true),''),
    (SELECT h.reported_name FROM vault.agent_hints h,
      (SELECT nullif(current_setting('myctx.secret_client',true),'')::jsonb AS client) c
     WHERE h.user_id = context.acting_user_id() AND h.agent_id = vault.secret_agent_id(h.user_id,c.client)
       AND h.binding = c.client->>'binding' AND h.seen_at > now() - interval '1 day'))
$$;
REVOKE ALL ON FUNCTION vault.request_reported_name() FROM public;

CREATE FUNCTION context.valid_tags(p_tags text[]) RETURNS boolean
LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog AS $$
  SELECT p_tags IS NOT NULL
    AND coalesce(array_ndims(p_tags), 1) = 1
    AND cardinality(p_tags) <= 50
    AND NOT EXISTS (
      SELECT 1
      FROM unnest(p_tags) AS t
      WHERE t IS NULL
        OR t = ''
        OR t <> btrim(t)
        OR t <> lower(t)
        OR char_length(t) > 64
        OR t ~ '[[:cntrl:]]'
    );
$$;
REVOKE ALL ON FUNCTION context.valid_tags(text[]) FROM public;
