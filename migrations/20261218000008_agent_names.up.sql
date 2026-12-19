-- Names are private Console preferences. They never participate in a grant.
-- The ID is also used in existing Console links. Unknown clients are token-local.
CREATE FUNCTION vault.secret_agent_id(uid uuid, client jsonb) RETURNS text
LANGUAGE sql STABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
  SELECT encode(sha256(convert_to(jsonb_build_array(uid, client->>'issuer',
    client->>'client_id', CASE WHEN client->>'client_id' = 'external-as'
    THEN client->>'binding' END)::text,'UTF8')),'hex')
$$;

CREATE TABLE vault.agent_names (
  user_id uuid NOT NULL REFERENCES context.users(id) ON DELETE CASCADE,
  agent_id text NOT NULL,
  default_name text NOT NULL,
  custom_name text CHECK (char_length(custom_name) BETWEEN 1 AND 80
                          AND custom_name = btrim(custom_name) AND custom_name !~ '[[:cntrl:]]'),
  PRIMARY KEY (user_id, agent_id)
);
CREATE UNIQUE INDEX agent_names_default ON vault.agent_names (user_id, lower(default_name));
CREATE UNIQUE INDEX agent_names_custom ON vault.agent_names (user_id, lower(custom_name));
ALTER TABLE vault.agent_names ENABLE ROW LEVEL SECURITY;
CREATE POLICY manage_own ON vault.agent_names
  USING (context.has_scope('console:full') AND context.my_is_enabled() AND user_id = context.acting_user_id());

-- Allocate once, under the existing per-user approval lock. A new registration
-- cannot inherit another registration's name after its last grant disappears.
CREATE FUNCTION vault.ensure_agent_name(a vault.secret_approvals) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  aid text := vault.secret_agent_id(a.user_id, a.client);
  base text;
  label text;
  n integer := 1;
BEGIN
  IF a.client->>'client_id' = 'external-as' OR EXISTS (
    SELECT FROM vault.agent_names WHERE user_id = a.user_id AND agent_id = aid
  ) THEN RETURN; END IF;

  base := CASE lower(a.reported_name)
    WHEN 'pi' THEN 'Pi'
    WHEN 'codex-mcp-client' THEN 'Codex'
    ELSE coalesce(a.reported_name, CASE
      WHEN a.client->>'client_id' LIKE 'dyn$%' OR length(a.client->>'client_id') > 64 THEN 'Registered app'
      ELSE a.client->>'client_id' END)
  END;
  label := base;
  WHILE EXISTS (SELECT FROM vault.agent_names WHERE user_id = a.user_id
                AND (lower(default_name) = lower(label) OR lower(custom_name) = lower(label))) LOOP
    n := n + 1;
    label := left(base, 79 - length(n::text)) || ' ' || n;
  END LOOP;
  INSERT INTO vault.agent_names(user_id,agent_id,default_name) VALUES(a.user_id,aid,label);
END;
$$;

CREATE FUNCTION vault.name_requesting_agent() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM vault.ensure_agent_name(NEW);
  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION vault.secret_agent_id(uuid,jsonb), vault.ensure_agent_name(vault.secret_approvals),
  vault.name_requesting_agent() FROM PUBLIC;
CREATE TRIGGER name_requesting_agent AFTER INSERT ON vault.secret_approvals
  FOR EACH ROW EXECUTE FUNCTION vault.name_requesting_agent();

DO $$
DECLARE a vault.secret_approvals;
BEGIN
  FOR a IN SELECT * FROM vault.secret_approvals
    WHERE expires_at IS NULL OR expires_at > now() ORDER BY created_at, id
  LOOP
    PERFORM vault.ensure_agent_name(a);
  END LOOP;
  IF to_regrole('myctx_vault') IS NOT NULL THEN
    GRANT SELECT, UPDATE (custom_name) ON vault.agent_names TO myctx_vault;
    GRANT EXECUTE ON FUNCTION vault.secret_agent_id(uuid,jsonb) TO myctx_vault;
  END IF;
END;
$$;
