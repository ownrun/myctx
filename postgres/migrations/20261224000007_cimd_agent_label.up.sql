-- Use normalized hostnames as fallback labels for CIMD URL client IDs.
CREATE OR REPLACE FUNCTION vault.agent_label(uid uuid, aid text, cid text, hint text) RETURNS text
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  base text;
  host text;
  label text;
  n integer := 1;
BEGIN
  IF hint IS NULL AND cid ~* '^https?://' THEN
    host := nullif(regexp_replace(lower(split_part(split_part(
      regexp_replace(cid, '^https?://', '', 'i'), '/', 1), ':', 1)), '^www\.', ''), '');
    base := CASE WHEN host IS NOT NULL AND length(host) <= 64
      THEN host ELSE 'Registered app' END;
  ELSE
    base := CASE lower(hint)
      WHEN 'pi' THEN 'Pi'
      WHEN 'codex-mcp-client' THEN 'Codex'
      ELSE coalesce(hint, CASE WHEN cid LIKE 'dyn$%' OR length(cid) > 64
        THEN 'Registered app' ELSE cid END)
    END;
  END IF;
  label := base;
  WHILE EXISTS (SELECT FROM vault.agents WHERE user_id = uid AND agent_id <> aid
                AND (lower(default_name) = lower(label) OR lower(custom_name) = lower(label))) LOOP
    n := n + 1;
    label := left(base, 79 - length(n::text)) || ' ' || n;
  END LOOP;
  RETURN label;
END;
$$;

-- Recompute existing raw URL defaults one row at a time so deduplication
-- stays collision-free across the per-user unique default_name index.
DO $$
DECLARE
  g record;
BEGIN
  FOR g IN
    SELECT user_id, agent_id, coalesce(client_id, default_name) AS source_cid
    FROM vault.agents
    WHERE custom_name IS NULL
      AND default_name ~* '^https?://'
    ORDER BY user_id, agent_id
  LOOP
    UPDATE vault.agents
    SET default_name = vault.agent_label(g.user_id, g.agent_id, g.source_cid, NULL),
        fallback_name = true
    WHERE user_id = g.user_id AND agent_id = g.agent_id;
  END LOOP;
END;
$$;
