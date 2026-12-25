CREATE OR REPLACE FUNCTION vault.agent_label(uid uuid, aid text, cid text, hint text) RETURNS text
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  base text;
  label text;
  n integer := 1;
BEGIN
  base := CASE lower(hint)
    WHEN 'pi' THEN 'Pi'
    WHEN 'codex-mcp-client' THEN 'Codex'
    ELSE coalesce(hint, CASE WHEN cid LIKE 'dyn$%' OR length(cid) > 64
      THEN 'Registered app' ELSE cid END)
  END;
  label := base;
  WHILE EXISTS (SELECT FROM vault.agents WHERE user_id = uid AND agent_id <> aid
                AND (lower(default_name) = lower(label) OR lower(custom_name) = lower(label))) LOOP
    n := n + 1;
    label := left(base, 79 - length(n::text)) || ' ' || n;
  END LOOP;
  RETURN label;
END;
$$;
