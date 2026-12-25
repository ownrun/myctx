DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_secret_visibility() RENAME TO grant_static_roles;
DROP FUNCTION vault.secret_reads(uuid, text);
DROP INDEX mcp.idx_mcp_auth_audit_log_secret_reads;
CREATE OR REPLACE FUNCTION vault.forget_agent(aid text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE uid uuid := context._acting_enabled_user_id();
BEGIN
  IF uid IS NULL OR NOT context.has_scope('console:full') THEN RETURN false; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text,507));
  IF EXISTS (SELECT FROM vault.agents g WHERE user_id = uid AND agent_id = aid
      AND (selected_only OR NOT files_enabled OR EXISTS (SELECT FROM vault.agent_scopes s
        WHERE s.user_id = uid AND s.agent_id = aid AND expires_at > now()))) THEN RETURN false; END IF;
  RETURN vault.forget_inactive_agent(aid);
END;
$$;

DROP FUNCTION vault.limit_new_agents(boolean);
DROP FUNCTION vault.new_agents_limited();

CREATE OR REPLACE FUNCTION vault.ensure_agent(uid uuid, client jsonb, hint text) RETURNS text
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
  aid text := vault.secret_agent_id(uid, client);
  cid text := client->>'client_id';
  label text;
BEGIN
  IF EXISTS (SELECT FROM vault.agents WHERE user_id = uid AND agent_id = aid) THEN
    RETURN aid;
  END IF;
  IF cid <> 'external-as' THEN
    UPDATE vault.agents SET agent_id = aid, issuer = client->>'issuer',
      subject = client->>'subject', client_id = cid
      WHERE user_id = uid AND agent_id = vault.legacy_agent_id(uid,client) AND issuer IS NULL;
    IF FOUND THEN RETURN aid; END IF;
    IF hint IS NULL THEN
      SELECT reported_name INTO hint FROM vault.agent_hints WHERE user_id = uid AND agent_id = aid
        AND seen_at > now() - interval '1 day'
        ORDER BY (binding = client->>'binding') DESC,seen_at DESC LIMIT 1;
    END IF;
    label := vault.agent_label(uid,aid,cid,hint);
  END IF;
  INSERT INTO vault.agents(user_id,agent_id,issuer,subject,client_id,default_name,fallback_name)
    VALUES(uid,aid,client->>'issuer',client->>'subject',cid,label,cid <> 'external-as' AND hint IS NULL);
  RETURN aid;
END;
$$;

ALTER TABLE context.users DROP COLUMN limit_new_agents;
