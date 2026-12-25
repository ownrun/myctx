-- Each person can choose that new agents start without access to any document.
ALTER TABLE context.users ADD COLUMN limit_new_agents boolean NOT NULL DEFAULT false;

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
  INSERT INTO vault.agents(user_id,agent_id,issuer,subject,client_id,default_name,fallback_name,selected_only)
    SELECT uid,aid,client->>'issuer',client->>'subject',cid,label,cid <> 'external-as' AND hint IS NULL,u.limit_new_agents
    FROM context.users u WHERE u.id = uid;
  RETURN aid;
END;
$$;

CREATE FUNCTION vault.new_agents_limited() RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
  SELECT limit_new_agents FROM context.users
  WHERE id = context._acting_enabled_user_id() AND context.has_scope('console:full')
$$;

CREATE FUNCTION vault.limit_new_agents(limited boolean) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE uid uuid := context._acting_enabled_user_id();
BEGIN
  IF uid IS NULL OR NOT context.has_scope('console:full') OR limited IS NULL THEN RETURN false; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text,507));
  UPDATE context.users SET limit_new_agents = limited WHERE id = uid AND limit_new_agents <> limited;
  IF FOUND THEN
    INSERT INTO mcp.auth_audit_log(occurred_at,user_id,action,actor,details)
      VALUES(clock_timestamp(),uid,'agent.default','console',jsonb_build_object('selected_only',limited));
  END IF;
  RETURN true;
END;
$$;

-- An empty selection is the starting point while the setting is on, so it does not keep an unused
-- agent. If the agent connects again, it starts limited again.
CREATE OR REPLACE FUNCTION vault.forget_agent(aid text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE uid uuid := context._acting_enabled_user_id();
BEGIN
  IF uid IS NULL OR NOT context.has_scope('console:full') THEN RETURN false; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text,507));
  IF EXISTS (SELECT FROM vault.agents g WHERE user_id = uid AND agent_id = aid
      AND ((selected_only AND NOT (vault.new_agents_limited()
          AND NOT EXISTS (SELECT FROM vault.agent_documents d WHERE d.user_id = uid AND d.agent_id = aid)
          AND NOT EXISTS (SELECT FROM vault.agent_circles c WHERE c.user_id = uid AND c.agent_id = aid)))
        OR NOT files_enabled OR EXISTS (SELECT FROM vault.agent_scopes s
        WHERE s.user_id = uid AND s.agent_id = aid AND expires_at > now()))) THEN RETURN false; END IF;
  RETURN vault.forget_inactive_agent(aid);
END;
$$;

-- Show a document's owner who read its secrets. Reads through an agent are in the reader's own log,
-- which the owner cannot open. The name that the reader gave the agent stays private.
CREATE INDEX idx_mcp_auth_audit_log_secret_reads
    ON mcp.auth_audit_log ((coalesce(details->>'document_id', details->>'item_id')), occurred_at DESC) WHERE action = 'secret.read';

CREATE FUNCTION vault.secret_reads(p_document uuid, p_console text)
    RETURNS TABLE(read_at timestamptz, person text, target text, is_file boolean, agent text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
  WITH me AS (
    SELECT context._document_added_at_for_user(p_document,uid) AS since
    FROM (SELECT context._acting_enabled_user_id() AS uid) u
    WHERE context.has_scope('console:full') AND context._document_access_for_user(p_document,uid) = 3
  )
  SELECT * FROM (
    -- This log keeps the name from the time of the read. Someone else may use that name now.
    (SELECT l.changed_at, coalesce((
         SELECT u.username FROM context.audit_log h JOIN context.users u ON u.id = (h.new_data->>'user_id')::uuid
         WHERE h.document_id IS NULL AND h.table_name = 'context.users' AND h.new_data->>'username' = l.changed_by
           AND h.changed_at <= l.changed_at ORDER BY h.changed_at DESC LIMIT 1), l.changed_by), array_to_string(l.changed_fields,', '), false, NULL::text
     FROM me JOIN context.audit_log l ON l.changed_at >= me.since
     WHERE l.document_id = p_document AND l.table_name = 'vault.secrets' AND l.action = 'READ'
       AND l.actor_app = p_console
     ORDER BY l.changed_at DESC LIMIT 50)
    UNION ALL
    (SELECT e.occurred_at, u.username, coalesce(e.details->>'key',f.filename,'Removed file'),
       e.details->>'file_id' IS NOT NULL, coalesce(g.default_name, CASE WHEN e.details->>'agent_id' IS NULL THEN 'Unidentified app' ELSE 'Removed agent' END)
     FROM me JOIN mcp.auth_audit_log e ON e.occurred_at >= me.since
     JOIN context.users u ON u.id = e.user_id
     LEFT JOIN vault.agents g ON g.user_id = e.user_id AND g.agent_id = e.details->>'agent_id'
     LEFT JOIN vault.files f ON f.id = (e.details->>'file_id')::uuid AND f.document_id = p_document
     WHERE e.action = 'secret.read' AND coalesce(e.details->>'document_id', e.details->>'item_id') = p_document::text
       AND NOT EXISTS (SELECT FROM mcp.approval_audit_corrections c WHERE c.event_id = e.id)
     ORDER BY e.occurred_at DESC LIMIT 50)
  ) reads(read_at,person,target,is_file,agent) ORDER BY read_at DESC LIMIT 50
$$;

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_secret_visibility;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM context.grant_roles_before_secret_visibility();
    IF to_regrole('myctx_vault') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION vault.new_agents_limited(), vault.limit_new_agents(boolean),
          vault.secret_reads(uuid, text) TO myctx_vault;
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles(), vault.new_agents_limited(),
  vault.limit_new_agents(boolean), vault.secret_reads(uuid, text) FROM PUBLIC;
SELECT context.grant_static_roles();
