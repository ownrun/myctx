-- How assistants are recognized and limited.

CREATE FUNCTION context.legacy_agent_id(uid uuid, client jsonb) RETURNS text
LANGUAGE sql STABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
  SELECT encode(sha256(convert_to(jsonb_build_array(uid, client->>'issuer',
    client->>'client_id', CASE WHEN client->>'client_id' = 'external-as'
    THEN client->>'binding' END)::text,'UTF8')),'hex')
$$;

-- Names are private Console preferences. They never participate in a grant.
-- The ID is also used in existing Console links. Unknown clients are token-local.
CREATE FUNCTION context.secret_agent_id(uid uuid, client jsonb) RETURNS text
LANGUAGE sql STABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
  SELECT encode(sha256(convert_to(jsonb_build_array(uid, client->>'issuer', client->>'subject',
    client->>'client_id', CASE WHEN client->>'client_id' = 'external-as'
    THEN client->>'binding' END)::text,'UTF8')),'hex')
$$;
GRANT EXECUTE ON FUNCTION context.secret_agent_id(uuid, jsonb) TO myctx_user;

-- The caller holds the per-user approval lock. Only verified identity fields
-- participate in lookup. The reported MCP name is a display hint.
CREATE FUNCTION context.ensure_agent(uid uuid, client jsonb, hint text) RETURNS text
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  aid text := context.secret_agent_id(uid, client);
  cid text := client->>'client_id';
  label text;
BEGIN
  IF EXISTS (SELECT FROM context.agents WHERE user_id = uid AND agent_id = aid) THEN
    RETURN aid;
  END IF;
  IF cid <> 'external-as' THEN
    UPDATE context.agents SET agent_id = aid, issuer = client->>'issuer',
      subject = client->>'subject', client_id = cid
      WHERE user_id = uid AND agent_id = context.legacy_agent_id(uid,client) AND issuer IS NULL;
    IF FOUND THEN RETURN aid; END IF;
    IF hint IS NULL THEN
      SELECT reported_name INTO hint FROM context.agent_hints WHERE user_id = uid AND agent_id = aid
        AND seen_at > now() - interval '1 day'
        ORDER BY (binding = client->>'binding') DESC,seen_at DESC LIMIT 1;
    END IF;
    label := context.agent_label(uid,aid,cid,hint);
  END IF;
  INSERT INTO context.agents(user_id,agent_id,issuer,subject,client_id,default_name,fallback_name,selected_only)
    SELECT uid,aid,client->>'issuer',client->>'subject',cid,label,cid <> 'external-as' AND hint IS NULL,u.limit_new_agents
    FROM context.users u WHERE u.id = uid;
  RETURN aid;
END;
$$;

CREATE FUNCTION context.forget_inactive_agent(aid text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE uid uuid := context._acting_enabled_user_id();
BEGIN
  IF uid IS NULL OR NOT context.has_scope('console:full') THEN RETURN false; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text, 507));
  DELETE FROM context.record_grants WHERE user_id = uid AND agent_id = aid
    AND CASE WHEN level IS NULL THEN answer_until ELSE ends_at END <= clock_timestamp();
  DELETE FROM context.agents g WHERE g.user_id = uid AND g.agent_id = aid
    AND NOT EXISTS (SELECT FROM context.record_grants WHERE user_id = uid AND agent_id = aid);
  RETURN FOUND;
END;
$$;

-- Use normalized hostnames as fallback labels for CIMD URL client IDs.
CREATE FUNCTION context.agent_label(uid uuid, aid text, cid text, hint text) RETURNS text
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
    base := CASE WHEN host IS NOT NULL AND length(host) <= 64 AND host !~ '[^!-~]'
      THEN host ELSE 'Registered app' END;
  ELSE
    base := CASE lower(hint)
      WHEN 'pi' THEN 'Pi'
      WHEN 'codex-mcp-client' THEN 'Codex'
      ELSE coalesce(hint, CASE WHEN cid LIKE 'dyn$%' OR length(cid) > 64 OR cid ~ '[^!-~]'
        THEN 'Registered app' ELSE cid END)
    END;
  END IF;
  label := base;
  WHILE EXISTS (SELECT FROM context.agents WHERE user_id = uid AND agent_id <> aid
                AND (lower(default_name) = lower(label) OR lower(custom_name) = lower(label))) LOOP
    n := n + 1;
    label := left(base, 79 - length(n::text)) || ' ' || n;
  END LOOP;
  RETURN label;
END;
$$;

CREATE FUNCTION context.remember_agent_name(hint text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  client jsonb := nullif(current_setting('myctx.secret_client',true),'')::jsonb;
  aid text := context.secret_agent_id(uid,client);
BEGIN
  IF uid IS NULL OR NOT (context.has_scope('context:read') OR context.has_scope('vault:read')) OR aid IS NULL
     OR coalesce(client->>'issuer','') = '' OR coalesce(client->>'subject','') = ''
     OR coalesce(client->>'client_id','') = '' OR coalesce(client->>'binding','') = ''
     OR hint IS NULL OR octet_length(hint) NOT BETWEEN 1 AND 80 OR hint ~ '[[:cntrl:]]'
     THEN RETURN; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text,507));
  INSERT INTO context.agent_hints(user_id,agent_id,binding,reported_name)
    VALUES(uid,aid,client->>'binding',hint)
    ON CONFLICT (user_id,agent_id,binding) DO UPDATE SET seen_at = clock_timestamp();
  DELETE FROM context.agent_hints h WHERE h.user_id = uid AND
    (h.seen_at < clock_timestamp() - interval '1 day' OR h.ctid IN (
       SELECT ctid FROM context.agent_hints WHERE user_id = uid ORDER BY seen_at DESC OFFSET 512));
  UPDATE context.agents SET default_name = context.agent_label(uid,aid,client_id,hint), fallback_name = false
    WHERE user_id = uid AND agent_id = aid AND fallback_name;
END;
$$;
GRANT EXECUTE ON FUNCTION context.remember_agent_name(text) TO myctx_user;

-- An unidentifiable client gets the shared restriction for its sign-in.
-- Its one-read approvals still use the exact bearer, never this group ID.
CREATE FUNCTION context.observe_agent(
  client jsonb, valid_until bigint
) RETURNS TABLE (id text, effective text[])
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  aid text := context.secret_agent_id(uid,client);
  original text[] := context.token_scopes();
  expiry timestamptz := to_timestamp(valid_until);
BEGIN
  IF uid IS NULL OR aid IS NULL OR 'console:full' = ANY(original)
     OR coalesce(client->>'issuer','') = '' OR coalesce(client->>'subject','') = ''
     OR coalesce(client->>'client_id','') = '' OR client ? 'binding' OR expiry IS NULL THEN
    RAISE EXCEPTION 'Missing agent identity' USING ERRCODE = '42501';
  END IF;
  IF NOT EXISTS (SELECT FROM context.agents WHERE user_id = uid AND agent_id = aid) THEN
    PERFORM pg_advisory_xact_lock(hashtextextended(uid::text,507));
    PERFORM context.ensure_agent(uid,client,NULL);
  END IF;
  UPDATE context.agents SET last_seen = now()
    WHERE user_id = uid AND agent_id = aid AND (last_seen IS NULL OR last_seen < now() - interval '1 minute');
  IF NOT EXISTS (SELECT FROM context.agent_scopes WHERE user_id = uid AND agent_id = aid
                 AND scopes = original AND expires_at >= expiry) THEN
    DELETE FROM context.agent_scopes WHERE user_id = uid AND expires_at < now();
    INSERT INTO context.agent_scopes VALUES(uid,aid,original,expiry)
      ON CONFLICT (user_id,agent_id,scopes) DO UPDATE
      SET expires_at = greatest(context.agent_scopes.expires_at,excluded.expires_at);
  END IF;
  RETURN QUERY SELECT aid, context.agent_scope_subset(original,g.selected_only)
    FROM context.agents g WHERE g.user_id = uid AND g.agent_id = aid;
END;
$$;
GRANT EXECUTE ON FUNCTION context.observe_agent(jsonb, bigint) TO myctx_user;

CREATE FUNCTION context.name_agent(hint text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE uid uuid := context._acting_enabled_user_id();
  aid text := nullif(current_setting('myctx.agent_id',true),'');
BEGIN
  IF uid IS NULL OR aid IS NULL OR hint IS NULL OR octet_length(hint) NOT BETWEEN 1 AND 80
     OR hint ~ '[[:cntrl:]]' THEN RETURN; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text,507));
  UPDATE context.agents SET default_name = context.agent_label(uid,aid,client_id,hint), fallback_name = false
    WHERE user_id = uid AND agent_id = aid AND fallback_name;
END;
$$;
GRANT EXECUTE ON FUNCTION context.name_agent(text) TO myctx_user;

-- Circle removal may end an agent's last path while the person keeps
-- direct access. Never revive that agent's old grant by relinking later.
CREATE FUNCTION context.agent_lost_record(uid uuid, aid text, doc uuid) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT context._account_record_access(doc,uid) < 1 OR EXISTS (
    SELECT FROM context.agents a
    JOIN context.agents g ON g.user_id = a.user_id
      AND g.agent_id = context.secret_agent_id(uid,jsonb_build_object(
        'issuer',a.issuer,'subject',a.subject,'client_id',a.client_id))
    WHERE a.user_id = uid AND a.agent_id = aid AND g.selected_only
      AND NOT context.agent_allows_record(uid,g.agent_id,doc)
  )
$$;

CREATE FUNCTION context.agent_includes(aid text, doc uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT context.has_scope('console:full') AND aid IS NOT NULL
    AND context.agent_allows_record(context._acting_enabled_user_id(),aid,doc)
$$;
GRANT EXECUTE ON FUNCTION context.agent_includes(text, uuid) TO myctx_user;

-- p_documents and p_files are what the assistant may do with ordinary records without asking: find, read or edit.
CREATE FUNCTION context.set_agent_access(
  aid text, revision bigint, limited boolean, p_documents text, p_files text, p_records uuid[], groups text[]
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE uid uuid := context._acting_enabled_user_id();
BEGIN
  IF uid IS NULL OR NOT context.has_scope('console:full') OR limited IS NULL OR p_documents IS NULL OR p_files IS NULL
     OR p_records IS NULL OR groups IS NULL OR (NOT limited AND cardinality(p_records)+cardinality(groups)>0)
     THEN RETURN false; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text,507));
  IF EXISTS (SELECT FROM unnest(p_records) d WHERE context._account_record_access(d,uid) < 1)
     OR EXISTS (SELECT FROM unnest(groups) c WHERE context._circle_access_for_user(c,uid) < 1)
     THEN RETURN false; END IF;
  UPDATE context.agents SET selected_only = limited, documents_level = p_documents, files_level = p_files,
      access_revision = access_revision+1
    WHERE user_id = uid AND agent_id = aid AND access_revision = revision AND last_seen IS NOT NULL;
  IF NOT FOUND THEN RETURN false; END IF;
  DELETE FROM context.agent_records WHERE user_id = uid AND agent_id = aid;
  DELETE FROM context.agent_circles WHERE user_id = uid AND agent_id = aid;
  INSERT INTO context.agent_records SELECT DISTINCT uid,aid,d FROM unnest(p_records) d;
  INSERT INTO context.agent_circles SELECT DISTINCT uid,aid,c FROM unnest(groups) c;
  -- A later expansion must not resurrect a grant removed by this change.
  PERFORM context.end_grants(ARRAY(
    SELECT p.id FROM context.record_grants p JOIN context.agents g USING (user_id,agent_id)
    WHERE p.user_id = uid
      AND (g.agent_id = aid OR (g.client_id = 'external-as' AND aid = context.secret_agent_id(uid,
        jsonb_build_object('issuer',g.issuer,'subject',g.subject,'client_id',g.client_id))))
      AND NOT context.agent_allows_record(uid,aid,p.record_id)));
  INSERT INTO mcp.auth_audit_log(occurred_at,user_id,action,actor,details)
    VALUES(clock_timestamp(),uid,'agent.access','console',jsonb_build_object(
      'agent_id',aid,'selected_only',limited,'documents_level',p_documents,'files_level',p_files,'records',p_records,'circles',groups));
  RETURN true;
END;
$$;
GRANT EXECUTE ON FUNCTION context.set_agent_access(text, bigint, boolean, text, text, uuid[], text[]) TO myctx_user;

-- A label reset must never remove a restriction or detach a live token.
-- An empty selection is the starting point while the setting is on, so it does not keep an unused
-- agent. If the agent connects again, it starts limited again.
CREATE FUNCTION context.forget_agent(aid text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE uid uuid := context._acting_enabled_user_id();
BEGIN
  IF uid IS NULL OR NOT context.has_scope('console:full') THEN RETURN false; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text,507));
  IF EXISTS (SELECT FROM context.agents g WHERE user_id = uid AND agent_id = aid
      AND ((selected_only AND NOT (context.new_agents_limited()
          AND NOT EXISTS (SELECT FROM context.agent_records d WHERE d.user_id = uid AND d.agent_id = aid)
          AND NOT EXISTS (SELECT FROM context.agent_circles c WHERE c.user_id = uid AND c.agent_id = aid)))
        OR documents_level <> 'edit' OR files_level <> 'edit' OR EXISTS (SELECT FROM context.agent_scopes s
        WHERE s.user_id = uid AND s.agent_id = aid AND expires_at > now()))) THEN RETURN false; END IF;
  RETURN context.forget_inactive_agent(aid);
END;
$$;
GRANT EXECUTE ON FUNCTION context.forget_agent(text) TO myctx_user;

CREATE FUNCTION context.new_agents_limited() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT limit_new_agents FROM context.users
  WHERE id = context._acting_enabled_user_id() AND context.has_scope('console:full')
$$;
GRANT EXECUTE ON FUNCTION context.new_agents_limited() TO myctx_user;

CREATE FUNCTION context.limit_new_agents(limited boolean) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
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
GRANT EXECUTE ON FUNCTION context.limit_new_agents(boolean) TO myctx_user;

-- context.agents
GRANT SELECT ON context.agents TO myctx_user;
GRANT UPDATE (custom_name) ON context.agents TO myctx_user;
CREATE POLICY manage_own ON context.agents
USING (context.has_scope('console:full') AND context.my_is_enabled() AND user_id = context.acting_user_id());

-- context.agent_hints has row security and no policy, so only its owner can use it.

-- context.agent_scopes
GRANT SELECT ON context.agent_scopes TO myctx_user;
CREATE POLICY console_read ON context.agent_scopes FOR SELECT
USING (context.has_scope('console:full') AND user_id = context.acting_user_id() AND context.my_is_enabled());

-- context.agent_records
GRANT SELECT ON context.agent_records TO myctx_user;
CREATE POLICY console_read ON context.agent_records FOR SELECT
USING (context.has_scope('console:full') AND user_id = context.acting_user_id() AND context.my_is_enabled());

-- context.agent_circles
GRANT SELECT ON context.agent_circles TO myctx_user;
CREATE POLICY console_read ON context.agent_circles FOR SELECT
USING (context.has_scope('console:full') AND user_id = context.acting_user_id() AND context.my_is_enabled());

CREATE FUNCTION context.forget_agent_hints() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  DELETE FROM context.agent_hints WHERE user_id = OLD.user_id AND agent_id = OLD.agent_id;
  RETURN NULL;
END;
$$;
CREATE TRIGGER forget_agent_hints AFTER DELETE ON context.agents
FOR EACH ROW EXECUTE FUNCTION context.forget_agent_hints();
