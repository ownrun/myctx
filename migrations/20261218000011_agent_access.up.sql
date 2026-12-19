-- Access limits belong to a sign-in and OAuth registration. Display names,
-- token refreshes and individual secret decisions never change the limits.
ALTER TABLE vault.agents
  ADD COLUMN last_seen timestamptz,
  ADD COLUMN selected_only boolean NOT NULL DEFAULT false,
  ADD COLUMN files_enabled boolean NOT NULL DEFAULT true,
  ADD COLUMN access_revision bigint NOT NULL DEFAULT 0;
ALTER TABLE mcp.blob_uploads ADD COLUMN agent_id text;

CREATE TABLE vault.agent_items (
  user_id uuid NOT NULL, agent_id text NOT NULL,
  item_id uuid NOT NULL REFERENCES context.items(id) ON DELETE CASCADE,
  PRIMARY KEY(user_id,agent_id,item_id),
  FOREIGN KEY(user_id,agent_id) REFERENCES vault.agents ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE TABLE vault.agent_circles (
  user_id uuid NOT NULL, agent_id text NOT NULL, circle text NOT NULL,
  PRIMARY KEY(user_id,agent_id,circle),
  FOREIGN KEY(user_id,agent_id) REFERENCES vault.agents ON DELETE CASCADE ON UPDATE CASCADE,
  FOREIGN KEY(circle,user_id) REFERENCES context.circle_members(circle,user_id) ON DELETE CASCADE
);
-- Observations are for the Console only. Never combine permissions from
-- different bearers to authorize a request. Do not store tokens or nonces.
CREATE TABLE vault.agent_scopes (
  user_id uuid NOT NULL, agent_id text NOT NULL, scopes text[] NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY(user_id,agent_id,scopes),
  FOREIGN KEY(user_id,agent_id) REFERENCES vault.agents ON DELETE CASCADE ON UPDATE CASCADE
);
ALTER TABLE vault.agent_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE vault.agent_circles ENABLE ROW LEVEL SECURITY;
ALTER TABLE vault.agent_scopes ENABLE ROW LEVEL SECURITY;
CREATE POLICY console_read ON vault.agent_items FOR SELECT USING
  (context.has_scope('console:full') AND user_id = context.acting_user_id() AND context.my_is_enabled());
CREATE POLICY console_read ON vault.agent_circles FOR SELECT USING
  (context.has_scope('console:full') AND user_id = context.acting_user_id() AND context.my_is_enabled());
CREATE POLICY console_read ON vault.agent_scopes FOR SELECT USING
  (context.has_scope('console:full') AND user_id = context.acting_user_id() AND context.my_is_enabled());

CREATE FUNCTION context.agent_scope_subset(original text[], limited boolean, files boolean)
RETURNS text[] LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
  SELECT ARRAY(
    SELECT DISTINCT CASE WHEN NOT files AND s = 'vault:read' THEN 'secrets:read' ELSE s END
    FROM unnest(original) s
    WHERE (files OR s <> 'vault:write')
      AND (NOT limited OR s NOT IN ('sharing:write','sources:read','sources:write'))
    ORDER BY 1
  )
$$;

-- An unidentifiable client gets the shared restriction for its sign-in.
-- Its one-read approvals still use the exact bearer, never this group ID.
CREATE FUNCTION context.observe_agent(client jsonb, valid_until bigint)
RETURNS TABLE(id text, effective text[]) LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  aid text := vault.secret_agent_id(uid,client);
  original text[] := context.acting_scopes();
  expiry timestamptz := to_timestamp(valid_until);
BEGIN
  IF uid IS NULL OR aid IS NULL OR 'console:full' = ANY(original)
     OR coalesce(client->>'issuer','') = '' OR coalesce(client->>'subject','') = ''
     OR coalesce(client->>'client_id','') = '' OR client ? 'binding' OR expiry IS NULL THEN
    RAISE EXCEPTION 'Missing agent identity' USING ERRCODE = '42501';
  END IF;
  IF NOT EXISTS (SELECT FROM vault.agents WHERE user_id = uid AND agent_id = aid) THEN
    PERFORM pg_advisory_xact_lock(hashtextextended(uid::text,507));
    PERFORM vault.ensure_agent(uid,client,NULL);
  END IF;
  UPDATE vault.agents SET last_seen = now()
    WHERE user_id = uid AND agent_id = aid AND (last_seen IS NULL OR last_seen < now() - interval '1 minute');
  IF NOT EXISTS (SELECT FROM vault.agent_scopes WHERE user_id = uid AND agent_id = aid
                 AND scopes = original AND expires_at >= expiry) THEN
    DELETE FROM vault.agent_scopes WHERE user_id = uid AND expires_at < now();
    INSERT INTO vault.agent_scopes VALUES(uid,aid,original,expiry)
      ON CONFLICT (user_id,agent_id,scopes) DO UPDATE
      SET expires_at = greatest(vault.agent_scopes.expires_at,excluded.expires_at);
  END IF;
  RETURN QUERY SELECT aid, context.agent_scope_subset(original,g.selected_only,g.files_enabled)
    FROM vault.agents g WHERE g.user_id = uid AND g.agent_id = aid;
END;
$$;

CREATE FUNCTION context.name_agent(hint text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE uid uuid := context._acting_enabled_user_id();
  aid text := nullif(current_setting('myctx.agent_id',true),'');
BEGIN
  IF uid IS NULL OR aid IS NULL OR hint IS NULL OR octet_length(hint) NOT BETWEEN 1 AND 80
     OR hint ~ '[[:cntrl:]]' THEN RETURN; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text,507));
  UPDATE vault.agents SET default_name = vault.agent_label(uid,aid,client_id,hint), fallback_name = false
    WHERE user_id = uid AND agent_id = aid AND fallback_name;
END;
$$;

-- Re-evaluate the ceiling in PostgreSQL for every transaction, including
-- previously minted file capabilities and resumed multipart uploads.
ALTER FUNCTION context.acting_scopes() RENAME TO token_scopes;
CREATE FUNCTION context.acting_scopes() RETURNS text[] LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE aid text := nullif(current_setting('myctx.agent_id',true),'');
BEGIN
  IF aid IS NULL THEN RETURN context.token_scopes(); END IF;
  RETURN coalesce((SELECT context.agent_scope_subset(context.token_scopes(),selected_only,files_enabled)
    FROM vault.agents WHERE user_id = context.acting_user_id() AND agent_id = aid),'{}');
END;
$$;

CREATE FUNCTION context.agent_allows_item(uid uuid, aid text, doc uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT aid IS NULL OR EXISTS (
    SELECT FROM vault.agents g WHERE g.user_id = uid AND g.agent_id = aid AND (
      NOT g.selected_only OR EXISTS (
        SELECT FROM vault.agent_items a WHERE a.user_id = uid AND a.agent_id = aid AND a.item_id = doc
      ) OR EXISTS (
        SELECT FROM vault.agent_circles a
        JOIN context.item_circles ic ON ic.circle = a.circle AND ic.item_id = doc
        JOIN context.circles c ON c.name = a.circle AND c.archived_at IS NULL
        WHERE a.user_id = uid AND a.agent_id = aid
      )
    )
  )
$$;
ALTER FUNCTION context._item_access_for_user(uuid,uuid) RENAME TO _account_item_access;
CREATE FUNCTION context._item_access_for_user(p_item_id uuid, p_user_id uuid) RETURNS smallint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE WHEN context.agent_allows_item(p_user_id,nullif(current_setting('myctx.agent_id',true),''),p_item_id)
    THEN context._account_item_access(p_item_id,p_user_id) ELSE 0::smallint END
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
CREATE POLICY agent_circles ON context.circles AS RESTRICTIVE USING (context.agent_allows_circle(name));
CREATE POLICY agent_members ON context.circle_members AS RESTRICTIVE USING (context.agent_allows_circle(circle));
CREATE POLICY agent_links ON context.item_circles AS RESTRICTIVE USING (context.agent_allows_circle(circle));
CREATE POLICY agent_create ON context.items AS RESTRICTIVE FOR INSERT WITH CHECK (context.agent_allows_circle(NULL));

-- Circle removal may end an agent's last path while the person keeps
-- direct access. Never revive that agent's old grant by relinking later.
CREATE FUNCTION vault.agent_lost_item(uid uuid, aid text, doc uuid) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT context._account_item_access(doc,uid) < 1 OR EXISTS (
    SELECT FROM vault.agents a
    JOIN vault.agents g ON g.user_id = a.user_id
      AND g.agent_id = vault.secret_agent_id(uid,jsonb_build_object(
        'issuer',a.issuer,'subject',a.subject,'client_id',a.client_id))
    WHERE a.user_id = uid AND a.agent_id = aid AND g.selected_only
      AND NOT context.agent_allows_item(uid,g.agent_id,doc)
  )
$$;
REVOKE ALL ON FUNCTION vault.agent_lost_item(uuid,text,uuid) FROM PUBLIC;

-- Extend the existing gates in both directions without copying the approval
-- state machine. Refuse to migrate if the expected gate has changed.
DO $$
DECLARE src text; gate regprocedure;
BEGIN
  src := pg_get_functiondef('vault.retire_secret_access()'::regprocedure);
  IF strpos(src,'context._item_access_for_user(r.item_id,r.user_id) < 1') = 0 THEN
    RAISE EXCEPTION 'Unknown approval retirement gate';
  END IF;
  EXECUTE replace(src,'context._item_access_for_user(r.item_id,r.user_id) < 1',
    'vault.agent_lost_item(r.user_id,r.agent_id,r.item_id)');
  src := pg_get_functiondef('context.has_scope(text)'::regprocedure);
  IF strpos(src,'IF p_required IS NULL') = 0 THEN RAISE EXCEPTION 'Unknown scope gate'; END IF;
  EXECUTE replace(src,'IF p_required IS NULL',
    $body$IF p_required = 'secrets:read' THEN
    RETURN context.acting_scopes() && ARRAY['console:full','secrets:read','vault:read'];
  END IF;
  IF p_required IS NULL$body$);
  src := pg_get_functiondef('vault.request_secret_key(uuid,text,uuid)'::regprocedure);
  IF strpos(src,'context.has_scope(''vault:read'')') = 0 OR strpos(src,'g.client_id = ''external-as''') = 0 THEN
    RAISE EXCEPTION 'Unknown secret request gate';
  END IF;
  EXECUTE replace(replace(src,'context.has_scope(''vault:read'')','context.has_scope(''secrets:read'')'),
    'g.client_id = ''external-as''','g.client_id = ''external-as'' AND g.last_seen IS NULL');
  FOREACH gate IN ARRAY ARRAY['vault.remember_agent_name(text)'::regprocedure,
                               'vault.log_secret_read(uuid,integer,text,text[])'::regprocedure] LOOP
    src := pg_get_functiondef(gate);
    IF strpos(src,'context.has_scope(''vault:read'')') = 0 THEN
      RAISE EXCEPTION 'Unknown secret scope check in %',gate;
    END IF;
    EXECUTE replace(src,'context.has_scope(''vault:read'')','context.has_scope(''secrets:read'')');
  END LOOP;
END;
$$;

CREATE FUNCTION vault.agent_includes(aid text, doc uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT context.has_scope('console:full') AND aid IS NOT NULL
    AND context.agent_allows_item(context._acting_enabled_user_id(),aid,doc)
$$;
REVOKE ALL ON FUNCTION vault.agent_includes(text,uuid) FROM PUBLIC;

CREATE FUNCTION vault.set_agent_access(aid text, revision bigint, limited boolean,
  files boolean, docs uuid[], groups text[]) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE uid uuid := context._acting_enabled_user_id();
  a vault.secret_approvals;
BEGIN
  IF uid IS NULL OR NOT context.has_scope('console:full') OR limited IS NULL OR files IS NULL
     OR docs IS NULL OR groups IS NULL OR (NOT limited AND cardinality(docs)+cardinality(groups)>0)
     THEN RETURN false; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text,507));
  IF EXISTS (SELECT FROM unnest(docs) d WHERE context._account_item_access(d,uid) < 1)
     OR EXISTS (SELECT FROM unnest(groups) c WHERE context._circle_access_for_user(c,uid) < 1)
     THEN RETURN false; END IF;
  UPDATE vault.agents SET selected_only = limited, files_enabled = files, access_revision = access_revision+1
    WHERE user_id = uid AND agent_id = aid AND access_revision = revision AND last_seen IS NOT NULL;
  IF NOT FOUND THEN RETURN false; END IF;
  DELETE FROM vault.agent_items WHERE user_id = uid AND agent_id = aid;
  DELETE FROM vault.agent_circles WHERE user_id = uid AND agent_id = aid;
  INSERT INTO vault.agent_items SELECT DISTINCT uid,aid,d FROM unnest(docs) d;
  INSERT INTO vault.agent_circles SELECT DISTINCT uid,aid,c FROM unnest(groups) c;
  -- A later expansion must not resurrect a grant removed by this change.
  FOR a IN DELETE FROM vault.secret_approvals p USING vault.agents g
    WHERE p.user_id = uid AND g.user_id = uid AND p.agent_id = g.agent_id
      AND (g.agent_id = aid OR (g.client_id = 'external-as' AND aid = vault.secret_agent_id(uid,
        jsonb_build_object('issuer',g.issuer,'subject',g.subject,'client_id',g.client_id))))
      AND NOT context.agent_allows_item(uid,aid,p.item_id) RETURNING p.*
  LOOP
    PERFORM vault.audit_secret_access(a,'invalidate');
  END LOOP;
  INSERT INTO mcp.auth_audit_log(occurred_at,user_id,action,actor,details)
    VALUES(clock_timestamp(),uid,'agent.access','console',jsonb_build_object(
      'agent_id',aid,'selected_only',limited,'files_enabled',files,'items',docs,'circles',groups));
  RETURN true;
END;
$$;

-- A label reset must never remove a restriction or detach a live token.
ALTER FUNCTION vault.forget_agent(text) RENAME TO forget_inactive_agent;
CREATE FUNCTION vault.forget_agent(aid text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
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

REVOKE ALL ON FUNCTION context.agent_scope_subset(text[],boolean,boolean),
  context.observe_agent(jsonb,bigint),context.name_agent(text),context.acting_scopes(),
  context.agent_allows_item(uuid,text,uuid),context._item_access_for_user(uuid,uuid),
  context.agent_allows_circle(text),vault.set_agent_access(text,bigint,boolean,boolean,uuid[],text[]),
  vault.forget_agent(text) FROM PUBLIC;

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_agent_access;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context.grant_roles_before_agent_access();
  IF to_regrole('myctx_user') IS NOT NULL THEN
    REVOKE EXECUTE ON FUNCTION context.token_scopes() FROM myctx_user;
    GRANT EXECUTE ON FUNCTION context.observe_agent(jsonb,bigint),context.name_agent(text),
      context.agent_allows_circle(text) TO myctx_user;
  END IF;
  IF to_regrole('myctx_vault') IS NOT NULL THEN
    REVOKE EXECUTE ON FUNCTION vault.forget_inactive_agent(text) FROM myctx_vault;
    GRANT SELECT ON vault.agent_scopes,vault.agent_items,vault.agent_circles TO myctx_vault;
    GRANT EXECUTE ON FUNCTION vault.agent_includes(text,uuid),context.agent_scope_subset(text[],boolean,boolean),
      vault.set_agent_access(text,bigint,boolean,boolean,uuid[],text[]) TO myctx_vault;
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
