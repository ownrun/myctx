-- All replicas use the same MAC key. Only the auth service can read it.
CREATE TABLE mcp.approval_binding_key (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  key_bytes bytea NOT NULL CHECK (octet_length(key_bytes) = 32)
);
INSERT INTO mcp.approval_binding_key(key_bytes)
  VALUES (uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()));

LOCK TABLE vault.secret_approvals, vault.agent_names IN ACCESS EXCLUSIVE MODE;
DROP TRIGGER name_requesting_agent ON vault.secret_approvals;
DROP FUNCTION vault.name_requesting_agent();
DROP FUNCTION vault.ensure_agent_name(vault.secret_approvals);

-- Process-local bindings cannot be retried after deployment. Never transfer
-- those requests or one-time grants to a different credential.
SELECT vault.audit_secret_access(a, CASE WHEN decision = 'pending' THEN 'deny' ELSE 'revoke' END)
  FROM vault.secret_approvals a WHERE decision <> 'always';
DELETE FROM vault.secret_approvals WHERE decision <> 'always';

ALTER TABLE vault.agent_names RENAME TO agents;
ALTER TABLE vault.agents
  ADD COLUMN issuer text,
  ADD COLUMN subject text,
  ADD COLUMN client_id text,
  ALTER COLUMN default_name DROP NOT NULL,
  -- Inactive legacy names have only a registration fingerprint. Adopt the
  -- preference on first use. They cannot match a read or authorize a grant.
  ADD CONSTRAINT agent_identity CHECK (
    (issuer IS NULL AND subject IS NULL AND client_id IS NULL AND default_name IS NOT NULL)
    OR (coalesce(issuer,'') <> '' AND coalesce(subject,'') <> '' AND coalesce(client_id,'') <> ''
        AND (client_id = 'external-as') = (default_name IS NULL))
  );

ALTER FUNCTION vault.secret_agent_id(uuid,jsonb) RENAME TO legacy_agent_id;
CREATE FUNCTION vault.secret_agent_id(uid uuid, client jsonb) RETURNS text
LANGUAGE sql STABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
  SELECT encode(sha256(convert_to(jsonb_build_array(uid, client->>'issuer', client->>'subject',
    client->>'client_id', CASE WHEN client->>'client_id' = 'external-as'
    THEN client->>'binding' END)::text,'UTF8')),'hex')
$$;

-- The caller holds the per-user approval lock. Only verified identity fields
-- participate in lookup. The reported MCP name is a display hint.
CREATE FUNCTION vault.ensure_agent(uid uuid, client jsonb, hint text) RETURNS text
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  aid text := vault.secret_agent_id(uid, client);
  cid text := client->>'client_id';
  base text;
  label text;
  n integer := 1;
BEGIN
  IF EXISTS (SELECT FROM vault.agents WHERE user_id = uid AND agent_id = aid) THEN
    RETURN aid;
  END IF;
  IF cid <> 'external-as' THEN
    UPDATE vault.agents SET agent_id = aid, issuer = client->>'issuer',
      subject = client->>'subject', client_id = cid
      WHERE user_id = uid AND agent_id = vault.legacy_agent_id(uid,client) AND issuer IS NULL;
    IF FOUND THEN RETURN aid; END IF;
    base := CASE lower(hint)
      WHEN 'pi' THEN 'Pi'
      WHEN 'codex-mcp-client' THEN 'Codex'
      ELSE coalesce(hint, CASE WHEN cid LIKE 'dyn$%' OR length(cid) > 64
        THEN 'Registered app' ELSE cid END)
    END;
    label := base;
    WHILE EXISTS (SELECT FROM vault.agents WHERE user_id = uid
                  AND (lower(default_name) = lower(label) OR lower(custom_name) = lower(label))) LOOP
      n := n + 1;
      label := left(base, 79 - length(n::text)) || ' ' || n;
    END LOOP;
  END IF;
  INSERT INTO vault.agents(user_id,agent_id,issuer,subject,client_id,default_name)
    VALUES(uid,aid,client->>'issuer',client->>'subject',cid,label);
  RETURN aid;
END;
$$;

ALTER TABLE vault.secret_approvals RENAME COLUMN created_at TO requested_at;
ALTER TABLE vault.secret_approvals
  DROP CONSTRAINT secret_approvals_bound,
  ADD COLUMN agent_id text,
  ADD COLUMN binding text,
  ADD COLUMN connection_until bigint,
  ADD COLUMN granted_at timestamptz,
  ADD COLUMN audit_id uuid NOT NULL DEFAULT gen_random_uuid();

-- Preserve existing persistent decisions, including their exact subjects.
-- Historical approval time is unknown. Do not substitute the request time.
DO $$
DECLARE a vault.secret_approvals;
BEGIN
  FOR a IN SELECT * FROM vault.secret_approvals ORDER BY requested_at,id LOOP
    UPDATE vault.secret_approvals SET
      agent_id = vault.ensure_agent(a.user_id,a.client,a.reported_name),
      binding = a.client->>'binding',
      connection_until = (a.client->>'connection_until')::bigint
    WHERE id = a.id;
  END LOOP;
END;
$$;
ALTER TABLE vault.secret_approvals
  DROP COLUMN client,
  DROP COLUMN expires_at,
  ALTER COLUMN agent_id SET NOT NULL,
  ALTER COLUMN binding SET NOT NULL,
  ADD CHECK (binding <> ''),
  ADD CHECK (decision = 'pending' OR secret_version IS NOT NULL),
  ADD CHECK (decision <> 'pending' OR granted_at IS NULL),
  ADD FOREIGN KEY (user_id,agent_id) REFERENCES vault.agents(user_id,agent_id);
CREATE INDEX secret_approvals_item ON vault.secret_approvals(item_id,user_id);
CREATE INDEX secret_approvals_agent ON vault.secret_approvals(user_id,agent_id);

CREATE OR REPLACE FUNCTION vault.audit_secret_access(a vault.secret_approvals, event text)
RETURNS void LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
  INSERT INTO mcp.auth_audit_log (occurred_at, user_id, action, actor, details)
  SELECT clock_timestamp(), a.user_id, 'secret.' || event,
    CASE WHEN event IN ('request','read') THEN 'mcp'
         WHEN event = 'invalidate' THEN 'system' ELSE 'console' END,
    jsonb_build_object('item_id',a.item_id,'key',a.key_name,'version',a.secret_version,
      'issuer',g.issuer,'client_id',g.client_id,'audit_id',a.audit_id,
      'agent_id',CASE WHEN g.client_id <> 'external-as' THEN a.agent_id END,
      'expires_at',CASE WHEN a.decision <> 'always' THEN a.request_until END)
  FROM vault.agents g WHERE (g.user_id,g.agent_id) = (a.user_id,a.agent_id)
$$;

-- Lock the document before evaluating access, in the same order as reads.
-- Losing one of several direct or circle paths must preserve the decision.
CREATE FUNCTION vault.retire_secret_access() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  doc uuid;
  member uuid;
  group_name text;
  a vault.secret_approvals;
BEGIN
  CASE TG_TABLE_NAME
    WHEN 'item_members' THEN doc := OLD.item_id; member := OLD.user_id;
    WHEN 'item_circles' THEN doc := OLD.item_id;
    WHEN 'circle_members' THEN group_name := OLD.circle; member := OLD.user_id;
    WHEN 'circles' THEN group_name := OLD.name;
    WHEN 'secrets' THEN doc := OLD.item_id;
  END CASE;
  IF doc IS NULL THEN
    PERFORM i.id FROM context.items i JOIN context.item_circles ic ON ic.item_id = i.id
      WHERE ic.circle = group_name ORDER BY i.id FOR UPDATE OF i;
  ELSIF TG_TABLE_NAME <> 'secrets' THEN
    PERFORM 1 FROM context.items WHERE id = doc FOR UPDATE;
  END IF;
  FOR a IN DELETE FROM vault.secret_approvals r
    WHERE (r.item_id = doc OR (group_name IS NOT NULL AND EXISTS (
        SELECT FROM context.item_circles ic WHERE ic.item_id = r.item_id AND ic.circle = group_name)))
      AND (member IS NULL OR r.user_id = member)
      AND (TG_TABLE_NAME = 'secrets' OR context._item_access_for_user(r.item_id,r.user_id) < 1)
    RETURNING *
  LOOP
    PERFORM vault.audit_secret_access(a,'invalidate');
  END LOOP;
  RETURN NULL;
END;
$$;
CREATE TRIGGER retire_secret_access AFTER DELETE OR UPDATE OF item_id,user_id ON context.item_members
  FOR EACH ROW EXECUTE FUNCTION vault.retire_secret_access();
CREATE TRIGGER retire_secret_access AFTER DELETE OR UPDATE OF item_id,circle ON context.item_circles
  FOR EACH ROW EXECUTE FUNCTION vault.retire_secret_access();
CREATE TRIGGER retire_secret_access AFTER DELETE OR UPDATE OF circle,user_id ON context.circle_members
  FOR EACH ROW EXECUTE FUNCTION vault.retire_secret_access();
CREATE TRIGGER retire_secret_access AFTER UPDATE OF archived_at ON context.circles
  FOR EACH ROW WHEN (OLD.archived_at IS NULL AND NEW.archived_at IS NOT NULL)
  EXECUTE FUNCTION vault.retire_secret_access();
CREATE TRIGGER retire_secret_access AFTER UPDATE OR DELETE ON vault.secrets
  FOR EACH ROW EXECUTE FUNCTION vault.retire_secret_access();

-- Also retire inaccessible and outdated decisions made before this upgrade.
DO $$
DECLARE a vault.secret_approvals;
BEGIN
  FOR a IN DELETE FROM vault.secret_approvals r
    WHERE context._item_access_for_user(r.item_id,r.user_id) < 1 OR NOT EXISTS (
      SELECT FROM vault.secrets s WHERE s.item_id = r.item_id AND s.version = r.secret_version)
    RETURNING *
  LOOP
    PERFORM vault.audit_secret_access(a,'invalidate');
  END LOOP;
END;
$$;

CREATE FUNCTION vault.forget_agent(aid text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE uid uuid := context._acting_enabled_user_id();
BEGIN
  IF uid IS NULL OR NOT context.has_scope('console:full') THEN RETURN false; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text, 507));
  DELETE FROM vault.secret_approvals WHERE user_id = uid AND agent_id = aid
    AND decision <> 'always' AND request_until <= clock_timestamp();
  DELETE FROM vault.agents g WHERE g.user_id = uid AND g.agent_id = aid
    AND NOT EXISTS (SELECT FROM vault.secret_approvals WHERE user_id = uid AND agent_id = aid);
  RETURN FOUND;
END;
$$;
CREATE OR REPLACE FUNCTION vault.request_secret_key(p_item uuid, p_key text, p_request uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  identity_json jsonb := nullif(current_setting('myctx.secret_client', true), '')::jsonb;
  a vault.secret_approvals%ROWTYPE;
  aid text := vault.secret_agent_id(uid, identity_json);
  token_binding text := identity_json->>'binding';
  token_until bigint := (identity_json->>'connection_until')::bigint;
  hint text := nullif(current_setting('myctx.reported_name', true),'');
  v integer;
  space_name text;
  deadline timestamptz;
  result jsonb;
  denied CONSTANT jsonb := '{"status":"denied"}';
BEGIN
  IF uid IS NULL OR NOT context.has_scope('vault:read')
     OR identity_json IS NULL OR jsonb_typeof(identity_json) <> 'object'
     OR coalesce(identity_json->>'issuer','') = '' OR coalesce(identity_json->>'subject','') = ''
     OR coalesce(identity_json->>'client_id','') = ''
     OR coalesce(identity_json->>'binding','') = ''
     OR to_timestamp(token_until) <= clock_timestamp()
     OR p_item IS NULL OR p_key IS NULL OR char_length(p_key) NOT BETWEEN 1 AND 128 THEN
    RETURN denied;
  END IF;

  -- Serialize the per-user request budget, deduplication and consumption.
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text, 507));
  SELECT space INTO space_name FROM context.items
    WHERE id = p_item AND archived_at IS NULL FOR SHARE;
  IF NOT FOUND OR NOT coalesce(context._item_access_for_user(p_item, uid) >= 1,false) THEN
    RETURN denied;
  END IF;
  SELECT version INTO v FROM vault.secrets WHERE item_id = p_item FOR SHARE;

  -- Only a fresh read can reuse an installation grant. A retry nonce can
  -- never move to another token or fall back to a different approval.
  SELECT r.* INTO a FROM vault.secret_approvals r
    JOIN vault.agents g USING (user_id,agent_id)
    WHERE r.user_id = uid AND r.agent_id = aid AND r.item_id = p_item AND r.key_name = p_key
      AND g.issuer = identity_json->>'issuer' AND g.subject = identity_json->>'subject'
      AND g.client_id = identity_json->>'client_id'
      AND r.secret_version IS NOT DISTINCT FROM v
      AND CASE WHEN p_request IS NULL AND r.decision = 'always' THEN g.client_id <> 'external-as'
        ELSE r.binding = token_binding AND r.connection_until IS NOT DISTINCT FROM token_until
          AND r.request_until > clock_timestamp()
          AND CASE WHEN p_request IS NULL THEN r.decision = 'pending' ELSE r.request_id = p_request END
      END
    ORDER BY (r.decision = 'always') DESC, r.requested_at DESC LIMIT 1 FOR UPDATE OF r;

  IF NOT FOUND THEN
    IF p_request IS NOT NULL THEN RETURN denied; END IF;
    DELETE FROM vault.secret_approvals WHERE user_id = uid
      AND decision <> 'always' AND request_until <= clock_timestamp();
    DELETE FROM vault.agents g WHERE g.user_id = uid AND g.client_id = 'external-as'
      AND NOT EXISTS (SELECT FROM vault.secret_approvals r
                      WHERE r.user_id = uid AND r.agent_id = g.agent_id);
    IF (SELECT count(*) FROM mcp.auth_audit_log WHERE user_id = uid AND action = 'secret.request'
        AND occurred_at > clock_timestamp() - interval '10 minutes') >= 20 THEN
      RETURN '{"status":"rate_limited"}';
    END IF;
    deadline := least(clock_timestamp() + interval '10 minutes',
                      to_timestamp(token_until));
    IF deadline <= clock_timestamp() THEN RETURN denied; END IF;
    PERFORM vault.ensure_agent(uid,identity_json,hint);
    INSERT INTO vault.secret_approvals(user_id,item_id,agent_id,binding,connection_until,
      key_name,secret_version,request_until)
    VALUES (uid,p_item,aid,token_binding,token_until,p_key,v,deadline) RETURNING * INTO a;
    PERFORM vault.audit_secret_access(a,'request');
  END IF;
  IF a.decision = 'pending' THEN
    RETURN jsonb_build_object('status','pending','request_id',a.request_id,
                               'review_id',a.id,'expires_at',a.request_until);
  END IF;
  IF v IS NULL OR (a.decision <> 'always' AND a.request_until <= clock_timestamp()) THEN RETURN denied; END IF;
  SELECT data -> p_key INTO result FROM vault.secrets WHERE item_id = p_item AND version = v;
  IF result IS NULL THEN RETURN denied; END IF;
  IF a.decision = 'once' THEN
    DELETE FROM vault.secret_approvals WHERE id = a.id;
  END IF;
  PERFORM vault.log_secret_read(p_item,v,space_name,ARRAY[p_key]);
  PERFORM vault.audit_secret_access(a,'read');
  RETURN jsonb_build_object('status','approved','key',p_key,'value',result);
END;
$$;

CREATE OR REPLACE FUNCTION vault.decide_secret_request(p_id uuid, p_action text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  a vault.secret_approvals%ROWTYPE;
BEGIN
  IF uid IS NULL OR NOT context.has_scope('console:full') THEN RETURN false; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text, 507));
  -- Acquire document and secret locks before the approval row, matching
  -- invalidation and consumption. Denial and revocation need no live document.
  IF p_action IN ('once','always') THEN
    PERFORM 1 FROM vault.secret_approvals r JOIN context.items i ON i.id = r.item_id
      JOIN vault.secrets s ON s.item_id = i.id AND s.version = r.secret_version
      WHERE r.id = p_id AND r.user_id = uid AND i.archived_at IS NULL
        AND s.data ? r.key_name AND context._item_access_for_user(i.id,uid) >= 1
      FOR SHARE OF i,s;
    IF NOT FOUND THEN RETURN false; END IF;
  END IF;
  SELECT * INTO a FROM vault.secret_approvals WHERE id = p_id AND user_id = uid FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;
  IF (p_action = 'revoke' AND a.decision <> 'pending') OR
     (p_action = 'deny' AND a.decision = 'pending') THEN
    DELETE FROM vault.secret_approvals WHERE id = a.id;
    PERFORM vault.audit_secret_access(a,p_action);
    RETURN true;
  END IF;
  IF a.decision <> 'pending' OR p_action IS NULL OR p_action NOT IN ('once','always') THEN
    RETURN false;
  END IF;
  IF p_action = 'always' AND (
    NOT EXISTS (SELECT FROM vault.agents WHERE user_id = uid AND agent_id = a.agent_id
                AND client_id <> 'external-as')
    OR EXISTS (
      SELECT FROM vault.secret_approvals g
      WHERE g.user_id = uid AND g.item_id = a.item_id AND g.key_name = a.key_name
        AND g.secret_version = a.secret_version AND g.decision = 'always'
        AND g.agent_id = a.agent_id
    )
  ) THEN RETURN false; END IF;
  IF a.request_until <= clock_timestamp() THEN RETURN false; END IF;
  UPDATE vault.secret_approvals SET decision = p_action, granted_at = clock_timestamp()
    WHERE id = a.id RETURNING * INTO a;
  PERFORM vault.audit_secret_access(a,p_action);
  RETURN true;
END;
$$;

REVOKE ALL ON FUNCTION vault.secret_agent_id(uuid,jsonb), vault.ensure_agent(uuid,jsonb,text),
  vault.retire_secret_access(), vault.forget_agent(text), vault.legacy_agent_id(uuid,jsonb) FROM PUBLIC;
ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_agents;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context.grant_roles_before_agents();
  IF to_regrole('myctx_mcp') IS NOT NULL THEN
    GRANT SELECT ON mcp.approval_binding_key TO myctx_mcp;
  END IF;
  IF to_regrole('myctx_vault') IS NOT NULL THEN
    GRANT SELECT, UPDATE (custom_name) ON vault.agents TO myctx_vault;
    REVOKE EXECUTE ON FUNCTION vault.legacy_agent_id(uuid,jsonb) FROM myctx_vault;
    GRANT EXECUTE ON FUNCTION vault.secret_agent_id(uuid,jsonb), vault.forget_agent(text) TO myctx_vault;
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
