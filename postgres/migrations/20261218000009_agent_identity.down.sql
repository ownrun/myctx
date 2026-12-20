DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_agents() RENAME TO grant_static_roles;
DROP TABLE mcp.approval_binding_key;
DROP TRIGGER retire_secret_access ON context.item_members;
DROP TRIGGER retire_secret_access ON context.item_circles;
DROP TRIGGER retire_secret_access ON context.circle_members;
DROP TRIGGER retire_secret_access ON context.circles;
DROP TRIGGER retire_secret_access ON vault.secrets;
DROP FUNCTION vault.retire_secret_access();
DROP FUNCTION vault.forget_agent(text);
DROP FUNCTION vault.ensure_agent(uuid,jsonb,text);
DROP FUNCTION vault.secret_agent_id(uuid,jsonb);
ALTER FUNCTION vault.legacy_agent_id(uuid,jsonb) RENAME TO secret_agent_id;

-- The old service uses process-local bindings. Retire transient requests.
LOCK TABLE vault.secret_approvals, vault.agents IN ACCESS EXCLUSIVE MODE;
SELECT vault.audit_secret_access(a, 'invalidate')
  FROM vault.secret_approvals a WHERE decision <> 'always';
DELETE FROM vault.secret_approvals WHERE decision <> 'always';
ALTER TABLE vault.secret_approvals ADD COLUMN client jsonb, ADD COLUMN expires_at timestamptz;
UPDATE vault.secret_approvals a SET client = jsonb_strip_nulls(jsonb_build_object(
  'issuer',g.issuer,'subject',g.subject,'client_id',g.client_id,
  'binding',a.binding,'connection_until',a.connection_until))
FROM vault.agents g WHERE (g.user_id,g.agent_id) = (a.user_id,a.agent_id);
DROP INDEX vault.secret_approvals_item;
ALTER TABLE vault.secret_approvals
  DROP CONSTRAINT secret_approvals_check,
  DROP COLUMN agent_id, DROP COLUMN binding, DROP COLUMN connection_until,
  DROP COLUMN granted_at, DROP COLUMN audit_id,
  ALTER COLUMN client SET NOT NULL,
  ADD CONSTRAINT secret_approvals_bound CHECK (
    coalesce(client->>'binding','') <> '' AND
    CASE WHEN decision = 'always' THEN
      expires_at IS NULL AND coalesce(client->>'client_id','') NOT IN ('','external-as')
    ELSE expires_at IS NOT NULL AND expires_at = request_until END
  );
ALTER TABLE vault.secret_approvals RENAME COLUMN requested_at TO created_at;

-- Older versions have one name per registration. Retain a custom name first.
DELETE FROM vault.agents WHERE client_id = 'external-as';
DELETE FROM vault.agents WHERE (user_id,agent_id) IN (
  SELECT user_id,agent_id FROM (
    SELECT user_id,agent_id,row_number() OVER (
      PARTITION BY user_id,issuer,client_id ORDER BY custom_name IS NULL,default_name,agent_id
    ) AS ordinal FROM vault.agents WHERE issuer IS NOT NULL
  ) ranked WHERE ordinal > 1
);
UPDATE vault.agents SET agent_id = vault.secret_agent_id(user_id,
  jsonb_build_object('issuer',issuer,'client_id',client_id)) WHERE issuer IS NOT NULL;
ALTER TABLE vault.agents DROP COLUMN issuer, DROP COLUMN subject, DROP COLUMN client_id,
  ALTER COLUMN default_name SET NOT NULL;
ALTER TABLE vault.agents RENAME TO agent_names;
CREATE OR REPLACE FUNCTION vault.audit_secret_access(a vault.secret_approvals, event text)
RETURNS void LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
  INSERT INTO mcp.auth_audit_log (occurred_at, user_id, action, actor, details)
  VALUES (clock_timestamp(), a.user_id, 'secret.' || event,
    CASE WHEN event IN ('request','read') THEN 'mcp' ELSE 'console' END,
    jsonb_build_object('item_id',a.item_id,'key',a.key_name,'version',a.secret_version,
      'issuer',a.client->>'issuer','client_id',a.client->>'client_id','expires_at',a.expires_at));
$$;

CREATE OR REPLACE FUNCTION vault.request_secret_key(p_item uuid, p_key text, p_request uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  identity_json jsonb := nullif(current_setting('myctx.secret_client', true), '')::jsonb;
  a vault.secret_approvals%ROWTYPE;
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
     OR to_timestamp((identity_json->>'connection_until')::bigint) <= clock_timestamp()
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
  SELECT * INTO a FROM vault.secret_approvals
    WHERE user_id = uid AND item_id = p_item AND key_name = p_key
      AND secret_version IS NOT DISTINCT FROM v
      AND (expires_at IS NULL OR expires_at > clock_timestamp())
      AND CASE
        WHEN p_request IS NOT NULL THEN
          client = identity_json AND request_id = p_request AND request_until > clock_timestamp()
        WHEN decision = 'always' THEN
          client - 'binding' - 'connection_until' = identity_json - 'binding' - 'connection_until'
        ELSE decision = 'pending' AND client = identity_json
      END
    ORDER BY (decision = 'always') DESC, created_at DESC LIMIT 1 FOR UPDATE;

  IF NOT FOUND THEN
    IF p_request IS NOT NULL THEN RETURN denied; END IF;
    DELETE FROM vault.secret_approvals WHERE user_id = uid AND
      (expires_at <= clock_timestamp() OR (item_id = p_item AND secret_version IS DISTINCT FROM v));
    IF (SELECT count(*) FROM mcp.auth_audit_log WHERE user_id = uid AND action = 'secret.request'
        AND occurred_at > clock_timestamp() - interval '10 minutes') >= 20 THEN
      RETURN '{"status":"rate_limited"}';
    END IF;
    deadline := least(clock_timestamp() + interval '10 minutes',
                      to_timestamp((identity_json->>'connection_until')::bigint));
    IF deadline <= clock_timestamp() THEN RETURN denied; END IF;
    INSERT INTO vault.secret_approvals(user_id,item_id,client,key_name,secret_version,request_until,expires_at)
      VALUES (uid,p_item,identity_json,p_key,v,deadline,deadline) RETURNING * INTO a;
    PERFORM vault.audit_secret_access(a,'request');
  END IF;
  IF a.decision = 'pending' THEN
    RETURN jsonb_build_object('status','pending','request_id',a.request_id,
                               'review_id',a.id,'expires_at',a.request_until);
  END IF;
  IF v IS NULL OR a.expires_at <= clock_timestamp() THEN RETURN denied; END IF;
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
    coalesce(a.client->>'client_id','') IN ('','external-as')
    OR EXISTS (
      SELECT FROM vault.secret_approvals g
      WHERE g.user_id = uid AND g.item_id = a.item_id AND g.key_name = a.key_name
        AND g.secret_version = a.secret_version AND g.decision = 'always'
        AND g.client - 'binding' - 'connection_until' = a.client - 'binding' - 'connection_until'
    )
  ) THEN RETURN false; END IF;
  PERFORM 1 FROM context.items i JOIN vault.secrets s ON s.item_id = i.id
    WHERE i.id = a.item_id AND i.archived_at IS NULL AND s.version = a.secret_version
      AND s.data ? a.key_name AND context._item_access_for_user(i.id,uid) >= 1
    FOR SHARE OF i,s;
  IF NOT FOUND OR a.request_until <= clock_timestamp() THEN
    RETURN false;
  END IF;
  UPDATE vault.secret_approvals
    SET decision = p_action, expires_at = CASE WHEN p_action = 'once' THEN a.request_until END
    WHERE id = a.id RETURNING * INTO a;
  PERFORM vault.audit_secret_access(a,p_action);
  RETURN true;
END;
$$;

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
