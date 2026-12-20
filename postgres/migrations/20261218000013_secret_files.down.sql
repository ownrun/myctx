-- Never expose protected bytes (including archived files or unfinished uploads).
DO $$
BEGIN
  IF EXISTS (SELECT FROM vault.files WHERE is_secret)
    OR EXISTS (SELECT FROM mcp.blob_uploads WHERE is_secret) THEN
    RAISE EXCEPTION 'Downgrade would remove secret file protection' USING ERRCODE = '55000';
  END IF;
END;
$$;
DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_secret_files() RENAME TO grant_static_roles;
DROP FUNCTION context.secret_file_names(uuid);
DROP FUNCTION vault.redeem_secret_file(uuid,uuid);
DROP TRIGGER retire_file_access ON vault.files;
DROP FUNCTION vault.retire_file_access();
DROP POLICY secret_files_select ON vault.files;
DROP POLICY secret_files_update ON vault.files;
DROP POLICY secret_files_insert ON vault.files;

CREATE OR REPLACE FUNCTION context.item_has_secret(p_item_id uuid)
 RETURNS boolean
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'context', 'vault'
AS $function$
DECLARE
  v_uid UUID := context._acting_enabled_user_id();
BEGIN
  IF p_item_id IS NULL
     OR v_uid IS NULL
     OR NOT context.has_scope('context:read')
     OR context._item_access_for_user(p_item_id, v_uid) < 1 THEN
    RETURN FALSE;
  END IF;

  RETURN EXISTS (
    SELECT 1
    FROM vault.secrets s
    WHERE s.item_id = p_item_id
  );
END;
$function$;

CREATE OR REPLACE FUNCTION vault.audit_secret_access(a vault.secret_approvals, event text)
 RETURNS void
 LANGUAGE sql
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
  INSERT INTO mcp.auth_audit_log (occurred_at, user_id, action, actor, details)
  SELECT clock_timestamp(), a.user_id, 'secret.' || event,
    CASE WHEN event IN ('request','read') THEN 'mcp'
         WHEN event = 'invalidate' THEN 'system' ELSE 'console' END,
    jsonb_build_object('item_id',a.item_id,'key',a.key_name,'version',a.secret_version,
      'issuer',g.issuer,'client_id',g.client_id,'audit_id',a.audit_id,
      'agent_id',CASE WHEN g.client_id <> 'external-as' THEN a.agent_id END,
      'expires_at',CASE WHEN a.decision <> 'always' THEN a.request_until END)
  FROM vault.agents g WHERE (g.user_id,g.agent_id) = (a.user_id,a.agent_id)
$function$;

CREATE OR REPLACE FUNCTION vault.close_pending_siblings()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
DECLARE a vault.secret_approvals;
BEGIN
  FOR a IN DELETE FROM vault.secret_approvals p
    WHERE p.decision = 'pending' AND p.user_id = NEW.user_id AND p.agent_id = NEW.agent_id
      AND p.item_id = NEW.item_id AND p.key_name = NEW.key_name
      AND p.secret_version = NEW.secret_version
    RETURNING *
  LOOP
    PERFORM vault.audit_secret_access(a,'invalidate');
  END LOOP;
  RETURN NULL;
END;
$function$;

CREATE OR REPLACE FUNCTION vault.retire_secret_access()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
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
      AND (TG_TABLE_NAME = 'secrets' OR vault.agent_lost_item(r.user_id,r.agent_id,r.item_id))
    RETURNING *
  LOOP
    PERFORM vault.audit_secret_access(a,'invalidate');
  END LOOP;
  RETURN NULL;
END;
$function$;

CREATE OR REPLACE FUNCTION vault.decide_secret_request(p_id uuid, p_action text)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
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
$function$;

CREATE OR REPLACE FUNCTION vault.request_secret_key(p_item uuid, p_key text, p_request uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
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
  IF uid IS NULL OR NOT (context.has_scope('context:read') OR context.has_scope('vault:read'))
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
    DELETE FROM vault.agents g WHERE g.user_id = uid AND g.client_id = 'external-as' AND g.last_seen IS NULL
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
  PERFORM vault.log_approved_field(p_item,v,space_name,ARRAY[p_key]);
  PERFORM vault.audit_secret_access(a,'read');
  RETURN jsonb_build_object('status','approved','key',p_key,'value',result);
END;
$function$;

DROP FUNCTION vault.request_secret_target(uuid,text,uuid,uuid);
ALTER TABLE vault.secret_approvals DROP CONSTRAINT approval_target, DROP COLUMN file_id,
  ALTER COLUMN key_name SET NOT NULL,
  ADD CONSTRAINT approval_requires_version CHECK (decision='pending' OR secret_version IS NOT NULL);
ALTER TABLE vault.files DROP COLUMN is_secret;
ALTER TABLE mcp.blob_uploads DROP COLUMN is_secret;
SELECT context.grant_static_roles();
