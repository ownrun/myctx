-- Existing client-wide grants cannot be safely narrowed to one credential.
-- Clear transient approvals on both upgrade and rollback. Keep the audit trail.
DELETE FROM vault.secret_approvals;
ALTER TABLE vault.secret_approvals
  DROP CONSTRAINT secret_approvals_decision_check,
  ADD CONSTRAINT secret_approvals_decision_check CHECK (decision IN ('pending','once','connection')),
  ALTER COLUMN expires_at SET NOT NULL,
  ADD CONSTRAINT secret_approvals_bound CHECK (
    coalesce(client->>'binding','') <> '' AND
    CASE WHEN decision = 'connection' THEN
      client ? 'connection_until' AND expires_at = to_timestamp((client->>'connection_until')::bigint)
    ELSE expires_at = request_until END
  );

-- The request history also supplies the prompt budget after live rows are deleted.
-- Only allowlisted metadata is recorded. Never copy client JSON or either nonce.
CREATE FUNCTION vault.audit_secret_access(a vault.secret_approvals, event text)
RETURNS void LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
  INSERT INTO mcp.auth_audit_log (occurred_at, user_id, action, actor, details)
  VALUES (clock_timestamp(), a.user_id, 'secret.' || event,
    CASE WHEN event IN ('request','read') THEN 'mcp' ELSE 'console' END,
    jsonb_build_object('item_id',a.item_id,'key',a.key_name,'version',a.secret_version,
      'issuer',a.client->>'issuer','client_id',a.client->>'client_id','expires_at',a.expires_at));
$$;
REVOKE ALL ON FUNCTION vault.audit_secret_access(vault.secret_approvals,text) FROM PUBLIC;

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

  SELECT * INTO a FROM vault.secret_approvals
    WHERE user_id = uid AND item_id = p_item AND client = identity_json AND key_name = p_key
      AND CASE WHEN p_request IS NULL THEN decision IN ('connection','pending')
               ELSE request_id = p_request AND request_until > clock_timestamp() END
      AND expires_at > clock_timestamp() AND secret_version IS NOT DISTINCT FROM v
    ORDER BY created_at DESC LIMIT 1 FOR UPDATE;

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
  deadline timestamptz;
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
  IF a.decision <> 'pending' OR p_action IS NULL OR p_action NOT IN ('once','connection') THEN
    RETURN false;
  END IF;
  deadline := CASE WHEN p_action = 'once' THEN a.request_until
                   ELSE to_timestamp((a.client->>'connection_until')::bigint) END;
  IF deadline IS NULL THEN RETURN false; END IF;
  PERFORM 1 FROM context.items i JOIN vault.secrets s ON s.item_id = i.id
    WHERE i.id = a.item_id AND i.archived_at IS NULL AND s.version = a.secret_version
      AND s.data ? a.key_name AND context._item_access_for_user(i.id,uid) >= 1
    FOR SHARE OF i,s;
  IF NOT FOUND OR a.request_until <= clock_timestamp() OR deadline <= clock_timestamp() THEN
    RETURN false;
  END IF;
  UPDATE vault.secret_approvals SET decision = p_action, expires_at = deadline
    WHERE id = a.id RETURNING * INTO a;
  PERFORM vault.audit_secret_access(a,p_action);
  RETURN true;
END;
$$;
