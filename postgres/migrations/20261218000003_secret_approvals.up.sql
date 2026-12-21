-- Keep file permissions intact. Direct secret access belongs to the Console.
CREATE POLICY secrets_console ON vault.secrets AS RESTRICTIVE
  USING (context.has_scope('console:full')) WITH CHECK (context.has_scope('console:full'));
CREATE POLICY history_console ON vault.secret_versions AS RESTRICTIVE
  USING (context.has_scope('console:full'));
CREATE POLICY secret_audit_console ON context.audit_log AS RESTRICTIVE FOR SELECT
  USING (table_name <> 'vault.secrets' OR context.has_scope('console:full'));

-- The Console handle and the MCP retry nonce are deliberately independent.
CREATE TABLE vault.secret_approvals (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  request_id uuid UNIQUE NOT NULL DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES context.users(id) ON DELETE CASCADE,
  item_id uuid NOT NULL REFERENCES context.items(id) ON DELETE CASCADE,
  client jsonb NOT NULL,
  key_name text NOT NULL CHECK (char_length(key_name) BETWEEN 1 AND 128),
  secret_version integer,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  request_until timestamptz NOT NULL DEFAULT clock_timestamp() + interval '10 minutes',
  decision text NOT NULL DEFAULT 'pending'
    CHECK (decision IN ('pending','once','month','always','closed')),
  expires_at timestamptz
);
CREATE INDEX secret_approvals_user ON vault.secret_approvals(user_id, created_at DESC);
ALTER TABLE vault.secret_approvals ENABLE ROW LEVEL SECURITY;
CREATE POLICY review_own ON vault.secret_approvals FOR SELECT USING (
  context.has_scope('console:full') AND context.my_is_enabled() AND user_id = context.acting_user_id()
);

-- A retry can never create a request or pick up a different grant. Untrusted
-- clients include a token MAC in the identity. No secret data is stored here.
CREATE FUNCTION vault.request_secret_key(p_item uuid, p_key text, p_request uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  identity_json jsonb := nullif(current_setting('myctx.secret_client', true), '')::jsonb;
  a vault.secret_approvals%ROWTYPE;
  v integer;
  space_name text;
  result jsonb;
  denied CONSTANT jsonb := '{"status":"denied"}';
BEGIN
  IF uid IS NULL OR NOT context.has_scope('vault:read')
     OR identity_json IS NULL OR jsonb_typeof(identity_json) <> 'object'
     OR coalesce(identity_json->>'issuer','') = '' OR coalesce(identity_json->>'subject','') = ''
     OR coalesce(identity_json->>'client_id','') = ''
     OR (identity_json ? 'binding' AND coalesce(identity_json->>'binding','') = '')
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
      AND CASE WHEN p_request IS NULL THEN decision IN ('month','always','pending')
               ELSE request_id = p_request END
      AND (p_request IS NOT NULL OR decision <> 'pending' OR request_until > clock_timestamp())
      AND (expires_at IS NULL OR expires_at > clock_timestamp())
      AND secret_version IS NOT DISTINCT FROM v
    ORDER BY created_at DESC LIMIT 1 FOR UPDATE;

  IF p_request IS NOT NULL AND (NOT FOUND OR a.request_until <= clock_timestamp()) THEN
    RETURN denied;
  END IF;
  IF a.id IS NULL THEN
    DELETE FROM vault.secret_approvals WHERE user_id = uid
      AND created_at < clock_timestamp() - interval '1 hour'
      AND (decision IN ('pending','closed','once') OR expires_at <= clock_timestamp()
           OR NOT EXISTS (SELECT FROM vault.secrets s WHERE s.item_id = secret_approvals.item_id
                           AND s.version = secret_approvals.secret_version));
    IF (SELECT count(*) FROM vault.secret_approvals
        WHERE user_id = uid AND created_at > clock_timestamp() - interval '10 minutes') >= 20 THEN
      RETURN '{"status":"rate_limited"}';
    END IF;
    INSERT INTO vault.secret_approvals(user_id,item_id,client,key_name,secret_version)
      VALUES (uid,p_item,identity_json,p_key,v) RETURNING * INTO a;
  END IF;
  IF a.decision = 'pending' THEN
    RETURN jsonb_build_object('status','pending','request_id',a.request_id,
                               'review_id',a.id,'expires_at',a.request_until);
  END IF;
  IF a.decision = 'closed' OR v IS NULL OR
     (a.decision <> 'once' AND identity_json ? 'binding') OR
     (a.expires_at IS NOT NULL AND a.expires_at <= clock_timestamp()) THEN
    RETURN denied;
  END IF;
  -- The sharing floor applies only to history. Always read the exact current row.
  SELECT data -> p_key INTO result FROM vault.secrets WHERE item_id = p_item AND version = v;
  IF result IS NULL THEN RETURN denied; END IF;
  IF a.decision = 'once' THEN
    UPDATE vault.secret_approvals SET decision = 'closed' WHERE id = a.id;
  END IF;
  PERFORM vault.log_secret_read(p_item,v,space_name,ARRAY[p_key]);
  RETURN jsonb_build_object('status','approved','key',p_key,'value',result);
END;
$$;

CREATE FUNCTION vault.decide_secret_request(p_id uuid, p_action text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  a vault.secret_approvals%ROWTYPE;
  valid boolean;
BEGIN
  IF uid IS NULL OR NOT context.has_scope('console:full') THEN RETURN false; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text, 507));
  SELECT * INTO a FROM vault.secret_approvals WHERE id = p_id AND user_id = uid FOR UPDATE;
  IF NOT FOUND OR a.decision = 'closed' THEN RETURN false; END IF;
  IF p_action = 'revoke' OR (p_action = 'deny' AND a.decision = 'pending') THEN
    UPDATE vault.secret_approvals SET decision = 'closed' WHERE id = a.id;
    RETURN true;
  END IF;
  IF a.decision <> 'pending' OR p_action IS NULL OR p_action NOT IN ('once','month','always')
     OR (p_action <> 'once' AND a.client ? 'binding') THEN RETURN false; END IF;
  SELECT true INTO valid FROM context.items i JOIN vault.secrets s ON s.item_id = i.id
    WHERE i.id = a.item_id AND i.archived_at IS NULL AND s.version = a.secret_version
      AND s.data ? a.key_name AND context._item_access_for_user(i.id,uid) >= 1
    FOR SHARE OF i,s;
  IF valid IS NOT TRUE OR a.request_until <= clock_timestamp() THEN
    UPDATE vault.secret_approvals SET decision = 'closed' WHERE id = a.id;
    RETURN false;
  END IF;
  UPDATE vault.secret_approvals SET decision = p_action,
    expires_at = CASE p_action WHEN 'once' THEN request_until
                               WHEN 'month' THEN clock_timestamp() + interval '30 days' END
    WHERE id = a.id;
  RETURN true;
END;
$$;

REVOKE ALL ON FUNCTION vault.request_secret_key(uuid,text,uuid),
  vault.decide_secret_request(uuid,text) FROM PUBLIC;

-- roles-sql can run before or after migration.
ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_approvals;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context.grant_roles_before_approvals();
  IF to_regrole('myctx_vault') IS NOT NULL THEN
    GRANT SELECT ON vault.secret_approvals TO myctx_vault;
    GRANT EXECUTE ON FUNCTION vault.request_secret_key(uuid,text,uuid),
      vault.decide_secret_request(uuid,text) TO myctx_vault;
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
