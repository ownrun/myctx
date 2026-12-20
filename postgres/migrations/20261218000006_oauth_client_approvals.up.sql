-- The request function already compares issuer, subject and client ID,
-- ignoring only the token binding and its expiry on fresh reads.
-- Changing the identity used for persistent grants requires a fresh decision.
-- Never transfer a narrower consent, even if a previous review link is open.
LOCK TABLE vault.secret_approvals IN ACCESS EXCLUSIVE MODE;
SELECT vault.audit_secret_access(a, CASE WHEN decision = 'pending' THEN 'deny' ELSE 'revoke' END)
  FROM vault.secret_approvals a WHERE decision IN ('pending','always');
DELETE FROM vault.secret_approvals WHERE decision IN ('pending','always');
ALTER TABLE vault.secret_approvals
  DROP CONSTRAINT secret_approvals_bound,
  ADD CONSTRAINT secret_approvals_bound CHECK (
    coalesce(client->>'binding','') <> '' AND
    CASE WHEN decision = 'always' THEN
      expires_at IS NULL AND coalesce(client->>'client_id','') NOT IN ('','external-as')
    ELSE expires_at IS NOT NULL AND expires_at = request_until END
  );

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
