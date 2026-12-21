-- Ordinary file reads, metadata, page search and previously issued links all
-- pass through vault.files RLS. Only the Console can change classification.
ALTER TABLE vault.files ADD COLUMN is_secret boolean NOT NULL DEFAULT false;
ALTER TABLE mcp.blob_uploads ADD COLUMN is_secret boolean NOT NULL DEFAULT false;
CREATE POLICY secret_files_select ON vault.files AS RESTRICTIVE FOR SELECT
  USING (NOT is_secret OR context.has_scope('console:full'));
CREATE POLICY secret_files_insert ON vault.files AS RESTRICTIVE FOR INSERT
  WITH CHECK (NOT is_secret OR context.has_scope('console:full'));
CREATE POLICY secret_files_update ON vault.files AS RESTRICTIVE FOR UPDATE
  USING (NOT is_secret OR context.has_scope('console:full'))
  WITH CHECK (NOT is_secret OR context.has_scope('console:full'));

-- A file and a field are disjoint targets, even if their names coincide.
-- A replacement gets a new UUID. In-place changes retire outstanding grants.
ALTER TABLE vault.secret_approvals
  ADD COLUMN file_id uuid REFERENCES vault.files(id),
  ALTER COLUMN key_name DROP NOT NULL,
  DROP CONSTRAINT approval_requires_version,
  ADD CONSTRAINT approval_target CHECK (
    (file_id IS NULL AND key_name IS NOT NULL AND (decision = 'pending' OR secret_version IS NOT NULL))
    OR (file_id IS NOT NULL AND key_name IS NULL AND secret_version IS NULL));
CREATE INDEX secret_approvals_file ON vault.secret_approvals(file_id) WHERE file_id IS NOT NULL;
CREATE INDEX secret_files_item ON vault.files(item_id) WHERE is_secret;

CREATE FUNCTION vault.retire_file_access() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE a vault.secret_approvals;
BEGIN
  FOR a IN DELETE FROM vault.secret_approvals WHERE file_id = OLD.id RETURNING *
  LOOP
    PERFORM vault.audit_secret_access(a,'invalidate');
  END LOOP;
  RETURN OLD;
END;
$$;
REVOKE ALL ON FUNCTION vault.retire_file_access() FROM PUBLIC;
CREATE TRIGGER retire_file_access BEFORE UPDATE OR DELETE ON vault.files
  FOR EACH ROW WHEN (OLD.is_secret) EXECUTE FUNCTION vault.retire_file_access();

-- Only the name and ID are visible to a reader before approval.
CREATE FUNCTION context.secret_file_names(doc uuid) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce(jsonb_agg(jsonb_build_object('file_id',f.id,'filename',f.filename)
                            ORDER BY f.filename,f.id),'[]'::jsonb)
  FROM vault.files f JOIN context.items i ON i.id=f.item_id
  WHERE i.id=doc AND i.archived_at IS NULL AND f.is_secret AND f.archived_at IS NULL
    AND context.has_scope('context:read') AND context.my_is_enabled()
    AND context._item_access_for_user(doc,context.acting_user_id()) >= 1
$$;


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
  ) OR EXISTS (
    SELECT FROM vault.files WHERE item_id = p_item_id AND is_secret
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
    jsonb_build_object('item_id',a.item_id,'key',a.key_name,'file_id',a.file_id,'version',a.secret_version,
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
      AND p.item_id = NEW.item_id AND p.key_name IS NOT DISTINCT FROM NEW.key_name
      AND p.file_id IS NOT DISTINCT FROM NEW.file_id
      AND p.secret_version IS NOT DISTINCT FROM NEW.secret_version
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
      AND ((TG_TABLE_NAME = 'secrets' AND r.file_id IS NULL) OR vault.agent_lost_item(r.user_id,r.agent_id,r.item_id))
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
    IF NOT FOUND THEN
      PERFORM 1 FROM vault.secret_approvals r JOIN context.items i ON i.id=r.item_id
        JOIN vault.files f ON f.item_id=i.id AND f.id=r.file_id
        WHERE r.id=p_id AND r.user_id=uid AND i.archived_at IS NULL
          AND f.is_secret AND f.archived_at IS NULL AND context._item_access_for_user(i.id,uid) >= 1
        FOR SHARE OF i,f;
      IF NOT FOUND THEN RETURN false; END IF;
    END IF;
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
      WHERE g.user_id = uid AND g.item_id = a.item_id AND g.key_name IS NOT DISTINCT FROM a.key_name
        AND g.file_id IS NOT DISTINCT FROM a.file_id
        AND g.secret_version IS NOT DISTINCT FROM a.secret_version AND g.decision = 'always'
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

CREATE OR REPLACE FUNCTION vault.request_secret_target(p_item uuid, p_key text, p_request uuid, p_file uuid)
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
     OR token_until IS NULL OR p_item IS NULL OR (p_key IS NULL) = (p_file IS NULL)
     OR char_length(p_key) NOT BETWEEN 1 AND 128 THEN
    RETURN denied;
  END IF;

  -- Serialize the per-user request budget, deduplication and consumption.
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text, 507));
  SELECT space INTO space_name FROM context.items
    WHERE id = p_item AND archived_at IS NULL FOR SHARE;
  IF NOT FOUND OR NOT coalesce(context._item_access_for_user(p_item, uid) >= 1,false) THEN
    RETURN denied;
  END IF;
  IF p_file IS NULL THEN
    SELECT version INTO v FROM vault.secrets WHERE item_id = p_item FOR SHARE;
  ELSE
    PERFORM 1 FROM vault.files WHERE id=p_file AND item_id=p_item AND is_secret
      AND archived_at IS NULL FOR SHARE;
    IF NOT FOUND THEN RETURN denied; END IF;
  END IF;

  -- Only a fresh read can reuse an installation grant. A retry nonce can
  -- never move to another token or fall back to a different approval.
  SELECT r.* INTO a FROM vault.secret_approvals r
    JOIN vault.agents g USING (user_id,agent_id)
    WHERE r.user_id = uid AND r.agent_id = aid AND r.item_id = p_item AND r.key_name IS NOT DISTINCT FROM p_key
      AND r.file_id IS NOT DISTINCT FROM p_file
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
      key_name,secret_version,request_until,file_id)
    VALUES (uid,p_item,aid,token_binding,token_until,p_key,v,deadline,p_file) RETURNING * INTO a;
    PERFORM vault.audit_secret_access(a,'request');
  END IF;
  IF a.decision = 'pending' THEN
    RETURN jsonb_build_object('status','pending','request_id',a.request_id,
                               'review_id',a.id,'expires_at',a.request_until);
  END IF;
  -- Reserve no bytes here. The short-lived download must still find this
  -- exact grant when the caller actually starts the transfer.
  IF p_file IS NOT NULL THEN
    RETURN jsonb_build_object('status','approved','grant_id',a.id);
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

CREATE OR REPLACE FUNCTION vault.request_secret_key(p_item uuid,p_key text,p_request uuid)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT vault.request_secret_target(p_item,p_key,p_request,NULL)
$$;

-- The gateway retains the validated sign-in and the grant ID server-side.
-- Locking and consuming here makes concurrent links compete for the same read.
CREATE FUNCTION vault.redeem_secret_file(p_file uuid,p_grant uuid)
RETURNS TABLE(filename text,mime_type text,external_uri text,external_size_bytes bigint,checksum text,data bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  client jsonb := nullif(current_setting('myctx.secret_client',true),'')::jsonb;
  a vault.secret_approvals;
BEGIN
  IF uid IS NULL OR NOT (context.has_scope('context:read') OR context.has_scope('vault:read'))
     OR NOT coalesce(to_timestamp((client->>'connection_until')::bigint) > clock_timestamp(),false)
     OR coalesce(client->>'binding','')='' THEN RETURN; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text,507));
  PERFORM 1 FROM context.items i JOIN vault.files f ON f.item_id=i.id
    WHERE f.id=p_file AND f.is_secret AND f.archived_at IS NULL AND i.archived_at IS NULL
      AND context._item_access_for_user(i.id,uid) >= 1 FOR SHARE OF i,f;
  IF NOT FOUND THEN RETURN; END IF;
  SELECT r.* INTO a FROM vault.secret_approvals r JOIN vault.agents g USING(user_id,agent_id)
    JOIN vault.files f ON f.id=r.file_id AND f.item_id=r.item_id
    WHERE r.id=p_grant AND r.file_id=p_file AND r.user_id=uid AND r.agent_id=vault.secret_agent_id(uid,client)
      AND g.issuer=client->>'issuer' AND g.subject=client->>'subject' AND g.client_id=client->>'client_id'
      AND ((r.decision='always' AND g.client_id <> 'external-as') OR
           (r.decision='once' AND r.binding=client->>'binding'
            AND r.connection_until=(client->>'connection_until')::bigint AND r.request_until>clock_timestamp()))
    FOR UPDATE OF r;
  IF NOT FOUND THEN RETURN; END IF;
  IF a.decision='once' THEN DELETE FROM vault.secret_approvals WHERE id=a.id; END IF;
  PERFORM vault.audit_secret_access(a,'read');
  RETURN QUERY SELECT f.filename,f.mime_type,f.external_uri,f.external_size_bytes,f.checksum,f.data
    FROM vault.files f WHERE f.id=p_file;
END;
$$;

REVOKE ALL ON FUNCTION context.secret_file_names(uuid),vault.request_secret_target(uuid,text,uuid,uuid),
  vault.redeem_secret_file(uuid,uuid) FROM PUBLIC;
ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_secret_files;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context.grant_roles_before_secret_files();
  IF to_regrole('myctx_user') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION context.secret_file_names(uuid) TO myctx_user;
  END IF;
  IF to_regrole('myctx_vault') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION vault.request_secret_target(uuid,text,uuid,uuid),
      vault.redeem_secret_file(uuid,uuid) TO myctx_vault;
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
