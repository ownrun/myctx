-- Who can read secret fields and files, and how an assistant gets approval.

CREATE FUNCTION vault.decide_secret_request(p_id uuid, p_action text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  a vault.secret_approvals%ROWTYPE;
BEGIN
  IF uid IS NULL OR NOT context.has_scope('console:full') THEN RETURN false; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text, 507));
  -- Acquire document and secret locks before the approval row, matching
  -- invalidation and consumption. Denial and revocation need no live document.
  IF p_action IN ('once','always') THEN
    PERFORM 1 FROM vault.secret_approvals r JOIN context.documents i ON i.id = r.document_id
      JOIN vault.secrets s ON s.document_id = i.id AND coalesce((s.key_versions ->> r.key_name)::integer,s.version) = r.secret_version
      WHERE r.id = p_id AND r.user_id = uid AND i.archived_at IS NULL
        AND s.data ? r.key_name AND context._document_access_for_user(i.id,uid) >= 1
      FOR SHARE OF i,s;
    IF NOT FOUND THEN
      PERFORM 1 FROM vault.secret_approvals r JOIN context.documents i ON i.id=r.document_id
        JOIN vault.files f ON f.document_id=i.id AND f.id=r.file_id
        WHERE r.id=p_id AND r.user_id=uid AND i.archived_at IS NULL
          AND f.is_secret AND f.archived_at IS NULL AND context._document_access_for_user(i.id,uid) >= 1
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
      WHERE g.user_id = uid AND g.document_id = a.document_id AND g.key_name IS NOT DISTINCT FROM a.key_name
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
$$;
GRANT EXECUTE ON FUNCTION vault.decide_secret_request(uuid,text) TO myctx_vault;

-- The request history also supplies the prompt budget after live rows are deleted.
-- Only allowlisted metadata is recorded. Never copy client JSON or either nonce.
CREATE FUNCTION vault.audit_secret_access(a vault.secret_approvals, event text) RETURNS void
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
  INSERT INTO mcp.auth_audit_log (occurred_at, user_id, action, actor, details)
  SELECT clock_timestamp(), a.user_id, 'secret.' || event,
    CASE WHEN event IN ('request','read') THEN 'mcp'
         WHEN event = 'invalidate' THEN 'system' ELSE 'console' END,
    jsonb_build_object('document_id',a.document_id,'key',a.key_name,'file_id',a.file_id,'version',a.secret_version,
      'issuer',g.issuer,'client_id',g.client_id,'audit_id',a.audit_id,
      'agent_id',CASE WHEN g.client_id <> 'external-as' THEN a.agent_id END,
      'expires_at',CASE WHEN a.decision <> 'always' THEN a.request_until END)
  FROM vault.agents g WHERE (g.user_id,g.agent_id) = (a.user_id,a.agent_id)
$$;

-- Only the name and ID are visible to a reader before approval.
CREATE FUNCTION context.secret_file_names(doc uuid) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce(jsonb_agg(jsonb_build_object('file_id',f.id,'filename',f.filename)
                            ORDER BY f.filename,f.id),'[]'::jsonb)
  FROM vault.files f JOIN context.documents i ON i.id=f.document_id
  WHERE i.id=doc AND i.archived_at IS NULL AND f.is_secret AND f.archived_at IS NULL
    AND context.has_scope('context:read') AND context.my_is_enabled()
    AND context._document_access_for_user(doc,context.acting_user_id()) >= 1
$$;
GRANT EXECUTE ON FUNCTION context.secret_file_names(uuid) TO myctx_user;

-- The gateway retains the validated sign-in and the grant ID server-side.
-- Locking and consuming here makes concurrent links compete for the same read.
CREATE FUNCTION vault.redeem_secret_file(
  p_file uuid, p_grant uuid
) RETURNS TABLE(filename text, mime_type text, external_uri text, external_size_bytes bigint, checksum text, data bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  client jsonb := nullif(current_setting('myctx.secret_client',true),'')::jsonb;
  a vault.secret_approvals;
BEGIN
  IF uid IS NULL OR NOT (context.has_scope('context:read') OR context.has_scope('vault:read'))
     OR to_timestamp((client->>'connection_until')::bigint) <= clock_timestamp()
     OR coalesce(client->>'binding','')='' THEN RETURN; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text,507));
  PERFORM 1 FROM context.documents i JOIN vault.files f ON f.document_id=i.id
    WHERE f.id=p_file AND f.is_secret AND f.archived_at IS NULL AND i.archived_at IS NULL
      AND context._document_access_for_user(i.id,uid) >= 1 FOR SHARE OF i,f;
  IF NOT FOUND THEN RETURN; END IF;
  SELECT r.* INTO a FROM vault.secret_approvals r JOIN vault.agents g USING(user_id,agent_id)
    JOIN vault.files f ON f.id=r.file_id AND f.document_id=r.document_id
    WHERE r.id=p_grant AND r.file_id=p_file AND r.user_id=uid AND r.agent_id=vault.secret_agent_id(uid,client)
      AND g.issuer=client->>'issuer' AND g.subject=client->>'subject' AND g.client_id=client->>'client_id'
      AND ((r.decision='always' AND g.client_id <> 'external-as') OR
           (r.decision='once' AND r.binding=client->>'binding'
            AND r.connection_until IS NOT DISTINCT FROM (client->>'connection_until')::bigint AND r.request_until>clock_timestamp()))
    FOR UPDATE OF r;
  IF NOT FOUND THEN RETURN; END IF;
  IF a.decision='once' THEN DELETE FROM vault.secret_approvals WHERE id=a.id; END IF;
  PERFORM vault.audit_secret_access(a,'read');
  RETURN QUERY SELECT f.filename,f.mime_type,f.external_uri,f.external_size_bytes,f.checksum,f.data
    FROM vault.files f WHERE f.id=p_file;
END;
$$;
GRANT EXECUTE ON FUNCTION vault.redeem_secret_file(uuid,uuid) TO myctx_vault;

CREATE FUNCTION context.document_has_secret(p_document_id uuid) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, context, vault AS $$
DECLARE
  v_uid UUID := context._acting_enabled_user_id();
BEGIN
  IF p_document_id IS NULL
     OR v_uid IS NULL
     OR NOT context.has_scope('context:read')
     OR context._document_access_for_user(p_document_id, v_uid) < 1 THEN
    RETURN FALSE;
  END IF;

  RETURN EXISTS (
    SELECT 1
    FROM vault.secrets s
    WHERE s.document_id = p_document_id
  ) OR EXISTS (
    SELECT FROM vault.files WHERE document_id = p_document_id AND is_secret
  );
END;
$$;
GRANT EXECUTE ON FUNCTION context.document_has_secret(uuid) TO myctx_user;

CREATE FUNCTION vault.log_approved_field(
  p_document_id uuid, p_version integer, p_space text, p_keys text[]
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context, vault AS $$
DECLARE
  v_pg_role   TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_caller_id UUID := context._acting_enabled_user_id();
  v_caller    TEXT := context.acting_user();
  v_app       TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason    TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
  v_keys      TEXT[];
  v_valid     BOOLEAN;
BEGIN
  IF p_document_id IS NULL
     OR p_space IS NULL
     OR p_version IS NULL
     OR v_caller_id IS NULL
     OR v_caller IS NULL
     OR NOT pg_catalog.has_schema_privilege(v_pg_role, 'vault', 'USAGE')
     OR NOT context.my_is_enabled()
     OR NOT (context.has_scope('context:read') OR context.has_scope('vault:read'))
     OR context._document_access_for_user(p_document_id, v_caller_id) < 1 THEN
    RAISE EXCEPTION 'permission denied for vault secret read audit'
      USING ERRCODE = '42501';
  END IF;

  SELECT (
    EXISTS (
      SELECT 1
      FROM context.documents i
      JOIN vault.secrets s ON s.document_id = i.id
      WHERE i.id = p_document_id AND s.version = p_version AND i.space = p_space
    )
    OR EXISTS (
      SELECT 1
      FROM vault.secret_versions sv
      WHERE sv.document_id = p_document_id
        AND sv.version = p_version
        AND sv.space = p_space
        AND sv.version >= context._secret_from_version_for_user(p_document_id, v_caller_id)
    )
  ) INTO v_valid;

  IF NOT COALESCE(v_valid, FALSE) THEN
    RAISE EXCEPTION 'permission denied for vault secret read audit'
      USING ERRCODE = '42501';
  END IF;

  v_keys := COALESCE(
    ARRAY(
      SELECT DISTINCT left(k, 128)
      FROM unnest(COALESCE(p_keys, '{}'::TEXT[])) AS k
      WHERE k IS NOT NULL
      ORDER BY left(k, 128)
      LIMIT 64
    ),
    '{}'::TEXT[]
  );

  INSERT INTO context.audit_log (
    table_name, action, document_id, document_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'vault.secrets',
    'READ',
    p_document_id,
    p_version,
    p_space,
    v_caller,
    v_app,
    v_reason,
    v_keys,
    NULL,
    jsonb_build_object('keys', COALESCE(to_jsonb(v_keys), '[]'::jsonb))
  );
END;
$$;

-- Only the approval function can call the inner writer on a notes-only
-- transaction. Keep the original Console audit API behind its vault gate.
CREATE FUNCTION vault.log_secret_read(
  p_document_id uuid, p_version integer, p_space text, p_keys text[]
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT context.has_scope('vault:read') THEN
    RAISE EXCEPTION 'permission denied for vault secret read audit' USING ERRCODE = '42501';
  END IF;
  PERFORM vault.log_approved_field(p_document_id,p_version,p_space,p_keys);
END;
$$;
GRANT EXECUTE ON FUNCTION vault.log_secret_read(uuid,integer,text,text[]) TO myctx_vault;

-- A retry can never create a request or pick up a different grant. Untrusted
-- clients include a token MAC in the identity. No secret data is stored here.
CREATE FUNCTION vault.request_secret_key(p_document uuid, p_key text, p_request uuid) RETURNS jsonb
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
  SELECT vault.request_secret_target(p_document,p_key,p_request,NULL)
$$;
GRANT EXECUTE ON FUNCTION vault.request_secret_key(uuid,text,uuid) TO myctx_vault;

CREATE FUNCTION vault.request_secret_target(
  p_document uuid, p_key text, p_request uuid, p_file uuid
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  identity_json jsonb := nullif(current_setting('myctx.secret_client', true), '')::jsonb;
  a vault.secret_approvals%ROWTYPE;
  aid text := vault.secret_agent_id(uid, identity_json);
  token_binding text := identity_json->>'binding';
  token_until bigint := (identity_json->>'connection_until')::bigint;
  hint text := nullif(current_setting('myctx.reported_name', true),'');
  v integer; snapshot integer;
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
     OR p_document IS NULL OR (p_key IS NULL) = (p_file IS NULL)
     OR char_length(p_key) NOT BETWEEN 1 AND 128 THEN
    RETURN denied;
  END IF;

  -- Serialize the per-user request budget, deduplication and consumption.
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text, 507));
  SELECT space INTO space_name FROM context.documents
    WHERE id = p_document AND archived_at IS NULL FOR SHARE;
  IF NOT FOUND OR NOT coalesce(context._document_access_for_user(p_document, uid) >= 1,false) THEN
    RETURN denied;
  END IF;
  IF p_file IS NULL THEN
    SELECT coalesce((key_versions ->> p_key)::integer,version),version INTO v,snapshot FROM vault.secrets WHERE document_id = p_document FOR SHARE;
  ELSE
    PERFORM 1 FROM vault.files WHERE id=p_file AND document_id=p_document AND is_secret
      AND archived_at IS NULL FOR SHARE;
    IF NOT FOUND THEN RETURN denied; END IF;
  END IF;

  -- Only a fresh read can reuse an installation grant. A retry nonce can
  -- never move to another token or fall back to a different approval.
  SELECT r.* INTO a FROM vault.secret_approvals r
    JOIN vault.agents g USING (user_id,agent_id)
    WHERE r.user_id = uid AND r.agent_id = aid AND r.document_id = p_document AND r.key_name IS NOT DISTINCT FROM p_key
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
    INSERT INTO vault.secret_approvals(user_id,document_id,agent_id,binding,connection_until,
      key_name,secret_version,request_until,file_id)
    VALUES (uid,p_document,aid,token_binding,token_until,p_key,v,deadline,p_file) RETURNING * INTO a;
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
  SELECT data -> p_key INTO result FROM vault.secrets WHERE document_id = p_document AND version = snapshot;
  IF result IS NULL THEN RETURN denied; END IF;
  IF a.decision = 'once' THEN
    DELETE FROM vault.secret_approvals WHERE id = a.id;
  END IF;
  PERFORM vault.log_approved_field(p_document,snapshot,space_name,ARRAY[p_key]);
  PERFORM vault.audit_secret_access(a,'read');
  RETURN jsonb_build_object('status','approved','key',p_key,'value',result);
END;
$$;
GRANT EXECUTE ON FUNCTION vault.request_secret_target(uuid,text,uuid,uuid) TO myctx_vault;

CREATE FUNCTION vault.secret_reads(
  p_document uuid, p_console text
) RETURNS TABLE(read_at timestamp with time zone, person text, keys text[], filename text, in_console boolean, agent_id text, agent_name text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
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
           AND h.changed_at <= l.changed_at ORDER BY h.changed_at DESC LIMIT 1), l.changed_by), l.changed_fields, NULL::text, true, NULL::text, NULL::text
     FROM me JOIN context.audit_log l ON l.changed_at >= me.since
     WHERE l.document_id = p_document AND l.table_name = 'vault.secrets' AND l.action = 'READ'
       AND l.actor_app = p_console
     ORDER BY l.changed_at DESC LIMIT 50)
    UNION ALL
    (SELECT e.occurred_at, u.username, CASE WHEN e.details->>'file_id' IS NULL THEN ARRAY[e.details->>'key'] END,
       f.filename, false, e.details->>'agent_id', g.default_name
     FROM me JOIN mcp.auth_audit_log e ON e.occurred_at >= me.since
     JOIN context.users u ON u.id = e.user_id
     LEFT JOIN vault.agents g ON g.user_id = e.user_id AND g.agent_id = e.details->>'agent_id'
     LEFT JOIN vault.files f ON f.id = (e.details->>'file_id')::uuid AND f.document_id = p_document
     WHERE e.action = 'secret.read' AND coalesce(e.details->>'document_id', e.details->>'item_id') = p_document::text
       AND NOT EXISTS (SELECT FROM mcp.approval_audit_corrections c WHERE c.event_id = e.id)
     ORDER BY e.occurred_at DESC LIMIT 50)
  ) reads(read_at,person,keys,filename,in_console,agent_id,agent_name) ORDER BY read_at DESC LIMIT 50
$$;
GRANT EXECUTE ON FUNCTION vault.secret_reads(uuid,text) TO myctx_vault;

-- The server checks its key before it knows any person. NULL stands for a value that is not encrypted.
CREATE FUNCTION mcp.secret_key_ids() RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT DISTINCT substring(f.value #>> '{}' FROM '^v1:([0-9a-f]{16}):[A-Za-z0-9_-]+$')
  FROM (SELECT data FROM vault.secrets UNION ALL SELECT data FROM vault.secret_versions) s
  CROSS JOIN LATERAL jsonb_each(s.data) f;
$$;
GRANT EXECUTE ON FUNCTION mcp.secret_key_ids() TO myctx_mcp;

CREATE FUNCTION context.secret_field_names(doc uuid) RETURNS text[]
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce(array_agg(k ORDER BY k),'{}')
  FROM vault.secrets s JOIN context.documents i ON i.id=s.document_id
  CROSS JOIN LATERAL jsonb_object_keys(s.data) AS k
  WHERE i.id=doc AND i.archived_at IS NULL
    AND context.has_scope('context:read') AND context.my_is_enabled()
    AND context._document_access_for_user(doc,context.acting_user_id()) >= 1
$$;
GRANT EXECUTE ON FUNCTION context.secret_field_names(uuid) TO myctx_user;

-- vault.secrets
GRANT SELECT, INSERT, UPDATE ON vault.secrets TO myctx_vault;
CREATE POLICY rls_vault_secrets_insert ON vault.secrets FOR INSERT
  WITH CHECK (context.my_is_enabled()
              AND has_schema_privilege(CURRENT_USER, 'vault', 'USAGE')
              AND context.my_document_access(document_id) >= 2);
CREATE POLICY rls_vault_secrets_scope_insert ON vault.secrets AS RESTRICTIVE FOR INSERT
  WITH CHECK (context.has_scope('vault:write'));
CREATE POLICY rls_vault_secrets_scope_select ON vault.secrets AS RESTRICTIVE FOR SELECT
  USING (context.has_scope('vault:read'));
CREATE POLICY rls_vault_secrets_scope_update ON vault.secrets AS RESTRICTIVE FOR UPDATE
  USING (context.has_scope('vault:write'))
  WITH CHECK (context.has_scope('vault:write'));
CREATE POLICY rls_vault_secrets_select ON vault.secrets FOR SELECT
  USING (context.my_is_enabled()
         AND has_schema_privilege(CURRENT_USER, 'vault', 'USAGE')
         AND context.my_document_access(document_id) >= 1);
CREATE POLICY rls_vault_secrets_update ON vault.secrets FOR UPDATE
  USING (context.my_is_enabled()
         AND has_schema_privilege(CURRENT_USER, 'vault', 'USAGE')
         AND context.my_document_access(document_id) >= 2)
  WITH CHECK (context.my_is_enabled()
              AND has_schema_privilege(CURRENT_USER, 'vault', 'USAGE')
              AND context.my_document_access(document_id) >= 2);
-- Keep file permissions intact. Direct secret access belongs to the Console.
CREATE POLICY secrets_console ON vault.secrets AS RESTRICTIVE
  USING (context.has_scope('console:full'))
  WITH CHECK (context.has_scope('console:full'));

-- vault.secret_versions
GRANT SELECT ON vault.secret_versions TO myctx_vault;
CREATE POLICY rls_vault_secret_versions_scope_select ON vault.secret_versions AS RESTRICTIVE FOR SELECT
  USING (context.has_scope('vault:read'));
CREATE POLICY rls_vault_secret_versions_select ON vault.secret_versions FOR SELECT
  USING (context.my_is_enabled()
         AND has_schema_privilege(CURRENT_USER, 'vault', 'USAGE')
         AND context.my_document_access(document_id) >= 1
         AND version >= context.my_secret_from_version(document_id));
CREATE POLICY history_console ON vault.secret_versions AS RESTRICTIVE
  USING (context.has_scope('console:full'));
-- my_document_added_at takes the earliest surviving grant, using the later
-- of membership and link time for each circle. Keep the version floors too.
CREATE POLICY history_start ON vault.secret_versions AS RESTRICTIVE FOR SELECT
  USING (changed_at >= context.my_document_added_at(document_id));

-- vault.secret_approvals
GRANT SELECT ON vault.secret_approvals TO myctx_vault;
CREATE POLICY review_own ON vault.secret_approvals FOR SELECT
  USING (context.has_scope('console:full') AND context.my_is_enabled() AND user_id = context.acting_user_id());

-- mcp.approval_binding_key
GRANT SELECT ON mcp.approval_binding_key TO myctx_mcp;

-- mcp.approval_audit_corrections
GRANT SELECT ON mcp.approval_audit_corrections TO myctx_mcp;

CREATE FUNCTION context.trg_vault_secrets_before_write() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, context AS $$
DECLARE
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  IF TG_OP = 'INSERT' THEN
    NEW.version    := 1;
    NEW.updated_by := v_actor;
    NEW.updated_at := now();
  ELSE
    NEW.document_id := OLD.document_id;
    IF NEW.data IS DISTINCT FROM OLD.data THEN
      NEW.version    := OLD.version + 1;
      NEW.updated_by := v_actor;
      NEW.updated_at := now();
    ELSE
      NEW.version    := OLD.version;
      NEW.updated_by := OLD.updated_by;
      NEW.updated_at := OLD.updated_at;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_vault_secrets_before_write BEFORE INSERT OR UPDATE ON vault.secrets
  FOR EACH ROW EXECUTE FUNCTION context.trg_vault_secrets_before_write();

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
    WHEN 'document_members' THEN doc := OLD.document_id; member := OLD.user_id;
    WHEN 'document_circles' THEN doc := OLD.document_id;
    WHEN 'circle_members' THEN group_name := OLD.circle; member := OLD.user_id;
    WHEN 'circles' THEN group_name := OLD.name;
    WHEN 'secrets' THEN doc := OLD.document_id;
  END CASE;
  IF doc IS NULL THEN
    PERFORM i.id FROM context.documents i JOIN context.document_circles ic ON ic.document_id = i.id
      WHERE ic.circle = group_name ORDER BY i.id FOR UPDATE OF i;
  ELSIF TG_TABLE_NAME <> 'secrets' THEN
    PERFORM 1 FROM context.documents WHERE id = doc FOR UPDATE;
  END IF;
  FOR a IN DELETE FROM vault.secret_approvals r
    WHERE (r.document_id = doc OR (group_name IS NOT NULL AND EXISTS (
        SELECT FROM context.document_circles ic WHERE ic.document_id = r.document_id AND ic.circle = group_name)))
      AND (member IS NULL OR r.user_id = member)
      AND ((TG_TABLE_NAME = 'secrets' AND r.file_id IS NULL) OR vault.agent_lost_document(r.user_id,r.agent_id,r.document_id))
    RETURNING *
  LOOP
    PERFORM vault.audit_secret_access(a,'invalidate');
  END LOOP;
  RETURN NULL;
END;
$$;
CREATE TRIGGER retire_secret_access AFTER DELETE OR UPDATE OF document_id, user_id ON context.document_members
  FOR EACH ROW EXECUTE FUNCTION vault.retire_secret_access();
CREATE TRIGGER retire_secret_access AFTER DELETE OR UPDATE OF document_id, circle ON context.document_circles
  FOR EACH ROW EXECUTE FUNCTION vault.retire_secret_access();
CREATE TRIGGER retire_secret_access AFTER DELETE OR UPDATE OF circle, user_id ON context.circle_members
  FOR EACH ROW EXECUTE FUNCTION vault.retire_secret_access();
CREATE TRIGGER retire_secret_access AFTER UPDATE OF archived_at ON context.circles
  FOR EACH ROW
  WHEN (old.archived_at IS NULL AND new.archived_at IS NOT NULL)
  EXECUTE FUNCTION vault.retire_secret_access();
CREATE TRIGGER retire_deleted_secret_access AFTER DELETE ON vault.secrets
  FOR EACH ROW EXECUTE FUNCTION vault.retire_secret_access();

-- A persistent decision resolves pending requests from other tokens of
-- this exact account and client. Their nonces must fail, never redeem it.
CREATE FUNCTION vault.close_pending_siblings() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE a vault.secret_approvals;
BEGIN
  FOR a IN DELETE FROM vault.secret_approvals p
    WHERE p.decision = 'pending' AND p.user_id = NEW.user_id AND p.agent_id = NEW.agent_id
      AND p.document_id = NEW.document_id AND p.key_name IS NOT DISTINCT FROM NEW.key_name
      AND p.file_id IS NOT DISTINCT FROM NEW.file_id
      AND p.secret_version IS NOT DISTINCT FROM NEW.secret_version
    RETURNING *
  LOOP
    PERFORM vault.audit_secret_access(a,'invalidate');
  END LOOP;
  RETURN NULL;
END;
$$;
CREATE TRIGGER close_pending_siblings AFTER UPDATE OF decision ON vault.secret_approvals
  FOR EACH ROW
  WHEN (new.decision = 'always')
  EXECUTE FUNCTION vault.close_pending_siblings();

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
CREATE TRIGGER retire_file_access BEFORE DELETE ON vault.files
  FOR EACH ROW
  WHEN (old.is_secret)
  EXECUTE FUNCTION vault.retire_file_access();
CREATE TRIGGER retire_updated_file_access AFTER UPDATE ON vault.files
  FOR EACH ROW
  WHEN (old.is_secret)
  EXECUTE FUNCTION vault.retire_file_access();

CREATE FUNCTION vault.track_key_versions() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP = 'INSERT' OR NEW.version <> OLD.version THEN NEW.updated_at := clock_timestamp(); END IF;
  IF TG_OP = 'INSERT' THEN
    NEW.key_versions := NULL;
  ELSIF NEW.version = OLD.version THEN
    NEW.key_versions := OLD.key_versions;
  ELSE
    SELECT jsonb_object_agg(k, CASE
      WHEN (OLD.data -> k) IS NOT DISTINCT FROM (NEW.data -> k)
        THEN coalesce((OLD.key_versions ->> k)::integer, OLD.version)
      ELSE NEW.version END)
    INTO NEW.key_versions FROM jsonb_object_keys(NEW.data) AS k;
  END IF;
  RETURN NEW;
END;
$$;
-- Runs after trg_vault_secrets_before_write assigns the snapshot version.
CREATE TRIGGER version_secret_keys BEFORE INSERT OR UPDATE ON vault.secrets
  FOR EACH ROW EXECUTE FUNCTION vault.track_key_versions();

-- Whole-object deletion and ACL changes still retire access as before.
-- An edit only retires the keys that changed, including pending requests.
CREATE FUNCTION vault.retire_changed_keys() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE a vault.secret_approvals;
BEGIN
  FOR a IN DELETE FROM vault.secret_approvals r
    WHERE r.document_id = OLD.document_id AND r.file_id IS NULL
      AND (OLD.data -> r.key_name) IS DISTINCT FROM (NEW.data -> r.key_name)
    RETURNING *
  LOOP
    PERFORM vault.audit_secret_access(a,'invalidate');
  END LOOP;
  RETURN NULL;
END;
$$;
CREATE TRIGGER retire_secret_access AFTER UPDATE ON vault.secrets
  FOR EACH ROW
  WHEN (old.version IS DISTINCT FROM new.version)
  EXECUTE FUNCTION vault.retire_changed_keys();
