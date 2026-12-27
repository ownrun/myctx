-- Who can read secret fields and files, and how an assistant gets approval.

-- Lock the current version of a secret, so that nobody can replace, remove or unprotect it until the
-- end of the transaction. Returns its document, or NULL if this person cannot ask for it.
-- Everyone locks the document, then the version, then the entry, so nobody waits in a circle.
CREATE FUNCTION vault.lock_secret(p_version uuid, uid uuid) RETURNS uuid
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE doc uuid;
BEGIN
  SELECT i.id INTO doc FROM vault.file_versions v JOIN vault.entries e ON e.id = v.entry_id
    JOIN context.documents i ON i.id = e.document_id
    WHERE v.id = p_version AND v.replaced_at IS NULL AND e.is_secret AND e.archived_at IS NULL
      AND i.archived_at IS NULL AND context._document_access_for_user(i.id,uid) >= 1
    FOR SHARE OF i,v,e;
  IF FOUND THEN RETURN doc; END IF;
  SELECT i.id INTO doc FROM vault.field_versions v JOIN vault.entries e ON e.id = v.entry_id
    JOIN context.documents i ON i.id = e.document_id
    WHERE v.id = p_version AND v.replaced_at IS NULL AND e.archived_at IS NULL
      AND i.archived_at IS NULL AND context._document_access_for_user(i.id,uid) >= 1
    FOR SHARE OF i,v,e;
  RETURN doc;
END;
$$;

CREATE FUNCTION vault.decide_secret_request(p_id uuid, p_action text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  a vault.secret_approvals%ROWTYPE;
BEGIN
  IF uid IS NULL OR NOT context.has_scope('console:full') THEN RETURN false; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text, 507));
  -- Lock the secret before the approval row, like invalidation and consumption. Denial and
  -- revocation need no live document.
  IF p_action IN ('once','always') AND vault.lock_secret(
    (SELECT coalesce(file_id,field_id) FROM vault.secret_approvals WHERE id = p_id AND user_id = uid), uid) IS NULL
  THEN RETURN false; END IF;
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
      WHERE g.user_id = uid AND (g.file_id = a.file_id OR g.field_id = a.field_id)
        AND g.decision = 'always' AND g.agent_id = a.agent_id
    )
  ) THEN RETURN false; END IF;
  IF a.request_until <= clock_timestamp() THEN RETURN false; END IF;
  UPDATE vault.secret_approvals SET decision = p_action, granted_at = clock_timestamp()
    WHERE id = a.id RETURNING * INTO a;
  PERFORM vault.audit_secret_access(a,p_action);
  RETURN true;
END;
$$;
GRANT EXECUTE ON FUNCTION vault.decide_secret_request(uuid, text) TO myctx_user;

-- The request history also supplies the prompt budget after live rows are deleted.
-- Only allowlisted metadata is recorded. Never copy client JSON or either nonce.
CREATE FUNCTION vault.audit_secret_access(a vault.secret_approvals, event text) RETURNS void
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
  INSERT INTO mcp.auth_audit_log (occurred_at, user_id, action, actor, details)
  SELECT clock_timestamp(), a.user_id, 'secret.' || event,
    CASE WHEN event IN ('request','read') THEN 'mcp'
         WHEN event = 'invalidate' THEN 'system' ELSE 'console' END,
    jsonb_build_object('document_id',a.document_id,'key',a.key_name,'field_id',a.field_id,'file_id',a.file_id,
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
  FROM vault.file_versions f JOIN vault.entries e ON e.id=f.entry_id JOIN context.documents i ON i.id=e.document_id
  WHERE i.id=doc AND i.archived_at IS NULL AND e.is_secret AND e.archived_at IS NULL AND f.replaced_at IS NULL
    AND context.has_scope('context:read') AND context.my_is_enabled()
    AND context._document_access_for_user(doc,context.acting_user_id()) >= 1
$$;
GRANT EXECUTE ON FUNCTION context.secret_file_names(uuid) TO myctx_user;

-- The gateway retains the validated sign-in and the grant ID server-side.
-- Locking and consuming here makes concurrent links compete for the same read.
CREATE FUNCTION vault.redeem_secret_file(
  p_file uuid, p_grant uuid
) RETURNS TABLE (
  filename context.upload_filename, mime_type context.mime_type, size_bytes bigint, checksum text, uri text, data bytea
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  client jsonb := nullif(current_setting('myctx.secret_client',true),'')::jsonb;
  doc uuid;
  a vault.secret_approvals;
BEGIN
  IF uid IS NULL OR NOT (context.has_scope('context:read') OR context.has_scope('vault:read'))
     OR to_timestamp((client->>'connection_until')::bigint) <= clock_timestamp()
     OR coalesce(client->>'binding','')='' THEN RETURN; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text,507));
  doc := vault.lock_secret(p_file,uid);
  IF doc IS NULL THEN RETURN; END IF;
  SELECT r.* INTO a FROM vault.secret_approvals r JOIN vault.agents g USING(user_id,agent_id)
    WHERE r.id=p_grant AND r.file_id=p_file AND r.document_id=doc AND r.user_id=uid AND r.agent_id=vault.secret_agent_id(uid,client)
      AND g.issuer=client->>'issuer' AND g.subject=client->>'subject' AND g.client_id=client->>'client_id'
      AND ((r.decision='always' AND g.client_id <> 'external-as') OR
           (r.decision='once' AND r.binding=client->>'binding'
            AND r.connection_until IS NOT DISTINCT FROM (client->>'connection_until')::bigint AND r.request_until>clock_timestamp()))
    FOR UPDATE OF r;
  IF NOT FOUND THEN RETURN; END IF;
  IF a.decision='once' THEN DELETE FROM vault.secret_approvals WHERE id=a.id; END IF;
  PERFORM vault.audit_secret_access(a,'read');
  RETURN QUERY SELECT f.filename,f.mime_type,f.size_bytes,f.checksum::text,b.uri,b.data
    FROM vault.file_versions f JOIN vault.blobs b ON b.sha256=f.checksum WHERE f.id=p_file;
END;
$$;
GRANT EXECUTE ON FUNCTION vault.redeem_secret_file(uuid, uuid) TO myctx_user;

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

  RETURN EXISTS (SELECT FROM vault.entries WHERE document_id = p_document_id AND is_secret AND archived_at IS NULL);
END;
$$;
GRANT EXECUTE ON FUNCTION context.document_has_secret(uuid) TO myctx_user;

-- Record in the history of a document that someone opened versions of secrets. Never the values.
CREATE FUNCTION vault.log_opened(p_versions uuid[]) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  app text := coalesce(nullif(btrim(current_setting('myctx.actor', true)), ''),
                       nullif(btrim(current_setting('application_name', true)), ''));
  reason text := nullif(btrim(current_setting('myctx.reason', true)), '');
  doc uuid;
  doc_space text;
  names text[];
BEGIN
  SELECT d.id, d.space, coalesce(array_agg(e.name ORDER BY e.name) FILTER (WHERE e.kind = 'field'), '{}')
    INTO doc, doc_space, names
    FROM (
      SELECT entry_id, replaced_at FROM vault.file_versions WHERE id = ANY(p_versions)
      UNION ALL
      SELECT entry_id, replaced_at FROM vault.field_versions WHERE id = ANY(p_versions)
    ) v JOIN vault.entries e ON e.id = v.entry_id JOIN context.documents d ON d.id = e.document_id
    WHERE e.is_secret
      AND (context.has_scope('context:read') OR context.has_scope('vault:read'))
      AND context._document_access_for_user(d.id, uid) >= 1
      -- NULL if the version is current and the entry was not removed.
      AND coalesce(least(v.replaced_at, e.archived_at) >= context._document_added_at_for_user(d.id, uid), true)
    GROUP BY d.id, d.space HAVING count(*) = cardinality(p_versions);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'permission denied for vault secret read audit'
      USING ERRCODE = '42501', DETAIL = 'vault_access_denied';
  END IF;
  INSERT INTO context.audit_log (
    table_name, action, document_id, space, changed_by, actor_app, change_reason, changed_fields, new_data
  )
  VALUES ('vault.entries', 'READ', doc, doc_space, uid, app, reason, names, jsonb_build_object('versions', p_versions));
END;
$$;

-- Only the function that checks approvals can call the inner writer for an assistant.
CREATE FUNCTION vault.log_secret_read(p_versions uuid[]) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT context.has_scope('console:full') THEN
    RAISE EXCEPTION 'permission denied for vault secret read audit' USING ERRCODE = '42501', DETAIL = 'vault_access_denied';
  END IF;
  PERFORM vault.log_opened(p_versions);
END;
$$;
GRANT EXECUTE ON FUNCTION vault.log_secret_read(uuid[]) TO myctx_user;

-- A viewer loads one file with many requests, so count those of 10 minutes as one. Other files
-- are not recorded. This runs as the caller, so it does not tell whether a hidden file exists.
CREATE FUNCTION vault.log_secret_file_read(p_file uuid) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context.acting_user_id();
  doc uuid;
  secret boolean;
BEGIN
  SELECT e.document_id, e.is_secret INTO doc, secret
    FROM vault.file_versions f JOIN vault.entries e ON e.id = f.entry_id WHERE f.id = p_file;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'permission denied for vault secret read audit' USING ERRCODE = '42501', DETAIL = 'vault_access_denied';
  ELSIF NOT secret THEN
    RETURN;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(concat(uid, p_file), 508));
  IF NOT EXISTS (
    SELECT FROM context.audit_log
    WHERE document_id = doc AND changed_at > clock_timestamp() - interval '10 minutes'
      AND table_name = 'vault.entries' AND action = 'READ' AND changed_by = uid
      AND new_data -> 'versions' ? p_file::text
  ) THEN
    PERFORM vault.log_secret_read(ARRAY[p_file]);
  END IF;
END;
$$;
GRANT EXECUTE ON FUNCTION vault.log_secret_file_read(uuid) TO myctx_user;

-- A retry can never create a request or pick up a different grant. Untrusted
-- clients include a token MAC in the identity. No secret data is stored here.
CREATE FUNCTION vault.request_secret_key(p_document uuid, p_key text, p_request uuid) RETURNS jsonb
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
  SELECT vault.request_secret_target(p_document,p_key,p_request,NULL)
$$;
GRANT EXECUTE ON FUNCTION vault.request_secret_key(uuid, text, uuid) TO myctx_user;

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
  field uuid;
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
  PERFORM 1 FROM context.documents
    WHERE id = p_document AND archived_at IS NULL FOR SHARE;
  IF NOT FOUND OR NOT coalesce(context._document_access_for_user(p_document, uid) >= 1,false) THEN
    RETURN denied;
  END IF;
  IF p_file IS NOT NULL THEN
    IF vault.lock_secret(p_file, uid) IS DISTINCT FROM p_document THEN RETURN denied; END IF;
  ELSE
    -- A field that does not exist gets the same answer as one that does. Saves lock the document too.
    SELECT v.id INTO field FROM vault.field_versions v JOIN vault.entries e ON e.id = v.entry_id
      WHERE e.document_id = p_document AND e.name = p_key AND e.archived_at IS NULL AND v.replaced_at IS NULL
      FOR SHARE OF v,e;
  END IF;

  -- Only a fresh read can reuse an installation grant. A retry nonce can
  -- never move to another token or fall back to a different approval.
  SELECT r.* INTO a FROM vault.secret_approvals r
    JOIN vault.agents g USING (user_id,agent_id)
    WHERE r.user_id = uid AND r.agent_id = aid AND r.document_id = p_document AND r.key_name IS NOT DISTINCT FROM p_key
      AND r.file_id IS NOT DISTINCT FROM p_file AND r.field_id IS NOT DISTINCT FROM field
      AND g.issuer = identity_json->>'issuer' AND g.subject = identity_json->>'subject'
      AND g.client_id = identity_json->>'client_id'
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
      key_name,file_id,field_id,request_until)
    VALUES (uid,p_document,aid,token_binding,token_until,p_key,p_file,field,deadline) RETURNING * INTO a;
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
  IF field IS NULL OR (a.decision <> 'always' AND a.request_until <= clock_timestamp()) THEN RETURN denied; END IF;
  SELECT to_jsonb(value) INTO result FROM vault.field_versions WHERE id = field;
  IF a.decision = 'once' THEN
    DELETE FROM vault.secret_approvals WHERE id = a.id;
  END IF;
  PERFORM vault.log_opened(ARRAY[field]);
  PERFORM vault.audit_secret_access(a,'read');
  RETURN jsonb_build_object('status','approved','key',p_key,'value',result);
END;
$$;
GRANT EXECUTE ON FUNCTION vault.request_secret_target(uuid, text, uuid, uuid) TO myctx_user;

CREATE FUNCTION vault.secret_reads(
  p_document uuid, p_console text
) RETURNS TABLE (
  read_at timestamp with time zone,
  person text,
  keys text[],
  filename text,
  in_console boolean,
  agent_id text,
  agent_name text
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH me AS (
    SELECT context._document_added_at_for_user(p_document,uid) AS since
    FROM (SELECT context._acting_enabled_user_id() AS uid) u
    WHERE context.has_scope('console:full') AND context._document_access_for_user(p_document,uid) = 3
  )
  SELECT * FROM (
    (SELECT l.changed_at, context.person_name(l.changed_by), nullif(l.changed_fields,'{}'), f.filename,
       true, NULL::text, NULL::text
     FROM me JOIN context.audit_log l ON l.changed_at >= me.since
     LEFT JOIN vault.file_versions f ON f.id = (l.new_data -> 'versions' ->> 0)::uuid AND l.changed_fields = '{}'
     WHERE l.document_id = p_document AND l.table_name IN ('vault.secrets','vault.entries') AND l.action = 'READ'
       AND l.actor_app = p_console
     ORDER BY l.changed_at DESC LIMIT 50)
    UNION ALL
    (SELECT e.occurred_at, u.username, CASE WHEN e.details->>'file_id' IS NULL THEN ARRAY[e.details->>'key'] END,
       f.filename, false, e.details->>'agent_id', g.default_name
     FROM me JOIN mcp.auth_audit_log e ON e.occurred_at >= me.since
     JOIN context.users u ON u.id = e.user_id
     LEFT JOIN vault.agents g ON g.user_id = e.user_id AND g.agent_id = e.details->>'agent_id'
     LEFT JOIN vault.file_versions f ON f.id = (e.details->>'file_id')::uuid
     WHERE e.action = 'secret.read' AND coalesce(e.details->>'document_id', e.details->>'item_id') = p_document::text
       AND NOT EXISTS (SELECT FROM mcp.approval_audit_corrections c WHERE c.event_id = e.id)
     ORDER BY e.occurred_at DESC LIMIT 50)
  ) reads(read_at,person,keys,filename,in_console,agent_id,agent_name) ORDER BY read_at DESC LIMIT 50
$$;
GRANT EXECUTE ON FUNCTION vault.secret_reads(uuid, text) TO myctx_user;

-- The server checks its key before it knows any person.
CREATE FUNCTION mcp.secret_key_ids() RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT DISTINCT split_part(value, ':', 2) FROM vault.field_versions;
$$;
GRANT EXECUTE ON FUNCTION mcp.secret_key_ids() TO myctx_mcp;

CREATE FUNCTION context.secret_field_names(doc uuid) RETURNS text[]
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce(array_agg(e.name ORDER BY e.name),'{}')
  FROM vault.entries e JOIN context.documents i ON i.id=e.document_id
  WHERE i.id=doc AND i.archived_at IS NULL AND e.kind='field' AND e.archived_at IS NULL
    AND context.has_scope('context:read') AND context.my_is_enabled()
    AND context._document_access_for_user(doc,context.acting_user_id()) >= 1
$$;
GRANT EXECUTE ON FUNCTION context.secret_field_names(uuid) TO myctx_user;

-- vault.secret_approvals
GRANT SELECT ON vault.secret_approvals TO myctx_user;
CREATE POLICY review_own ON vault.secret_approvals FOR SELECT
USING (context.has_scope('console:full') AND context.my_is_enabled() AND user_id = context.acting_user_id());

-- mcp.approval_binding_key
GRANT SELECT ON mcp.approval_binding_key TO myctx_mcp;

-- mcp.approval_audit_corrections
GRANT SELECT ON mcp.approval_audit_corrections TO myctx_mcp;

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
  END CASE;
  IF doc IS NULL THEN
    PERFORM i.id FROM context.documents i JOIN context.document_circles ic ON ic.document_id = i.id
      WHERE ic.circle = group_name ORDER BY i.id FOR UPDATE OF i;
  ELSE
    PERFORM 1 FROM context.documents WHERE id = doc FOR UPDATE;
  END IF;
  FOR a IN DELETE FROM vault.secret_approvals r
    WHERE (r.document_id = doc OR (group_name IS NOT NULL AND EXISTS (
        SELECT FROM context.document_circles ic WHERE ic.document_id = r.document_id AND ic.circle = group_name)))
      AND (member IS NULL OR r.user_id = member)
      AND vault.agent_lost_document(r.user_id,r.agent_id,r.document_id)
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

-- A persistent decision resolves pending requests from other tokens of
-- this exact account and client. Their nonces must fail, never redeem it.
CREATE FUNCTION vault.close_pending_siblings() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE a vault.secret_approvals;
BEGIN
  FOR a IN DELETE FROM vault.secret_approvals p
    WHERE p.decision = 'pending' AND p.user_id = NEW.user_id AND p.agent_id = NEW.agent_id
      AND (p.file_id = NEW.file_id OR p.field_id = NEW.field_id)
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

-- An approval ends with its version, and when the entry is removed, restored or no longer secret.
CREATE FUNCTION vault.retire_entry_access() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  versions uuid[] := ARRAY[OLD.id];
  a vault.secret_approvals;
BEGIN
  IF TG_TABLE_NAME = 'entries' THEN
    versions := ARRAY(SELECT id FROM vault.file_versions WHERE entry_id = OLD.id
                      UNION ALL SELECT id FROM vault.field_versions WHERE entry_id = OLD.id);
  END IF;
  FOR a IN DELETE FROM vault.secret_approvals WHERE file_id = ANY(versions) OR field_id = ANY(versions) RETURNING *
  LOOP
    PERFORM vault.audit_secret_access(a,'invalidate');
  END LOOP;
  RETURN OLD;
END;
$$;
CREATE TRIGGER retire_entry_access AFTER UPDATE ON vault.entries
FOR EACH ROW
WHEN (old.is_secret)
EXECUTE FUNCTION vault.retire_entry_access();
CREATE TRIGGER retire_replaced_access AFTER UPDATE OF replaced_at ON vault.file_versions
FOR EACH ROW EXECUTE FUNCTION vault.retire_entry_access();
CREATE TRIGGER retire_replaced_access AFTER UPDATE OF replaced_at ON vault.field_versions
FOR EACH ROW EXECUTE FUNCTION vault.retire_entry_access();
CREATE TRIGGER retire_deleted_access BEFORE DELETE ON vault.file_versions
FOR EACH ROW EXECUTE FUNCTION vault.retire_entry_access();
CREATE TRIGGER retire_deleted_access BEFORE DELETE ON vault.field_versions
FOR EACH ROW EXECUTE FUNCTION vault.retire_entry_access();

-- Nobody can approve a request for a field that did not exist. Now the assistant can ask again.
CREATE FUNCTION vault.retire_requests_for_missing_field() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE a vault.secret_approvals;
BEGIN
  FOR a IN DELETE FROM vault.secret_approvals
    WHERE document_id = NEW.document_id AND key_name = NEW.name AND field_id IS NULL RETURNING *
  LOOP
    PERFORM vault.audit_secret_access(a,'invalidate');
  END LOOP;
  RETURN NULL;
END;
$$;
CREATE TRIGGER retire_requests_for_missing_field AFTER INSERT OR UPDATE OF archived_at ON vault.entries
FOR EACH ROW
WHEN (new.kind = 'field' AND new.archived_at IS NULL)
EXECUTE FUNCTION vault.retire_requests_for_missing_field();
