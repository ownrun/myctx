-- Who can read secret fields and files, and how an assistant gets approval.

-- Lock the current version of a secret, so that nobody can replace, remove or unprotect it until the
-- end of the transaction. Returns its document, or NULL if this person cannot ask for it.
-- Everyone locks the document, then the version, then the entry, so nobody waits in a circle.
CREATE FUNCTION context.lock_secret(p_version uuid, uid uuid) RETURNS uuid
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE doc uuid;
BEGIN
  SELECT i.id INTO doc FROM context.record_versions v JOIN context.entries e ON e.id = v.entry_id
    JOIN context.records i ON i.id = e.record_id
    WHERE v.id = p_version AND v.replaced_at IS NULL AND e.is_secret AND e.archived_at IS NULL
      AND i.archived_at IS NULL AND context._record_access_for_user(i.id,uid) >= 1
    FOR SHARE OF i,v,e;
  IF FOUND THEN RETURN doc; END IF;
  SELECT i.id INTO doc FROM context.field_versions v JOIN context.entries e ON e.id = v.entry_id
    JOIN context.records i ON i.id = e.record_id
    WHERE v.id = p_version AND v.replaced_at IS NULL AND e.archived_at IS NULL
      AND i.archived_at IS NULL AND context._record_access_for_user(i.id,uid) >= 1
    FOR SHARE OF i,v,e;
  RETURN doc;
END;
$$;

CREATE FUNCTION context.decide_secret_request(p_id uuid, p_action text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  a context.record_grants%ROWTYPE;
BEGIN
  IF uid IS NULL OR NOT context.has_scope('console:full') THEN RETURN false; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text, 507));
  -- Lock the secret before the approval row, like invalidation and consumption. Denial and
  -- revocation need no live document.
  IF p_action IN ('once','always') AND context.lock_secret(
    (SELECT coalesce(file_id,field_id) FROM context.record_grants WHERE id = p_id AND user_id = uid), uid) IS NULL
  THEN RETURN false; END IF;
  SELECT * INTO a FROM context.record_grants WHERE id = p_id AND user_id = uid FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;
  IF (p_action = 'revoke' AND a.decision <> 'pending') OR
     (p_action = 'deny' AND a.decision = 'pending') THEN
    DELETE FROM context.record_grants WHERE id = a.id;
    PERFORM context.audit_secret_access(a,p_action);
    RETURN true;
  END IF;
  IF a.decision <> 'pending' OR p_action IS NULL OR p_action NOT IN ('once','always') THEN
    RETURN false;
  END IF;
  IF p_action = 'always' AND (
    NOT EXISTS (SELECT FROM context.agents WHERE user_id = uid AND agent_id = a.agent_id
                AND client_id <> 'external-as')
    OR EXISTS (
      SELECT FROM context.record_grants g
      WHERE g.user_id = uid AND (g.file_id = a.file_id OR g.field_id = a.field_id)
        AND g.decision = 'always' AND g.agent_id = a.agent_id
    )
  ) THEN RETURN false; END IF;
  IF a.request_until <= clock_timestamp() THEN RETURN false; END IF;
  UPDATE context.record_grants SET decision = p_action, granted_at = clock_timestamp()
    WHERE id = a.id RETURNING * INTO a;
  PERFORM context.audit_secret_access(a,p_action);
  RETURN true;
END;
$$;
GRANT EXECUTE ON FUNCTION context.decide_secret_request(uuid, text) TO myctx_user;

-- End approvals and questions, and log that. Only names of columns that are listed here can get into the log.
CREATE FUNCTION context.end_grants(p_ids uuid[]) RETURNS void
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
  WITH gone AS (DELETE FROM context.record_grants WHERE id = ANY(p_ids) RETURNING *)
  INSERT INTO mcp.auth_audit_log (occurred_at, user_id, action, actor, details)
  SELECT clock_timestamp(), user_id, 'secret.invalidate', 'system',
    jsonb_build_object('record_id', record_id, 'level', level, 'agent_id', agent_id, 'audit_id', audit_id)
  FROM gone
$$;

-- The gateway retains the validated sign-in and the grant ID server-side.
-- Locking and consuming here makes concurrent links compete for the same read.
CREATE FUNCTION context.redeem_secret_file(
  p_file uuid, p_grant uuid
) RETURNS TABLE (
  filename context.upload_filename, mime_type context.mime_type, size_bytes bigint, checksum text, uri text, data bytea
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  client jsonb := nullif(current_setting('myctx.secret_client',true),'')::jsonb;
  doc uuid;
  a context.record_grants;
BEGIN
  IF uid IS NULL OR NOT (context.has_scope('context:read') OR context.has_scope('vault:read'))
     OR to_timestamp((client->>'connection_until')::bigint) <= clock_timestamp()
     OR coalesce(client->>'binding','')='' THEN RETURN; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text,507));
  doc := context.lock_secret(p_file,uid);
  IF doc IS NULL THEN RETURN; END IF;
  SELECT r.* INTO a FROM context.record_grants r JOIN context.agents g USING(user_id,agent_id)
    WHERE r.id=p_grant AND r.file_id=p_file AND r.record_id=doc AND r.user_id=uid AND r.agent_id=context.secret_agent_id(uid,client)
      AND g.issuer=client->>'issuer' AND g.subject=client->>'subject' AND g.client_id=client->>'client_id'
      AND ((r.decision='always' AND g.client_id <> 'external-as') OR
           (r.decision='once' AND r.binding=client->>'binding'
            AND r.connection_until IS NOT DISTINCT FROM (client->>'connection_until')::bigint AND r.request_until>clock_timestamp()))
    FOR UPDATE OF r;
  IF NOT FOUND THEN RETURN; END IF;
  IF a.decision='once' THEN DELETE FROM context.record_grants WHERE id=a.id; END IF;
  PERFORM context.audit_secret_access(a,'read');
  RETURN QUERY SELECT f.filename,f.mime_type,f.size_bytes,f.checksum::text,b.uri,b.data
    FROM context.record_versions f JOIN context.blobs b ON b.sha256=f.checksum WHERE f.id=p_file;
END;
$$;
GRANT EXECUTE ON FUNCTION context.redeem_secret_file(uuid, uuid) TO myctx_user;

-- Record in the history of a document that someone opened versions of secrets. Never the values.
CREATE FUNCTION context.log_opened(p_versions uuid[]) RETURNS void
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
      SELECT entry_id, replaced_at FROM context.record_versions WHERE id = ANY(p_versions)
      UNION ALL
      SELECT entry_id, replaced_at FROM context.field_versions WHERE id = ANY(p_versions)
    ) v JOIN context.entries e ON e.id = v.entry_id JOIN context.records d ON d.id = e.record_id
    WHERE e.is_secret
      AND (context.has_scope('context:read') OR context.has_scope('vault:read'))
      AND context._record_access_for_user(d.id, uid) >= 1
      -- NULL if the version is current and the entry was not removed.
      AND coalesce(least(v.replaced_at, e.archived_at) >= context._record_added_at_for_user(d.id, uid), true)
    GROUP BY d.id, d.space HAVING count(*) = cardinality(p_versions);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'permission denied for vault secret read audit'
      USING ERRCODE = '42501', DETAIL = 'vault_access_denied';
  END IF;
  INSERT INTO context.audit_log (
    table_name, action, record_id, space, changed_by, actor_app, change_reason, changed_fields, new_data
  )
  VALUES ('context.records', 'READ', doc, doc_space, uid, app, reason, names, jsonb_build_object('versions', p_versions));
END;
$$;

-- Only the function that checks approvals can call the inner writer for an assistant.
CREATE FUNCTION context.log_secret_read(p_versions uuid[]) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT context.has_scope('console:full') THEN
    RAISE EXCEPTION 'permission denied for vault secret read audit' USING ERRCODE = '42501', DETAIL = 'vault_access_denied';
  END IF;
  PERFORM context.log_opened(p_versions);
END;
$$;
GRANT EXECUTE ON FUNCTION context.log_secret_read(uuid[]) TO myctx_user;

-- A viewer loads one file with many requests, so count those of 10 minutes as one. Other files
-- are not recorded. This runs as the caller, so it does not tell whether a hidden file exists.
CREATE FUNCTION context.log_secret_file_read(p_file uuid) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context.acting_user_id();
  doc uuid;
  secret boolean;
BEGIN
  SELECT e.record_id, e.is_secret INTO doc, secret
    FROM context.record_versions f JOIN context.entries e ON e.id = f.entry_id WHERE f.id = p_file;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'permission denied for vault secret read audit' USING ERRCODE = '42501', DETAIL = 'vault_access_denied';
  ELSIF NOT secret THEN
    RETURN;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(concat(uid, p_file), 508));
  IF NOT EXISTS (
    SELECT FROM context.audit_log
    WHERE record_id = doc AND changed_at > clock_timestamp() - interval '10 minutes'
      AND table_name = 'context.records' AND action = 'READ' AND changed_by = uid
      AND new_data -> 'versions' ? p_file::text
  ) THEN
    PERFORM context.log_secret_read(ARRAY[p_file]);
  END IF;
END;
$$;
GRANT EXECUTE ON FUNCTION context.log_secret_file_read(uuid) TO myctx_user;

-- A retry can never create a request or pick up a different grant. Untrusted
-- clients include a token MAC in the identity. No secret data is stored here.
CREATE FUNCTION context.request_secret_key(p_record uuid, p_key text, p_request uuid) RETURNS jsonb
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
  SELECT context.request_secret_target(p_record,p_key,p_request,NULL)
$$;
GRANT EXECUTE ON FUNCTION context.request_secret_key(uuid, text, uuid) TO myctx_user;

CREATE FUNCTION context.request_secret_target(
  p_record uuid, p_key text, p_request uuid, p_file uuid
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  identity_json jsonb := nullif(current_setting('myctx.secret_client', true), '')::jsonb;
  a context.record_grants%ROWTYPE;
  aid text := context.secret_agent_id(uid, identity_json);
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
     OR p_record IS NULL OR (p_key IS NULL) = (p_file IS NULL)
     OR char_length(p_key) NOT BETWEEN 1 AND 128 THEN
    RETURN denied;
  END IF;

  -- Serialize the per-user request budget, deduplication and consumption.
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text, 507));
  PERFORM 1 FROM context.records
    WHERE id = p_record AND archived_at IS NULL FOR SHARE;
  IF NOT FOUND OR NOT coalesce(context._record_access_for_user(p_record, uid) >= 1,false) THEN
    RETURN denied;
  END IF;
  IF p_file IS NOT NULL THEN
    IF context.lock_secret(p_file, uid) IS DISTINCT FROM p_record THEN RETURN denied; END IF;
  ELSE
    -- A field that does not exist gets the same answer as one that does. Saves lock the document too.
    SELECT v.id INTO field FROM context.field_versions v JOIN context.entries e ON e.id = v.entry_id
      WHERE e.record_id = p_record AND e.name = p_key AND e.archived_at IS NULL AND v.replaced_at IS NULL
      FOR SHARE OF v,e;
  END IF;

  -- Only a fresh read can reuse an installation grant. A retry nonce can
  -- never move to another token or fall back to a different approval.
  SELECT r.* INTO a FROM context.record_grants r
    JOIN context.agents g USING (user_id,agent_id)
    WHERE r.user_id = uid AND r.agent_id = aid AND r.record_id = p_record AND r.key_name IS NOT DISTINCT FROM p_key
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
    DELETE FROM context.record_grants WHERE user_id = uid
      AND decision <> 'always' AND request_until <= clock_timestamp();
    DELETE FROM context.agents g WHERE g.user_id = uid AND g.client_id = 'external-as' AND g.last_seen IS NULL
      AND NOT EXISTS (SELECT FROM context.record_grants r
                      WHERE r.user_id = uid AND r.agent_id = g.agent_id);
    IF (SELECT count(*) FROM mcp.auth_audit_log WHERE user_id = uid AND action = 'secret.request'
        AND occurred_at > clock_timestamp() - interval '10 minutes') >= 20 THEN
      RETURN '{"status":"rate_limited"}';
    END IF;
    deadline := least(clock_timestamp() + interval '10 minutes',
                      to_timestamp(token_until));
    IF deadline <= clock_timestamp() THEN RETURN denied; END IF;
    PERFORM context.ensure_agent(uid,identity_json,hint);
    INSERT INTO context.record_grants(user_id,record_id,agent_id,binding,connection_until,
      key_name,file_id,field_id,request_until)
    VALUES (uid,p_record,aid,token_binding,token_until,p_key,p_file,field,deadline) RETURNING * INTO a;
    PERFORM context.audit_secret_access(a,'request');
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
  SELECT to_jsonb(value) INTO result FROM context.field_versions WHERE id = field;
  IF a.decision = 'once' THEN
    DELETE FROM context.record_grants WHERE id = a.id;
  END IF;
  PERFORM context.log_opened(ARRAY[field]);
  PERFORM context.audit_secret_access(a,'read');
  RETURN jsonb_build_object('status','approved','key',p_key,'value',result);
END;
$$;
GRANT EXECUTE ON FUNCTION context.request_secret_target(uuid, text, uuid, uuid) TO myctx_user;

CREATE FUNCTION context.secret_reads(
  p_record uuid, p_console text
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
    SELECT context._record_added_at_for_user(p_record,uid) AS since
    FROM (SELECT context._acting_enabled_user_id() AS uid) u
    WHERE context.has_scope('console:full') AND context._record_access_for_user(p_record,uid) = 3
  )
  SELECT * FROM (
    (SELECT l.changed_at, context.person_name(l.changed_by), nullif(l.changed_fields,'{}'), f.title,
       true, NULL::text, NULL::text
     FROM me JOIN context.audit_log l ON l.changed_at >= me.since
     LEFT JOIN context.record_versions f ON f.id = (l.new_data -> 'versions' ->> 0)::uuid AND l.changed_fields = '{}'
     WHERE l.record_id = p_record AND l.table_name IN ('vault.secrets','vault.entries','context.records') AND l.action = 'READ'
       AND l.actor_app = p_console
     ORDER BY l.changed_at DESC LIMIT 50)
    UNION ALL
    (SELECT e.occurred_at, u.username, CASE WHEN e.details->>'file_id' IS NULL THEN ARRAY[e.details->>'key'] END,
       f.title, false, e.details->>'agent_id', g.default_name
     FROM me JOIN mcp.auth_audit_log e ON e.occurred_at >= me.since
     JOIN context.users u ON u.id = e.user_id
     LEFT JOIN context.agents g ON g.user_id = e.user_id AND g.agent_id = e.details->>'agent_id'
     LEFT JOIN context.record_versions f ON f.id = (e.details->>'file_id')::uuid
     WHERE e.action = 'secret.read' AND coalesce(e.details->>'record_id', e.details->>'item_id') = p_record::text
       AND NOT EXISTS (SELECT FROM mcp.approval_audit_corrections c WHERE c.event_id = e.id)
     ORDER BY e.occurred_at DESC LIMIT 50)
  ) reads(read_at,person,keys,filename,in_console,agent_id,agent_name) ORDER BY read_at DESC LIMIT 50
$$;
GRANT EXECUTE ON FUNCTION context.secret_reads(uuid, text) TO myctx_user;

-- context.record_grants
GRANT SELECT ON context.record_grants TO myctx_user;
CREATE POLICY review_own ON context.record_grants FOR SELECT
USING (context.has_scope('console:full') AND context.my_is_enabled() AND user_id = context.acting_user_id());

-- mcp.approval_binding_key
GRANT SELECT ON mcp.approval_binding_key TO myctx_mcp;

-- mcp.approval_audit_corrections
GRANT SELECT ON mcp.approval_audit_corrections TO myctx_mcp;

-- Lock the document before evaluating access, in the same order as reads.
-- Losing one of several direct or circle paths must preserve the decision.
-- shortcut: giving an approval must lock the person's row in circle_members, or it can appear between the look
-- and the end of this transaction. The function that approves does not do it yet.
CREATE FUNCTION context.retire_record_access() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  rec uuid;
  member uuid;
  group_name text;
BEGIN
  CASE TG_TABLE_NAME
    WHEN 'record_members' THEN rec := OLD.record_id; member := OLD.user_id;
    WHEN 'record_circles' THEN rec := OLD.record_id;
    WHEN 'circle_members' THEN group_name := OLD.circle; member := OLD.user_id;
    WHEN 'circles' THEN group_name := OLD.name;
  END CASE;
  IF rec IS NULL THEN
    -- Only the records with approvals, so leaving a large circle stays fast.
    PERFORM i.id FROM context.records i WHERE i.id IN (
      SELECT g.record_id FROM context.record_grants g JOIN context.record_circles ic ON ic.record_id = g.record_id
      WHERE ic.circle = group_name AND (member IS NULL OR g.user_id = member)) ORDER BY i.id FOR UPDATE OF i;
  ELSE
    PERFORM 1 FROM context.records WHERE id = rec FOR UPDATE;
  END IF;
  PERFORM context.end_grants(ARRAY(
    SELECT g.id FROM context.record_grants g
    WHERE (g.record_id = rec OR group_name IS NOT NULL AND EXISTS (
        SELECT FROM context.record_circles ic WHERE ic.record_id = g.record_id AND ic.circle = group_name))
      AND (member IS NULL OR g.user_id = member)
      AND context.agent_lost_record(g.user_id,g.agent_id,g.record_id)));
  RETURN NULL;
END;
$$;
CREATE TRIGGER retire_record_access AFTER DELETE OR UPDATE OF record_id, user_id ON context.record_members
FOR EACH ROW EXECUTE FUNCTION context.retire_record_access();
CREATE TRIGGER retire_record_access AFTER DELETE OR UPDATE OF record_id, circle ON context.record_circles
FOR EACH ROW EXECUTE FUNCTION context.retire_record_access();
CREATE TRIGGER retire_record_access AFTER DELETE OR UPDATE OF circle, user_id ON context.circle_members
FOR EACH ROW EXECUTE FUNCTION context.retire_record_access();
CREATE TRIGGER retire_record_access AFTER UPDATE OF archived_at ON context.circles
FOR EACH ROW
WHEN (old.archived_at IS NULL AND new.archived_at IS NOT NULL)
EXECUTE FUNCTION context.retire_record_access();

-- An approval also ends when the record goes to the trash, and when an ordinary record becomes sensitive.
CREATE FUNCTION context.retire_changed_access() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context.end_grants(ARRAY(SELECT id FROM context.record_grants WHERE record_id = NEW.id));
  RETURN NULL;
END;
$$;
CREATE TRIGGER retire_changed_access AFTER UPDATE ON context.records
FOR EACH ROW
WHEN (old.deleted_at IS NULL AND new.deleted_at IS NOT NULL OR new.sensitive AND NOT old.sensitive)
EXECUTE FUNCTION context.retire_changed_access();
