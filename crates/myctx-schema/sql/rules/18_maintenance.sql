-- One transaction at a time decides who may start, write, dispatch or finish.
-- For any change read the clock after locking the row. A waiter may already have lost its ticket.
CREATE FUNCTION mcp.maintenance_step(action text, token uuid, args jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  m mcp.maintenance;
  at_time timestamptz;
  live boolean;
  contended boolean := false;
  op text := args->>'operation';
  owner_login boolean := context.caller_role() = 'myctx_owner';
  paused_job boolean;
  result jsonb := '{}';
  target text;
  deleted_blob uuid;
  store text;
  upload mcp.blob_uploads;
BEGIN
  IF action = 'status' THEN
    -- Report the last committed state even during a long clean-up transaction.
    SELECT * INTO STRICT m FROM mcp.maintenance WHERE singleton;
  ELSIF action = 'claim' THEN
    IF op IS NULL OR (op NOT IN ('daily', 'full', 'partial', 'expiry')
      AND NOT (owner_login AND op IN ('backup', 'verify', 'drain', 'move', 'rotate'))) THEN
      RAISE EXCEPTION 'Refused maintenance operation' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO m FROM mcp.maintenance WHERE singleton FOR UPDATE SKIP LOCKED;
    IF NOT FOUND THEN
      SELECT * INTO STRICT m FROM mcp.maintenance WHERE singleton;
      IF m.operation IS NULL THEN
        -- A brief poll of an idle schedule must not cost a backup its turn.
        SELECT * INTO STRICT m FROM mcp.maintenance WHERE singleton FOR UPDATE;
      ELSE
        -- Only report the conflict. Never change a schedule from an unlocked read.
        contended := true;
      END IF;
    END IF;
  ELSE
    SELECT * INTO STRICT m FROM mcp.maintenance WHERE singleton FOR UPDATE;
  END IF;
  at_time := clock_timestamp();
  live := m.ticket IS NOT NULL AND m.expires > at_time;
  paused_job := m.paused AND m.operation NOT IN ('backup', 'verify');
  IF action IN ('pause', 'resume', 'resolve') AND NOT owner_login THEN
    RAISE EXCEPTION 'Only myctx_owner can control maintenance' USING ERRCODE = '42501';
  END IF;
  IF action = 'pause' THEN
    UPDATE mcp.maintenance SET paused = true;
    m.paused := true;
  ELSIF action = 'resume' THEN
    IF live OR m.request_id IS NOT NULL THEN RAISE EXCEPTION 'Maintenance is still active or unresolved'; END IF;
    UPDATE mcp.maintenance SET paused = false;
    m.paused := false;
  END IF;
  IF action IN ('status', 'pause', 'resume') THEN
    -- A clean-up may have extended its ticket inside a transaction that has yet to commit.
    IF action = 'status' AND NOT live AND m.operation IN ('daily', 'full', 'partial') AND m.request_id IS NULL THEN
      -- Only report an expired operation as idle if the same version is still unlocked.
      PERFORM FROM mcp.maintenance WHERE singleton AND ticket = m.ticket AND expires = m.expires FOR SHARE SKIP LOCKED;
      contended := NOT FOUND;
    END IF;
    RETURN jsonb_build_object('operation', m.operation, 'active', live OR contended, 'expires', m.expires,
      'age_seconds', extract(epoch FROM at_time - m.started), 'daily_due', m.due,
      'last_success', m.last_success, 'pause', CASE WHEN NOT m.paused THEN 'off'
        WHEN m.request_id IS NOT NULL OR ((live OR contended) AND m.operation NOT IN ('backup','verify')) THEN 'requested'
        ELSE 'complete' END, 'blocked', m.request_id IS NOT NULL AND NOT live,
      'request_id', CASE WHEN owner_login THEN m.request_id END,
      'requested', m.requested, 'targets', CASE WHEN owner_login THEN m.targets END);
  END IF;
  IF action = 'claim' THEN
    IF NOT contended AND NOT live AND m.operation = 'daily' AND m.due IS DISTINCT FROM m.expires + interval '1 hour' THEN
      m.due := m.expires + interval '1 hour';
      UPDATE mcp.maintenance SET due = m.due WHERE singleton;
    END IF;
    IF m.request_id IS NOT NULL AND NOT live THEN
      RETURN jsonb_build_object('busy', 'Unresolved deletion. Run myctx db maintenance status and reconcile',
        'blocked', true, 'requested', m.requested);
    ELSIF live OR contended THEN
      RETURN jsonb_build_object('busy', m.operation);
    ELSIF m.paused AND op NOT IN ('verify', 'backup') THEN
      RETURN jsonb_build_object('busy', 'paused');
    ELSIF op = 'daily' AND m.due > at_time THEN
      RETURN jsonb_build_object('busy', 'not due');
    END IF;
    UPDATE mcp.maintenance SET operation = op, ticket = gen_random_uuid(), started = at_time,
      expires = at_time + interval '2 minutes' RETURNING ticket INTO token;
    RETURN jsonb_build_object('ticket', token);
  END IF;
  -- A late reply may only settle that exact request. It cannot extend the lease.
  IF action IN ('ack', 'resolve') THEN
    IF m.request_id IS NULL OR m.request_id IS DISTINCT FROM (args->>'id')::uuid
       OR (action = 'ack' AND token IS DISTINCT FROM m.ticket) THEN
      RAISE EXCEPTION 'Wrong maintenance request or ticket';
    END IF;
    IF action = 'resolve' AND (NOT m.paused OR coalesce(btrim(args->>'evidence'), '') = '') THEN
      RAISE EXCEPTION 'Pause maintenance and supply evidence first';
    END IF;
    FOR target IN SELECT jsonb_array_elements_text(args->'keys') LOOP
      IF NOT m.targets ? target THEN RAISE EXCEPTION 'Unknown pending target'; END IF;
      IF action = 'resolve' THEN
        deleted_blob := (args->>'deleted_blob')::uuid;
        IF deleted_blob IS NOT NULL THEN
          store := m.targets->target->>'store';
          IF store IS NULL OR EXISTS (
            SELECT FROM context.blobs WHERE uri = 'store:' || store || '/v1/' || deleted_blob::text
          ) THEN
            RAISE EXCEPTION 'A live object may be missing. Restore and verify it before reconciliation';
          END IF;
          -- GC protects unfinished uploads. Only expiry may settle its own unpublished
          -- abort_requested object after the provider confirms DeleteObject finished.
          SELECT * INTO upload FROM mcp.blob_uploads WHERE blob_id = deleted_blob FOR UPDATE;
          IF FOUND AND upload.status NOT IN ('published', 'aborted') THEN
            IF m.operation <> 'expiry' OR upload.status <> 'abort_requested'
               OR upload.store_name IS DISTINCT FROM store OR upload.s3_key IS DISTINCT FROM target
               OR upload.store_id IS DISTINCT FROM (m.targets->target->>'store_id')::uuid
               OR mcp.check_file_published(upload.file_id) THEN
              RAISE EXCEPTION 'Cannot settle a published or unrelated upload';
            END IF;
            UPDATE mcp.blob_uploads SET status = 'aborted', encrypted_dek = NULL, updated_at = clock_timestamp()
            WHERE id = upload.id;
          END IF;
        END IF;
        INSERT INTO mcp.maintenance_decisions(request_id, target, evidence)
          VALUES (m.request_id, target, args->>'evidence');
      END IF;
      m.targets := m.targets - target;
    END LOOP;
    IF m.targets = '{}' THEN
      UPDATE mcp.maintenance SET request_id = NULL, targets = NULL, requested = NULL;
    ELSE
      UPDATE mcp.maintenance SET targets = m.targets;
    END IF;
    RETURN result;
  END IF;
  IF NOT live OR token IS DISTINCT FROM m.ticket THEN RAISE EXCEPTION 'Expired or wrong maintenance ticket'; END IF;
  IF action = 'finish' THEN
    IF m.request_id IS NOT NULL THEN
      UPDATE mcp.maintenance SET expires = at_time;
      RETURN jsonb_build_object('blocked', true, 'requested', m.requested);
    END IF;
    -- A pause prevents the next change, but the holder may release completed work.
    IF m.operation IN ('daily','full') AND args->>'success' = 'true' THEN
      UPDATE mcp.maintenance SET due = at_time + interval '24 hours', last_success = at_time;
    ELSIF m.operation = 'daily' THEN
      UPDATE mcp.maintenance SET due = at_time + interval '1 hour';
    END IF;
    UPDATE mcp.maintenance SET ticket = NULL, operation = NULL, started = NULL, expires = NULL;
    RETURN result;
  END IF;
  -- A pending call may finish on pause, but cannot make a second dispatch.
  IF paused_job AND NOT (action = 'renew' AND m.request_id IS NOT NULL) THEN
    RAISE EXCEPTION 'Maintenance paused';
  END IF;
  IF action = 'renew' THEN
    UPDATE mcp.maintenance SET expires = at_time + interval '2 minutes';
    RETURN result;
  END IF;
  IF m.request_id IS NOT NULL THEN RAISE EXCEPTION 'Unresolved deletion. Run myctx db maintenance status'; END IF;
  IF action = 'dispatch' AND m.operation IN ('daily','full','partial','drain','expiry')
     AND jsonb_typeof(args) = 'object' AND args <> '{}' THEN
    UPDATE mcp.maintenance SET request_id = gen_random_uuid(), targets = args, requested = at_time
      RETURNING jsonb_build_object('id', request_id) INTO result;
  ELSIF action = 'check' THEN
    RETURN result;
  ELSIF action = 'clean' AND m.operation IN ('daily','full','partial') THEN
    -- This transaction holds the claim row for the entire statement. Cover its
    -- five minute timeout, then return to the ordinary lease before committing.
    UPDATE mcp.maintenance SET expires = at_time + interval '6 minutes';
    RETURN result;
  ELSE
    RAISE EXCEPTION 'Invalid maintenance step';
  END IF;
  RETURN result;
END;
$$;

CREATE FUNCTION mcp.purge_due(token uuid) RETURNS TABLE (records integer, versions integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM mcp.maintenance_step('clean', token, '{}');
  RETURN QUERY SELECT * FROM context.purge_trash(100);
  PERFORM mcp.maintenance_step('renew', token, '{}');
END;
$$;

CREATE FUNCTION mcp.refresh_search(token uuid, samples boolean) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM mcp.maintenance_step('clean', token, '{}');
  IF samples THEN
    PERFORM pg_clear_attribute_stats(s.schemaname::text, s.tablename::text, s.attname::text, s.inherited)
    FROM pg_stats s JOIN pg_class c ON c.relname = s.tablename AND c.relnamespace = s.schemaname::text::regnamespace
    WHERE c.reltuples = 0 AND s.schemaname IN ('context', 'mcp', 'ingest') AND c.relowner = current_user::regrole;
  ELSE
    PERFORM context.rebuild_vocabulary();
  END IF;
  PERFORM mcp.maintenance_step('renew', token, '{}');
END;
$$;

CREATE FUNCTION mcp.live_copies(token uuid)
RETURNS TABLE (uri text, store_name text, store_id uuid, blob_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF token IS NOT NULL THEN
    PERFORM mcp.maintenance_step('clean', token, '{}');
    DELETE FROM context.blobs b WHERE NOT EXISTS (SELECT FROM context.record_versions v WHERE v.checksum = b.sha256);
  END IF;
  RETURN QUERY
    SELECT b.uri::text, NULL::text, NULL::uuid, NULL::uuid FROM context.blobs b WHERE b.uri IS NOT NULL
    UNION ALL
    SELECT NULL::text, u.store_name::text, u.store_id, u.blob_id FROM mcp.blob_uploads u
    WHERE u.status NOT IN ('published', 'aborted');
  IF token IS NOT NULL THEN
    PERFORM mcp.maintenance_step('renew', token, '{}');
  END IF;
END;
$$;

CREATE FUNCTION mcp.overdue() RETURNS TABLE (records bigint, versions bigint, contents bigint, bytes bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH due AS MATERIALIZED (
    SELECT v.id, v.checksum, coalesce(r.purge_at <= now(), false) AS whole
    FROM context.record_versions v JOIN context.records r ON r.id = v.record_id
    WHERE r.purge_at <= now() OR v.purge_at <= now()
  )
  SELECT (SELECT count(*) FROM context.records WHERE purge_at <= now()),
    (SELECT count(*) FROM due WHERE NOT whole), count(*), coalesce(sum(b.size_bytes), 0)::bigint
  FROM context.blobs b WHERE b.sha256 IN (SELECT checksum FROM due) AND NOT EXISTS (
    SELECT FROM context.record_versions v WHERE v.checksum = b.sha256 AND v.id NOT IN (SELECT id FROM due));
$$;

GRANT EXECUTE ON FUNCTION mcp.maintenance_step(text, uuid, jsonb), mcp.purge_due(uuid),
mcp.refresh_search(uuid, boolean), mcp.live_copies(uuid), mcp.overdue() TO myctx_runtime;

DO $$
DECLARE t record;
BEGIN
  FOR t IN SELECT n.nspname, c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname IN ('context', 'ingest', 'mcp') AND c.relkind IN ('r','p')
        AND c.relowner = 'myctx_owner'::regrole LOOP
    EXECUTE format('GRANT MAINTAIN ON TABLE %I.%I TO myctx_runtime', t.nspname, t.relname);
  END LOOP;
END;
$$;
