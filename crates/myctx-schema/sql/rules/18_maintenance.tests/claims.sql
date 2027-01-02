-- Expiry cannot make a lost delete safe. Only a matched reply or an owner's evidence can settle it.
BEGIN;
SET LOCAL ROLE myctx_runtime;
DO $$
DECLARE t uuid; r uuid;
BEGIN
  BEGIN
    PERFORM mcp.maintenance_step('pause', NULL, '{}');
    RAISE EXCEPTION 'runtime paused maintenance';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM mcp.maintenance_step('claim', NULL, '{"operation":"backup"}');
    RAISE EXCEPTION 'runtime claimed a backup';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  t := (mcp.maintenance_step('claim', NULL, '{"operation":"daily"}')->>'ticket')::uuid;
  ASSERT t IS NOT NULL;
  ASSERT mcp.maintenance_step('claim', NULL, '{"operation":"expiry"}')->>'busy' = 'daily';
  PERFORM mcp.purge_due(t);
  PERFORM mcp.live_copies(t);
  r := (mcp.maintenance_step('dispatch', t, '{"a":{},"b":{}}')->>'id')::uuid;
  ASSERT r IS NOT NULL;
  ASSERT mcp.maintenance_step('status', NULL, '{}')->>'request_id' IS NULL;
  PERFORM mcp.maintenance_step('ack', t, jsonb_build_object('id', r, 'keys', jsonb_build_array('a')));
END $$;
SET LOCAL ROLE myctx_owner;
UPDATE mcp.maintenance SET expires = clock_timestamp() - interval '1 minute';
DO $$
DECLARE t uuid; r uuid; s jsonb;
BEGIN
  SELECT ticket, request_id INTO t, r FROM mcp.maintenance;
  s := mcp.maintenance_step('claim', NULL, '{"operation":"backup"}');
  ASSERT s->>'busy' LIKE 'Unresolved%' AND s->>'blocked' = 'true';
  ASSERT s->>'requested' IS NOT NULL AND NOT s ? 'request_id' AND NOT s ? 'targets';
  ASSERT (SELECT due = expires + interval '1 hour' FROM mcp.maintenance);
  BEGIN
    PERFORM mcp.maintenance_step('renew', t, '{}');
    RAISE EXCEPTION 'renewed expired ticket';
  EXCEPTION WHEN raise_exception THEN ASSERT SQLERRM LIKE 'Expired%';
  END;
  s := mcp.maintenance_step('pause', NULL, '{}');
  ASSERT s->>'pause' = 'requested' AND s->'targets' = '{"b":{}}' AND NOT s ? 'ticket';
  PERFORM mcp.maintenance_step('resolve', NULL, jsonb_build_object('id', r, 'keys', jsonb_build_array('b'), 'evidence', 'provider refusal'));
  ASSERT EXISTS (SELECT FROM mcp.maintenance_decisions WHERE request_id = r AND target = 'b');
  ASSERT mcp.maintenance_step('status', NULL, '{}')->>'pause' = 'complete';
  ASSERT mcp.maintenance_step('claim', NULL, '{"operation":"expiry"}')->>'busy' = 'paused';
  t := (mcp.maintenance_step('claim', NULL, '{"operation":"verify"}')->>'ticket')::uuid;
  PERFORM mcp.maintenance_step('finish', t, '{"success":true}');
  PERFORM mcp.maintenance_step('resume', NULL, '{}');
  ASSERT mcp.maintenance_step('claim', NULL, '{"operation":"daily"}')->>'busy' = 'not due';
  t := (mcp.maintenance_step('claim', NULL, '{"operation":"full"}')->>'ticket')::uuid;
  r := (mcp.maintenance_step('dispatch', t, '{"last":{}}')->>'id')::uuid;
  ASSERT mcp.maintenance_step('pause', NULL, '{}')->>'pause' = 'requested';
  PERFORM mcp.maintenance_step('ack', t, jsonb_build_object('id', r, 'keys', jsonb_build_array('last')));
  ASSERT mcp.maintenance_step('status', NULL, '{}')->>'pause' = 'requested';
  BEGIN
    PERFORM mcp.maintenance_step('dispatch', t, '{"next":{}}');
    RAISE EXCEPTION 'dispatched during a pause';
  EXCEPTION WHEN raise_exception THEN ASSERT SQLERRM = 'Maintenance paused';
  END;
  PERFORM mcp.maintenance_step('finish', t, '{"success":true}');
  ASSERT (SELECT due = last_success + interval '24 hours' AND ticket IS NULL FROM mcp.maintenance);
  ASSERT mcp.maintenance_step('status', NULL, '{}')->>'pause' = 'complete';
  PERFORM mcp.maintenance_step('resume', NULL, '{}');
END $$;
-- A lost DeleteObject reply leaves the expiry row in abort_requested. It
-- protects the object from GC, but the owner can settle this exact deletion.
INSERT INTO context.users (username) VALUES ('alice');
DO $$
DECLARE
  t uuid; r uuid;
  sid uuid := uuidv7();
  bid uuid := uuidv7();
  decision jsonb;
BEGIN
  INSERT INTO mcp.blob_uploads (
    user_id, actor, space, store_name, store_id, blob_id, s3_key, s3_upload_id,
    chunks_per_part, gen_id, gen_commitment, encrypted_dek, filename, reason,
    total_size_bytes, part_size_bytes, total_parts, status, expires_at
  ) VALUES (
    context.resolve_user_id('alice'), 'console', 'alice', 'store', sid, bid, 'key', 'upload',
    5, 1, repeat('a', 64), decode(repeat('00', 72), 'hex'), 'a.pdf', 'test',
    3, 5242880, 1, 'open', now() - interval '1 hour'
  );
  t := (mcp.maintenance_step('claim', NULL, '{"operation":"expiry"}')->>'ticket')::uuid;
  r := (mcp.maintenance_step('dispatch', t, jsonb_build_object(
    'key', jsonb_build_object('store', 'store', 'store_id', sid)
  ))->>'id')::uuid;
  PERFORM mcp.maintenance_step('finish', t, '{"success":false}');
  PERFORM mcp.maintenance_step('pause', NULL, '{}');
  decision := jsonb_build_object('id', r, 'keys', jsonb_build_array('key'), 'deleted_blob', bid, 'evidence', 'confirmed');
  BEGIN
    PERFORM mcp.maintenance_step('resolve', NULL, decision);
    RAISE EXCEPTION 'resolved an open upload';
  EXCEPTION WHEN raise_exception THEN ASSERT SQLERRM LIKE 'Cannot settle%';
  END;
  UPDATE mcp.blob_uploads SET status = 'abort_requested' WHERE blob_id = bid;
  ASSERT EXISTS (SELECT FROM mcp.live_copies(NULL) WHERE blob_id = bid);
  PERFORM mcp.maintenance_step('resolve', NULL, decision);
  ASSERT NOT EXISTS (SELECT FROM mcp.live_copies(NULL) WHERE blob_id = bid);
  ASSERT (SELECT status = 'aborted' AND encrypted_dek IS NULL FROM mcp.blob_uploads WHERE blob_id = bid);
  PERFORM mcp.maintenance_step('resume', NULL, '{}');
  ASSERT mcp.maintenance_step('claim', NULL, '{"operation":"backup"}') ? 'ticket';
END $$;
ROLLBACK;
