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
  ASSERT mcp.maintenance_step('claim', NULL, '{"operation":"backup"}')->>'busy' LIKE 'Unresolved%';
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
  PERFORM mcp.maintenance_step('finish', t, '{"success":true}');
  ASSERT (SELECT due = last_success + interval '24 hours' AND ticket IS NULL FROM mcp.maintenance);
END $$;
ROLLBACK;
