DO $$
BEGIN
  IF EXISTS (SELECT FROM mcp.maintenance WHERE paused OR request_id IS NOT NULL OR expires > clock_timestamp())
    OR EXISTS (SELECT FROM mcp.maintenance_decisions) THEN
    RAISE EXCEPTION 'Cannot discard active maintenance or recovery evidence' USING ERRCODE = '55000';
  END IF;
END;
$$;

DROP TABLE mcp.maintenance_decisions, mcp.maintenance;

DROP DOMAIN context.maintenance_actor, context.maintenance_evidence;
DROP DOMAIN context.maintenance_target, context.maintenance_operation;
