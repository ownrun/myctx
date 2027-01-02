-- The ticket is private even to the other workers. The pending request can outlive it.
CREATE TABLE mcp.maintenance (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  paused boolean NOT NULL DEFAULT false,
  operation text,
  ticket uuid,
  expires timestamptz,
  started timestamptz,
  due timestamptz,
  last_success timestamptz,
  request_id uuid,
  requested timestamptz,
  targets jsonb,
  CHECK ((ticket IS null) = (operation IS null)),
  CHECK ((ticket IS null) = (expires IS null)),
  CHECK ((request_id IS null) = (targets IS null)),
  CHECK (request_id IS null OR ticket IS NOT null)
);

INSERT INTO mcp.maintenance DEFAULT VALUES;

CREATE TABLE mcp.maintenance_decisions (
  request_id uuid NOT NULL,
  target text NOT NULL,
  settled_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  settled_by name NOT NULL DEFAULT session_user,
  evidence text NOT NULL,
  PRIMARY KEY (request_id, target)
);
