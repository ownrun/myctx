CREATE DOMAIN context.key_id AS bytea CHECK (octet_length(value) = 8);

-- Only the owner can record a proof or move an existing key out of mcp.database_key.
CREATE TABLE mcp.database_key_id (
  singleton boolean DEFAULT true PRIMARY KEY CHECK (singleton),
  key_id context.key_id NOT NULL,
  copy_proved boolean DEFAULT false NOT NULL,
  -- Existing sensitive records stay enabled until the first proof.
  sensitive boolean DEFAULT false NOT NULL,
  -- Only while the old sealed key still opens the current data.
  legacy boolean DEFAULT false NOT NULL
);
ALTER TABLE mcp.database_key_id ENABLE ROW LEVEL SECURITY;
