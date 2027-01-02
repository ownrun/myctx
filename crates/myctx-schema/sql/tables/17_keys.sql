-- The old sealed key stays until the owner removes it after proving a copy.

CREATE TABLE mcp.database_key (
  singleton boolean DEFAULT true PRIMARY KEY CHECK (singleton),
  sealed bytea NOT NULL,
  -- Shows that a server with the main key made this row.
  proof bytea NOT NULL,
  updated_at timestamptz DEFAULT now() NOT NULL
);
ALTER TABLE mcp.database_key ENABLE ROW LEVEL SECURITY;

-- Only the owner can record a proof or move an existing key out of mcp.database_key.
CREATE TABLE mcp.database_key_id (
  singleton boolean DEFAULT true PRIMARY KEY CHECK (singleton),
  key_id bytea NOT NULL CHECK (octet_length(key_id) = 8),
  copy_proved boolean DEFAULT false NOT NULL,
  -- Existing sensitive records stay enabled until the first proof.
  sensitive boolean DEFAULT false NOT NULL,
  -- Only while the old sealed key still opens the current data.
  legacy boolean DEFAULT false NOT NULL
);
ALTER TABLE mcp.database_key_id ENABLE ROW LEVEL SECURITY;
